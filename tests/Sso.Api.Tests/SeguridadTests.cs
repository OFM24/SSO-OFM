using System.Buffers.Text;
using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using Sso.Domain;

namespace Sso.Api.Tests;

public class SeguridadTests(SsoFactory sso) : IClassFixture<SsoFactory>
{
    private const string Verificador = "verificador-pkce-de-prueba-con-longitud-suficiente-0123456789";

    private async Task<(string Nombre, HttpClient Web, byte[] Secreto, string[] Codigos)> UsuarioConMfaAsync()
    {
        var nombre = await sso.RegistrarAsync();
        var web = sso.Navegador();
        await web.LoginAsync(nombre, SsoFactory.Password);
        var (secreto, codigos, _) = await SsoFactory.ActivarMfaAsync(web, SsoFactory.Password);
        Assert.Equal(10, codigos.Length);
        return (nombre, web, secreto, codigos);
    }

    private static Task<HttpResponseMessage> MfaAsync(HttpClient web, string codigo) =>
        web.EnviarAsync("/Cuenta/Mfa", new() { ["Codigo"] = codigo });

    private async Task<JsonElement> PostAsync(string ruta, Dictionary<string, string> campos) =>
        await (await sso.Navegador().PostAsync(ruta, new FormUrlEncodedContent(campos))).Content.ReadFromJsonAsync<JsonElement>();

    private Task<JsonElement> AutorizarAsync(string nombre, string? otp = null)
    {
        var campos = new Dictionary<string, string>
        {
            ["client_id"] = "app",
            ["username"] = nombre,
            ["password"] = SsoFactory.Password,
            ["scope"] = "openid offline_access",
            ["code_challenge"] = Base64Url.EncodeToString(SHA256.HashData(Encoding.ASCII.GetBytes(Verificador))),
            ["code_challenge_method"] = "S256",
        };
        if (otp is not null)
            campos["otp"] = otp;
        return PostAsync("/connect/authorize-challenge", campos);
    }

    private async Task<JsonElement> TokensAsync(string nombre, string? otp = null) =>
        await PostAsync(
            "/connect/token",
            new()
            {
                ["grant_type"] = "authorization_code",
                ["client_id"] = "app",
                ["code_verifier"] = Verificador,
                ["code"] = (await AutorizarAsync(nombre, otp)).GetProperty("authorization_code").GetString()!,
            }
        );

    private async Task<bool> ActivoAsync(JsonElement tokens) =>
        (
            await PostAsync(
                "/connect/introspect",
                new()
                {
                    ["client_id"] = "api",
                    ["client_secret"] = "secreto-api",
                    ["token"] = tokens.GetProperty("access_token").GetString()!,
                }
            )
        )
            .GetProperty("active")
            .GetBoolean();

    [Fact]
    public async Task Con_MFA_la_password_sola_no_abre_sesion_y_cada_codigo_sirve_una_vez()
    {
        var (nombre, _, secreto, codigos) = await UsuarioConMfaAsync();
        var web = sso.Navegador();
        Assert.Contains("/Cuenta/Mfa", (await web.LoginAsync(nombre, SsoFactory.Password)).Headers.Location!.ToString());
        Assert.DoesNotContain(nombre, await web.GetStringAsync("/"));
        Assert.Contains("/Cuenta/Login", (await web.GetAsync("/Cuenta/Sesiones")).Headers.Location!.ToString());

        // El código con el que se activó ya está gastado.
        Assert.Contains(
            "ya se ha usado",
            await (await MfaAsync(web, Totp.Codigo(secreto, (await sso.LeerAsync(nombre)).TotpUltimoPaso!.Value))).TextoAsync()
        );
        await sso.OlvidarPasoTotpAsync(nombre);
        Assert.Equal(HttpStatusCode.Redirect, (await MfaAsync(web, SsoFactory.CodigoTotp(secreto))).StatusCode);
        Assert.Contains(nombre, await web.GetStringAsync("/"));

        var otra = sso.Navegador();
        await otra.LoginAsync(nombre, SsoFactory.Password);
        Assert.Equal(HttpStatusCode.Redirect, (await MfaAsync(otra, codigos[0].ToLowerInvariant())).StatusCode);
        var tercera = sso.Navegador();
        await tercera.LoginAsync(nombre, SsoFactory.Password);
        Assert.Equal(HttpStatusCode.OK, (await MfaAsync(tercera, codigos[0])).StatusCode);
    }

    [Fact]
    public async Task Acertar_la_password_no_permite_probar_codigos_sin_limite()
    {
        var (nombre, _, _, _) = await UsuarioConMfaAsync();
        for (var i = 0; i < 5; i++)
        {
            var web = sso.Navegador();
            await web.LoginAsync(nombre, SsoFactory.Password);
            await MfaAsync(web, "abcdef");
        }
        Assert.True((await sso.LeerAsync(nombre)).BloqueadoHasta > DateTime.UtcNow);
    }

    [Fact]
    public async Task El_secreto_TOTP_se_guarda_cifrado()
    {
        var (nombre, _, secreto, codigos) = await UsuarioConMfaAsync();
        var usuario = await sso.LeerAsync(nombre);
        Assert.DoesNotContain(Convert.ToBase64String(secreto), usuario.TotpSecreto);
        await using var db = sso.CrearContexto();
        Assert.DoesNotContain(codigos[0].Replace("-", ""), await db.CodigosRecuperacion.Select(c => c.CodigoHash).ToListAsync());
    }

    [Fact]
    public async Task Admin_debe_activar_MFA_y_no_puede_quitarlo_pero_un_usuario_si()
    {
        var web = sso.Navegador();
        Assert.Contains("/Cuenta/ActivarMfa", (await web.LoginAsync("admin", SsoFactory.AdminPassword)).Headers.Location!.ToString());
        Assert.DoesNotContain("Sesión iniciada", await web.GetStringAsync("/"));
        var (_, codigos, _) = await SsoFactory.ActivarMfaAsync(web);
        Assert.Contains("Sesión iniciada", await web.GetStringAsync("/"));

        async Task<string> DesactivarAsync(HttpClient cliente, string password, string codigo) =>
            await (
                await cliente.PostAsync(
                    "/Cuenta/Seguridad?handler=Desactivar",
                    await cliente.FormularioAsync("/Cuenta/Seguridad", new() { ["Password"] = password, ["Codigo"] = codigo })
                )
            ).TextoAsync();
        await DesactivarAsync(web, SsoFactory.AdminPassword, codigos[0]);
        Assert.True((await sso.LeerAsync("admin")).MfaActivo);

        var (nombre, suya, _, suyos) = await UsuarioConMfaAsync();
        Assert.Contains("Credenciales no válidas", await DesactivarAsync(suya, "incorrecta", suyos[0]));
        Assert.Contains("no es válido", await DesactivarAsync(suya, SsoFactory.Password, "000"));
        Assert.Contains("se ha desactivado", (await DesactivarAsync(suya, SsoFactory.Password, suyos[0])).ToLowerInvariant());
        Assert.False((await sso.LeerAsync(nombre)).MfaActivo);
    }

    [Fact]
    public async Task Cambiar_password_exige_el_segundo_factor()
    {
        var (nombre, _, _, codigos) = await UsuarioConMfaAsync();
        async Task<string> CambiarAsync(string codigo) =>
            await (
                await sso.Navegador()
                    .EnviarAsync(
                        "/Cuenta/CambiarPassword",
                        new()
                        {
                            ["Identificador"] = nombre,
                            ["Actual"] = SsoFactory.Password,
                            ["Nueva"] = "otra-clave-bien-larga",
                            ["Codigo"] = codigo,
                        }
                    )
            ).TextoAsync();
        Assert.Contains("Introduce el código", await CambiarAsync(""));
        Assert.Contains("no es válido", await CambiarAsync("123"));
        Assert.Contains("Contraseña cambiada", await CambiarAsync(codigos[0]));
    }

    [Fact]
    public async Task Authorize_challenge_pide_otp_a_quien_tiene_MFA()
    {
        var (nombre, _, _, codigos) = await UsuarioConMfaAsync();
        Assert.Equal("insufficient_authorization", (await AutorizarAsync(nombre)).GetProperty("error").GetString());
        Assert.Equal("access_denied", (await AutorizarAsync(nombre, "abcdef")).GetProperty("error").GetString());
        Assert.True(await ActivoAsync(await TokensAsync(nombre, codigos[0])));
    }

    [Fact]
    public async Task El_usuario_ve_sus_sesiones_y_cerrarlas_invalida_cookies_y_tokens()
    {
        var nombre = await sso.RegistrarAsync();
        var (una, otra) = (sso.Navegador(), sso.Navegador());
        una.DefaultRequestHeaders.UserAgent.ParseAdd("Mozilla/5.0 (Windows NT 10.0) Firefox/140.0");
        await una.LoginAsync(nombre, SsoFactory.Password);
        await otra.LoginAsync(nombre, SsoFactory.Password);
        var tokens = await TokensAsync(nombre);

        var html = WebUtility.HtmlDecode(await una.GetStringAsync("/Cuenta/Sesiones"));
        Assert.Contains("Firefox en Windows", html);
        Assert.Contains("Aplicación app", html);
        Assert.Equal(3, Regex.Matches(html, "name=\"id\"").Count);

        await una.PostAsync("/Cuenta/Sesiones?handler=CerrarDemas", await una.FormularioAsync("/Cuenta/Sesiones", new()));
        Assert.Contains(nombre, await una.GetStringAsync("/"));
        Assert.DoesNotContain(nombre, await otra.GetStringAsync("/"));
        Assert.False(await ActivoAsync(tokens));
        Assert.Equal(
            "invalid_grant",
            (
                await PostAsync(
                    "/connect/token",
                    new()
                    {
                        ["grant_type"] = "refresh_token",
                        ["client_id"] = "app",
                        ["refresh_token"] = tokens.GetProperty("refresh_token").GetString()!,
                    }
                )
            )
                .GetProperty("error")
                .GetString()
        );
    }

    [Fact]
    public async Task No_se_puede_cerrar_la_sesion_de_otro()
    {
        var (victima, atacante) = (await sso.RegistrarAsync(), await sso.RegistrarAsync());
        var (web, mala) = (sso.Navegador(), sso.Navegador());
        await web.LoginAsync(victima, SsoFactory.Password);
        await mala.LoginAsync(atacante, SsoFactory.Password);
        await using var db = sso.CrearContexto();
        var guid = (await sso.LeerAsync(victima)).Guid;
        var id = await db.Sesiones.Where(s => s.UsuarioGuid == guid).Select(s => s.Guid).SingleAsync();
        await mala.PostAsync(
            "/Cuenta/Sesiones?handler=Cerrar",
            await mala.FormularioAsync("/Cuenta/Sesiones", new() { ["id"] = id.ToString() })
        );
        Assert.Contains(victima, await web.GetStringAsync("/"));
    }

    [Fact]
    public async Task Avisa_solo_si_son_nuevos_el_dispositivo_y_la_red()
    {
        var nombre = await sso.RegistrarAsync();
        var guid = (await sso.LeerAsync(nombre)).Guid;
        async Task<int> AlertasAsync()
        {
            await using var db = sso.CrearContexto();
            return await db.Alertas.CountAsync(a => a.UsuarioGuid == guid && a.Tipo == TipoAlerta.AccesoNuevo);
        }
        var casa = sso.Navegador("203.0.113.10");
        await casa.LoginAsync(nombre, SsoFactory.Password);
        Assert.Equal(0, await AlertasAsync()); // El primer acceso no tiene con qué compararse.
        await sso.Navegador("203.0.113.77").LoginAsync(nombre, SsoFactory.Password);
        Assert.Equal(0, await AlertasAsync()); // Misma red.
        casa.DefaultRequestHeaders.Remove("X-Test-Ip");
        casa.DefaultRequestHeaders.Add("X-Test-Ip", "198.51.100.1");
        await casa.LoginAsync(nombre, SsoFactory.Password);
        Assert.Equal(0, await AlertasAsync()); // Mismo dispositivo.
        var nuevo = sso.Navegador("192.0.2.5");
        await nuevo.LoginAsync(nombre, SsoFactory.Password);
        Assert.Equal(1, await AlertasAsync());
        Assert.Contains("dispositivo y una red nuevos", WebUtility.HtmlDecode(await nuevo.GetStringAsync("/Cuenta/Seguridad")));
    }
}
