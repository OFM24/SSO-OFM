using System.Buffers.Text;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using OpenIddict.EntityFrameworkCore.Models;
using Sso.Api.Adaptadores;
using Sso.Api.Servicios;
using static Sso.Api.Tests.EstandaresTests;

namespace Sso.Api.Tests;

/// <summary>Cada prueba intenta colarse: pasa si el SSO lo impide.</summary>
public class AtaquesTests(SsoFactory sso) : IClassFixture<SsoFactory>
{
    private const string Verificador = "verificador-pkce-de-prueba-con-longitud-suficiente-0123456789";

    private async Task<(string Nombre, HttpClient Web)> UsuarioAsync()
    {
        var (nombre, web) = (await sso.RegistrarAsync(), sso.Navegador());
        await web.LoginAsync(nombre, SsoFactory.Password);
        return (nombre, web);
    }

    private static Dictionary<string, string> Canje(string codigo) =>
        new()
        {
            ["grant_type"] = "authorization_code",
            ["code"] = codigo,
            ["redirect_uri"] = SsoFactory.RedirectUri,
            ["code_verifier"] = Verificador,
        };

    private static string Codigo(HttpResponseMessage respuesta) =>
        QueryHelpers.ParseQuery(respuesta.Headers.Location!.Query)["code"].ToString();

    [Fact]
    public async Task Reutilizar_un_codigo_anula_lo_que_se_emitio_con_el_y_cierra_la_sesion()
    {
        var (nombre, web) = await UsuarioAsync();
        var codigo = Codigo(await web.GetAsync(Autorizar("web")));
        var tokens = await TokenAsync(web, "web", Canje(codigo));
        Assert.Null(Error(tokens));
        Assert.Contains(nombre, await web.GetStringAsync("/"));

        Assert.Equal("invalid_grant", Error(await TokenAsync(sso.Navegador(), "web", Canje(codigo)))); // El ladrón llega tarde.
        Assert.Equal("invalid_grant", Error(await TokenAsync(web, "web", Refresco(tokens))));
        Assert.Contains("/Cuenta/Login", (await web.GetAsync("/Cuenta/Sesiones")).Headers.Location!.ToString());
        await using var db = sso.CrearContexto();
        var usuario = (await sso.LeerAsync(nombre)).Guid;
        Assert.True(await db.Alertas.AnyAsync(a => a.UsuarioGuid == usuario && a.Tipo == Sso.Domain.TipoAlerta.RefreshTokenReutilizado));
    }

    [Fact]
    public async Task El_codigo_dura_un_minuto_y_el_access_token_quince()
    {
        var (_, web) = await UsuarioAsync();
        var codigo = Codigo(await web.GetAsync(Autorizar("web")));
        await using var db = sso.CrearContexto();
        var ultimo = await db.Set<OpenIddictEntityFrameworkCoreToken>()
            .Where(t => t.Type!.Contains("code"))
            .OrderByDescending(t => t.CreationDate)
            .FirstAsync();
        Assert.InRange((ultimo.ExpirationDate!.Value - ultimo.CreationDate!.Value).TotalSeconds, 1, 60);
        Assert.InRange((await TokenAsync(web, "web", Canje(codigo))).GetProperty("expires_in").GetInt32(), 1, 900);
    }

    [Fact]
    public async Task Quien_robe_la_base_de_datos_no_puede_usar_los_tokens_que_hay_en_ella()
    {
        var (nombre, web) = await UsuarioAsync();
        var codigo = Codigo(await web.GetAsync(Autorizar("web")));
        await using var db = sso.CrearContexto();
        var usuario = (await sso.LeerAsync(nombre)).Guid.ToString();
        Task<List<OpenIddictEntityFrameworkCoreToken>> GuardadosAsync() =>
            db.Set<OpenIddictEntityFrameworkCoreToken>().AsNoTracking().Where(t => t.Subject == usuario).ToListAsync();
        var delCodigo = Assert.Single(await GuardadosAsync());
        Assert.NotEqual(codigo, delCodigo.ReferenceId); // Solo su hash.
        foreach (var robado in new[] { delCodigo.Payload, delCodigo.ReferenceId, delCodigo.Id })
            if (robado is not null)
                Assert.Equal("invalid_grant", Error(await TokenAsync(sso.Navegador(), "web", Canje(robado))));

        var tokens = await TokenAsync(web, "web", Canje(codigo));
        Assert.Null(Error(tokens));
        var refresco = tokens.GetProperty("refresh_token").GetString()!;
        foreach (var t in await GuardadosAsync())
        {
            Assert.NotEqual(refresco, t.ReferenceId);
            foreach (var robado in new[] { t.Payload, t.ReferenceId, t.Id })
                if (robado is not null)
                    Assert.Equal(
                        "invalid_grant",
                        Error(
                            await TokenAsync(sso.Navegador(), "web", new() { ["grant_type"] = "refresh_token", ["refresh_token"] = robado })
                        )
                    );
        }
        Assert.Null(Error(await TokenAsync(web, "web", Refresco(tokens)))); // El de verdad sigue valiendo.
    }

    [Theory]
    [InlineData("&code_challenge_method=plain", "code_challenge_method")]
    [InlineData("&code_challenge=", "code_challenge")]
    [InlineData("&response_type=token", "response_type")]
    [InlineData("&response_type=id_token", "response_type")]
    public async Task Los_flujos_inseguros_no_existen(string cambio, string parametro)
    {
        var (_, web) = await UsuarioAsync();
        var url = Autorizar("web");
        var consulta = QueryHelpers.ParseQuery(new Uri("https://x" + url).Query).ToDictionary(p => p.Key, p => (string?)p.Value.ToString());
        consulta[parametro] = cambio.Split('=')[1];
        if (consulta[parametro] == "")
            consulta.Remove(parametro);
        var respuesta = await web.GetAsync(QueryHelpers.AddQueryString("/connect/authorize", consulta));
        var destino = respuesta.Headers.Location?.ToString() ?? "";
        Assert.DoesNotContain("code=", destino.Replace("error", ""));
        Assert.DoesNotContain("token=", destino);
        Assert.True(respuesta.StatusCode == HttpStatusCode.BadRequest || destino.Contains("error="), $"{respuesta.StatusCode} {destino}");
    }

    [Fact]
    public async Task Los_tokens_dicen_cuando_y_como_se_identifico()
    {
        var (nombre, web) = await UsuarioAsync();
        var claims = Claims(await EntrarEnAsync(web, "web"), "id_token");
        Assert.InRange(DateTimeOffset.UtcNow.ToUnixTimeSeconds() - claims.GetProperty("auth_time").GetInt64(), 0, 120);
        Assert.Equal("""["pwd"]""", claims.GetProperty("amr").GetRawText());
        Assert.False(claims.TryGetProperty("acr", out _));

        // Si la aplicación exige dos factores y no los tiene, le toca activarlos. Mientras tanto no recibe nada.
        var exigente = Autorizar("web", extra: "&acr_values=mfa");
        Assert.Contains("error=unmet_authentication_requirements", (await web.GetAsync(exigente + "&prompt=none")).Headers.Location!.Query);
        Assert.StartsWith(
            "/Cuenta/ActivarMfa?ReturnUrl=%2Fconnect%2Fauthorize",
            (await web.GetAsync(exigente)).Headers.Location!.ToString()
        );
        var (secreto, _, _) = await SsoFactory.ActivarMfaAsync(web, SsoFactory.Password);
        var tokens = await TokenAsync(web, "web", Canje(Codigo(await web.GetAsync(exigente))));
        Assert.Equal(
            ("""["mfa"]""", "mfa"),
            (Claims(tokens, "id_token").GetProperty("amr").GetRawText(), Claims(tokens, "id_token").GetProperty("acr").GetString())
        );

        // Otra sesión en la que solo se ha acertado la contraseña no llega: falta el código.
        var otro = sso.Navegador();
        var login = (await otro.GetAsync(exigente)).Headers.Location!;
        Assert.Contains(
            "/Cuenta/Mfa",
            (await otro.LoginAsync(nombre, SsoFactory.Password, login.PathAndQuery)).Headers.Location!.ToString()
        );
        Assert.Contains("/Cuenta/Login", (await otro.GetAsync(exigente)).Headers.Location!.ToString());
        await sso.OlvidarPasoTotpAsync(nombre);
        Assert.NotNull(secreto);
    }

    [Fact]
    public async Task Max_age_obliga_a_identificarse_otra_vez()
    {
        var (nombre, web) = await UsuarioAsync();
        await using var db = sso.CrearContexto();
        var usuario = (await sso.LeerAsync(nombre)).Guid;
        await db
            .Sesiones.Where(s => s.UsuarioGuid == usuario)
            .ExecuteUpdateAsync(s => s.SetProperty(x => x.FechaCreado, DateTime.UtcNow.AddMinutes(-20)));
        Assert.StartsWith(
            SsoFactory.RedirectUri,
            (await web.GetAsync(Autorizar("web", extra: "&max_age=3600"))).Headers.Location!.ToString()
        );
        Assert.Contains("/Cuenta/Login", (await web.GetAsync(Autorizar("web", extra: "&max_age=840"))).Headers.Location!.ToString());
    }

    [Fact]
    public async Task Registrarse_no_dice_quien_tiene_cuenta()
    {
        var existente = await sso.RegistrarAsync();
        async Task<string> Registrar(string nombre, string email) =>
            await (
                await sso.Navegador()
                    .EnviarAsync(
                        "/Cuenta/Registro",
                        new()
                        {
                            ["NombreUsuario"] = nombre,
                            ["Email"] = email,
                            ["Empresa"] = "Acme",
                            ["Password"] = SsoFactory.Password,
                        }
                    )
            ).TextoAsync();
        var nuevo = "u" + Guid.NewGuid().ToString("N")[..12];
        var normal = await Registrar(nuevo, nuevo + "@example.com");
        Assert.Equal(normal, await Registrar(existente, "otra-" + nuevo + "@example.com"));
        Assert.Equal(normal, await Registrar("otro" + nuevo[..8], existente + "@example.com"));
        await using var db = sso.CrearContexto();
        Assert.Equal(1, await db.Usuarios.CountAsync(u => u.Email == Sso.Domain.Email.Restaurar(existente + "@example.com")));
    }

    [Fact]
    public async Task Entrar_estrena_sesion_y_una_cookie_robada_deja_de_valer_al_salir()
    {
        var nombre = await sso.RegistrarAsync();
        async Task<string> CookieAsync() =>
            (await sso.Navegador().LoginAsync(nombre, SsoFactory.Password))
                .Headers.GetValues("Set-Cookie")
                .Single(c => c.StartsWith("__Host-sso="));
        var (una, otra) = (await CookieAsync(), await CookieAsync());
        Assert.NotEqual(una.Split(';')[0], otra.Split(';')[0]);
        foreach (var marca in new[] { "secure", "httponly", "samesite=lax", "path=/" })
            Assert.Contains(marca, una, StringComparison.OrdinalIgnoreCase);
        var ladron = sso.Navegador();
        ladron.DefaultRequestHeaders.Add("Cookie", una.Split(';')[0]);
        Assert.Equal(HttpStatusCode.OK, (await ladron.GetAsync("/Cuenta/Sesiones")).StatusCode);
        var duena = sso.Navegador();
        await duena.LoginAsync(nombre, SsoFactory.Password);
        await duena.EnviarAsync("/Cuenta/Sesiones", []); // Sin manejador: no cierra nada.
        await duena.PostAsync("/Cuenta/Sesiones?handler=CerrarDemas", await duena.FormularioAsync("/Cuenta/Sesiones", []));
        Assert.Equal(HttpStatusCode.Redirect, (await ladron.GetAsync("/Cuenta/Sesiones")).StatusCode);
    }

    [Fact]
    public async Task Ningun_formulario_se_acepta_sin_su_token_antifalsificacion()
    {
        var (_, web) = await UsuarioAsync();
        foreach (
            var ruta in new[]
            {
                "/Cuenta/Login",
                "/Cuenta/Registro",
                "/Cuenta/CambiarPassword",
                "/Cuenta/Mfa",
                "/Cuenta/ActivarMfa",
                "/Cuenta/Seguridad?handler=Desactivar",
                "/Cuenta/Sesiones?handler=CerrarDemas",
                "/Cuenta/Logout",
                "/Cuenta/ApiSecret",
                "/Cuenta/Tokens",
                "/Cuenta/Passkeys",
                "/Cuenta/Aplicaciones",
            }
        )
            Assert.Equal(
                HttpStatusCode.BadRequest,
                (await web.PostAsync(ruta, new FormUrlEncodedContent([new("Password", "x")]))).StatusCode
            );
    }

    [Fact]
    public async Task Las_cabeceras_cierran_el_paso_a_marcos_estilos_sueltos_y_caches()
    {
        var (_, web) = await UsuarioAsync();
        foreach (var ruta in new[] { "/Cuenta/Login", "/", "/Cuenta/Seguridad", "/Cuenta/ActivarMfa", "/no-existe" })
        {
            var r = await web.GetAsync(ruta);
            string Valor(string nombre) => string.Join(", ", r.Headers.GetValues(nombre));
            var politica = Valor("Content-Security-Policy");
            Assert.Contains("frame-ancestors 'none'", politica);
            Assert.DoesNotContain("unsafe", politica);
            Assert.Equal(
                ("DENY", "nosniff", "no-referrer"),
                (Valor("X-Frame-Options"), Valor("X-Content-Type-Options"), Valor("Referrer-Policy"))
            );
            Assert.True(r.Headers.CacheControl!.NoStore);
            var html = await r.Content.ReadAsStringAsync();
            Assert.DoesNotMatch("<[a-z]+[^>]*\\s(style|on[a-z]+)=", html);
            Assert.DoesNotContain("<style", html);
        }
        var formulario = await web.GetAsync("/Cuenta/Login");
        Assert.Contains((await sso.Navegador().GetAsync("/Cuenta/Login")).Headers.GetValues("Set-Cookie"), c =>
            c.StartsWith("__Host-sso-formulario=")
            && c.Contains("secure", StringComparison.OrdinalIgnoreCase)
            && c.Contains("samesite=strict", StringComparison.OrdinalIgnoreCase)
        );
        Assert.Contains("immutable", (await web.GetAsync("/sso.css?v=1")).Headers.CacheControl!.ToString());
        Assert.NotNull(formulario);
    }

    [Fact]
    public async Task Los_certificados_se_rotan_sin_perder_sesiones_segundos_factores_ni_firmas()
    {
        static string Pfx(string nombre, X509KeyUsageFlags uso, int dias)
        {
            using var rsa = RSA.Create(2048);
            var peticion = new CertificateRequest($"CN={nombre}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            peticion.CertificateExtensions.Add(new X509KeyUsageExtension(uso, true));
            using var cert = peticion.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(dias));
            return Convert.ToBase64String(cert.Export(X509ContentType.Pfx));
        }
        var (firma1, cifrado1) = (Pfx("f1", X509KeyUsageFlags.DigitalSignature, 10), Pfx("c1", X509KeyUsageFlags.KeyEncipherment, 10));
        var (firma2, cifrado2) = (Pfx("f2", X509KeyUsageFlags.DigitalSignature, 20), Pfx("c2", X509KeyUsageFlags.KeyEncipherment, 20));
        WebApplicationFactory<Program> Con(string firma, string cifrado, string? firmaAntes = null, string? cifradoAntes = null) =>
            sso.WithWebHostBuilder(b =>
            {
                b.UseEnvironment("Production")
                    .UseSetting("Sso:CertificadoFirma:Pfx", firma)
                    .UseSetting("Sso:CertificadoCifrado:Pfx", cifrado)
                    .UseSetting("Sso:Issuer", "https://localhost/");
                if (firmaAntes is not null)
                    b.UseSetting("Sso:CertificadosFirmaAnteriores:0:Pfx", firmaAntes);
                if (cifradoAntes is not null)
                    b.UseSetting("Sso:CertificadosCifradoAnteriores:0:Pfx", cifradoAntes);
            });
        async Task<string[]> Publicadas(WebApplicationFactory<Program> app) =>
            [
                .. JsonDocument
                    .Parse(await SsoFactory.Navegador(app).GetStringAsync("/.well-known/jwks.json"))
                    .RootElement.GetProperty("keys")
                    .EnumerateArray()
                    .Select(k => k.GetProperty("kid").GetString()!),
            ];

        var usuario = Guid.NewGuid();
        await sso.EstrenarClavesAsync(); // Las de desarrollo no van cifradas.
        using var antes = Con(firma1, cifrado1);
        var secreto = antes.Services.GetRequiredService<Sso.Application.Puertos.ICifradorSecretos>().Cifrar([1, 2, 3], usuario);
        await using (var db = sso.CrearContexto())
            Assert.Contains("AES_256_GCM", (await db.DataProtectionKeys.SingleAsync()).Xml);

        using var despues = Con(firma2, cifrado2, firma1, cifrado1);
        var cifrador = despues.Services.GetRequiredService<Sso.Application.Puertos.ICifradorSecretos>();
        Assert.Equal([1, 2, 3], cifrador.Descifrar(secreto, usuario)!);
        Assert.Null(cifrador.Descifrar(secreto, Guid.NewGuid())); // Copiado a otro usuario no se abre.
        var claves = await Publicadas(despues);
        Assert.Equal(2, claves.Length);
        Assert.Contains((await Publicadas(antes)).Single(), claves);
        var token = (
            await TokenAsync(
                SsoFactory.Navegador(despues),
                "servicio",
                new() { ["grant_type"] = "client_credentials" },
                "secreto-de-prueba"
            )
        )
            .GetProperty("access_token")
            .GetString()!;
        Assert.Equal(
            claves[0],
            JsonDocument.Parse(Base64Url.DecodeFromChars(token.Split('.')[0])).RootElement.GetProperty("kid").GetString()
        ); // Firma la nueva.

        using var alReves = Con(firma1, cifrado1, firma2);
        Assert.Contains("caducar después", Assert.ThrowsAny<Exception>(() => alReves.Services).ToString());
    }

    [Fact]
    public void La_conexion_a_MySQL_no_baja_a_texto_claro()
    {
        MySqlConnector.MySqlConnectionStringBuilder De(string mas, string? ca = null) =>
            new(ConexionSegura.Endurecer("Server=x;User ID=u;Password=p;" + mas, ca));
        Assert.Equal(MySqlConnector.MySqlSslMode.Required, De("").SslMode);
        Assert.Equal(MySqlConnector.MySqlSslMode.Required, De("SslMode=None").SslMode);
        Assert.Equal(MySqlConnector.MySqlSslMode.VerifyCA, De("", "/ca.pem").SslMode);
        Assert.Equal(MySqlConnector.MySqlSslMode.VerifyFull, De("SslMode=VerifyFull", "/ca.pem").SslMode);
        Assert.False(De("AllowLoadLocalInfile=true").AllowLoadLocalInfile);
    }
}
