using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using Sso.Domain;

namespace Sso.Api.Tests;

public class TokensLargaDuracionTests(SsoFactory sso) : IClassFixture<SsoFactory>
{
    private async Task<(string Nombre, HttpClient Web, Queue<string> Codigos)> UsuarioAsync()
    {
        var nombre = await sso.RegistrarAsync();
        var web = sso.Navegador();
        await web.LoginAsync(nombre, SsoFactory.Password);
        return (nombre, web, new((await SsoFactory.ActivarMfaAsync(web, SsoFactory.Password)).Codigos));
    }

    private static async Task<string> EnviarAsync(HttpClient web, string accion, Dictionary<string, string> campos) =>
        await (await web.PostAsync("/Cuenta/Tokens?handler=" + accion, await web.FormularioAsync("/Cuenta/Tokens", campos))).TextoAsync();

    private static Task<string> PedirAsync(
        HttpClient web,
        string codigo,
        string api = "api",
        string meses = "24",
        string password = SsoFactory.Password,
        string nombre = "copias"
    ) =>
        EnviarAsync(
            web,
            "Crear",
            new()
            {
                ["Nombre"] = nombre,
                ["Api"] = api,
                ["Meses"] = meses,
                ["Password"] = password,
                ["Codigo"] = codigo,
            }
        );

    private static string Valor(string html) => Regex.Match(html, "id=\"token\">([^<]+)").Groups[1].Value;

    private async Task<JsonElement> PostAsync(string ruta, Dictionary<string, string> campos) =>
        await (await sso.Navegador().PostAsync(ruta, new FormUrlEncodedContent(campos))).Content.ReadFromJsonAsync<JsonElement>();

    private Task<JsonElement> IntrospeccionAsync(string token, string api = "api", string secreto = "secreto-api") =>
        PostAsync(
            "/connect/introspect",
            new()
            {
                ["client_id"] = api,
                ["client_secret"] = secreto,
                ["token"] = token,
            }
        );

    private async Task<bool> ActivoAsync(string token) => (await IntrospeccionAsync(token)).GetProperty("active").GetBoolean();

    [Fact]
    public async Task Dura_dos_anos_solo_vale_para_su_API_y_se_guarda_como_hash()
    {
        var (nombre, web, codigos) = await UsuarioAsync();
        var token = Valor(await PedirAsync(web, codigos.Dequeue()));
        Assert.Matches("^ssolt_[A-Za-z0-9_-]{64}$", token);

        var datos = await IntrospeccionAsync(token);
        Assert.True(datos.GetProperty("active").GetBoolean());
        Assert.Equal((await sso.LeerAsync(nombre)).Guid.ToString(), datos.GetProperty("sub").GetString());
        Assert.Equal(nombre, datos.GetProperty("name").GetString());
        Assert.Equal("Usuario", datos.GetProperty("role").GetString());
        Assert.True(datos.GetProperty("token_larga_duracion").GetBoolean());
        Assert.Equal(
            DateTime.UtcNow.AddYears(2),
            DateTimeOffset.FromUnixTimeSeconds(datos.GetProperty("exp").GetInt64()).UtcDateTime,
            TimeSpan.FromMinutes(1)
        );

        Assert.False((await IntrospeccionAsync(token, "otra-api", "secreto-otra")).GetProperty("active").GetBoolean());
        Assert.Equal("invalid_client", (await IntrospeccionAsync(token, secreto: "malo")).GetProperty("error").GetString());
        Assert.False(await ActivoAsync(token[..^1] + (token[^1] == 'A' ? 'B' : 'A')));

        await using var db = sso.CrearContexto();
        var guardado = await db.TokensLargaDuracion.SingleAsync(t => t.Hash == Secretos.Hash(token));
        Assert.NotNull(guardado.UltimoUso);
        Assert.Equal(1, await db.Alertas.CountAsync(a => a.UsuarioGuid == guardado.UsuarioGuid && a.Tipo == TipoAlerta.TokenCreado));
        Assert.DoesNotContain(token, await web.GetStringAsync("/Cuenta/Tokens")); // Solo se muestra una vez.
    }

    [Fact]
    public async Task Crear_exige_segundo_factor_password_codigo_y_datos_validos()
    {
        var sinMfa = sso.Navegador();
        Assert.Equal(HttpStatusCode.Redirect, (await sinMfa.GetAsync("/Cuenta/Tokens")).StatusCode);
        await sinMfa.LoginAsync(await sso.RegistrarAsync(), SsoFactory.Password);
        Assert.DoesNotContain("name=\"Meses\"", await sinMfa.GetStringAsync("/Cuenta/Tokens"));
        // Aunque se envíe el formulario a mano.
        var forzado = await sinMfa.FormularioAsync(
            "/",
            new()
            {
                ["Nombre"] = "x",
                ["Api"] = "api",
                ["Meses"] = "24",
                ["Password"] = SsoFactory.Password,
            }
        );
        Assert.Contains("Activa la verificación", await (await sinMfa.PostAsync("/Cuenta/Tokens?handler=Crear", forzado)).TextoAsync());

        var (_, web, codigos) = await UsuarioAsync();
        Assert.Contains("Elige una API", await PedirAsync(web, codigos.Peek(), api: "web")); // Existe, pero no es una API.
        Assert.Contains("La duración debe", await PedirAsync(web, codigos.Peek(), meses: "25"));
        Assert.Contains("El nombre del token", await PedirAsync(web, codigos.Peek(), nombre: " "));
        Assert.Contains("Credenciales no válidas", await PedirAsync(web, codigos.Peek(), password: "incorrecta"));
        Assert.Contains("no es válido", await PedirAsync(web, "abcdef"));
        Assert.NotEmpty(Valor(await PedirAsync(web, codigos.Peek()))); // Los errores anteriores no gastaron el código.
        Assert.Empty(Valor(await PedirAsync(web, codigos.Peek())));
    }

    [Fact]
    public async Task Sobrevive_al_cambio_de_password_y_a_su_caducidad_pero_no_a_revocarlo_ni_a_bloquear_la_cuenta()
    {
        var (nombre, web, codigos) = await UsuarioAsync();
        var (uno, dos) = (Valor(await PedirAsync(web, codigos.Dequeue())), Valor(await PedirAsync(web, codigos.Dequeue())));

        // Otro usuario no puede revocarlo.
        var (_, ajena, _) = await UsuarioAsync();
        await using (var db = sso.CrearContexto())
            await EnviarAsync(
                ajena,
                "Revocar",
                new() { ["id"] = (await db.TokensLargaDuracion.SingleAsync(t => t.Hash == Secretos.Hash(uno))).Guid.ToString() }
            );
        Assert.True(await ActivoAsync(uno));
        await using (var db = sso.CrearContexto())
            await EnviarAsync(
                web,
                "Revocar",
                new() { ["id"] = (await db.TokensLargaDuracion.SingleAsync(t => t.Hash == Secretos.Hash(uno))).Guid.ToString() }
            );
        Assert.False(await ActivoAsync(uno));

        await sso.Navegador()
            .EnviarAsync(
                "/Cuenta/CambiarPassword",
                new()
                {
                    ["Identificador"] = nombre,
                    ["Actual"] = SsoFactory.Password,
                    ["Nueva"] = "otra-clave-bien-larga",
                    ["Codigo"] = codigos.Dequeue(),
                }
            );
        var guid = (await sso.LeerAsync(nombre)).Guid;
        await using (var db = sso.CrearContexto())
            Assert.Contains(
                "siguen activos: 1",
                (await db.Alertas.SingleAsync(a => a.UsuarioGuid == guid && a.Tipo == TipoAlerta.PasswordCambiada)).Detalle
            );
        await sso.ModificarAsync(nombre, s =>
            s.SetProperty(u => u.PasswordInicio, DateTime.UtcNow.AddDays(-2)).SetProperty(u => u.PasswordFin, DateTime.UtcNow.AddDays(-1))
        );
        Assert.True(await ActivoAsync(dos));

        await sso.ModificarAsync(nombre, s => s.SetProperty(u => u.Blocked, true));
        Assert.False(await ActivoAsync(dos));
    }

    [Fact]
    public async Task Al_bloquear_un_administrador_los_tokens_no_reviven_al_desbloquear_y_un_caducado_no_vale()
    {
        var admin = sso.Navegador();
        await admin.LoginAsync("admin", SsoFactory.AdminPassword);
        await SsoFactory.ActivarMfaAsync(admin);
        admin.DefaultRequestHeaders.Add("X-Requested-With", "test");
        var (nombre, web, codigos) = await UsuarioAsync();
        var (uno, dos) = (Valor(await PedirAsync(web, codigos.Dequeue())), Valor(await PedirAsync(web, codigos.Dequeue())));

        await using (var db = sso.CrearContexto())
            await db
                .TokensLargaDuracion.Where(t => t.Hash == Secretos.Hash(uno))
                .ExecuteUpdateAsync(s => s.SetProperty(t => t.Expira, DateTime.UtcNow.AddSeconds(-1)));
        Assert.False(await ActivoAsync(uno));

        var ruta = $"/admin/usuarios/{(await sso.LeerAsync(nombre)).Guid}/";
        foreach (var accion in new[] { "bloquear", "desbloquear" })
            Assert.Equal(HttpStatusCode.NoContent, (await admin.PostAsync(ruta + accion, null)).StatusCode);
        Assert.False(await ActivoAsync(dos));

        await web.LoginAsync(nombre, SsoFactory.Password);
        await web.EnviarAsync("/Cuenta/Mfa", new() { ["Codigo"] = codigos.Dequeue() });
        var tres = Valor(await PedirAsync(web, codigos.Dequeue()));
        Assert.True(await ActivoAsync(tres));
        await admin.PostAsync(ruta + "revocar-tokens", null);
        Assert.False(await ActivoAsync(tres));
    }

    [Fact]
    public async Task No_sirve_fuera_de_la_introspeccion()
    {
        var (_, web, codigos) = await UsuarioAsync();
        var token = Valor(await PedirAsync(web, codigos.Dequeue()));
        var api = sso.Navegador();
        api.DefaultRequestHeaders.Authorization = new("Bearer", token);
        Assert.Equal(HttpStatusCode.Unauthorized, (await api.GetAsync("/connect/userinfo")).StatusCode);
        Assert.Equal(
            "invalid_grant",
            (
                await PostAsync(
                    "/connect/token",
                    new()
                    {
                        ["grant_type"] = "refresh_token",
                        ["client_id"] = "app",
                        ["refresh_token"] = token,
                    }
                )
            )
                .GetProperty("error")
                .GetString()
        );
    }
}
