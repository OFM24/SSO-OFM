using System.Buffers.Text;
using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using OpenIddict.EntityFrameworkCore.Models;
using Sso.Api.Servicios;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Sso.Api.Tests;

public class PasswordTokenTests(SsoFactory sso) : IClassFixture<SsoFactory>
{
    private const string Verificador = "verificador-pkce-de-prueba-con-longitud-suficiente-0123456789";

    private static Dictionary<string, string> Peticion(string usuario, string password = SsoFactory.Password, string cliente = "app") =>
        new()
        {
            ["client_id"] = cliente,
            ["username"] = usuario,
            ["password"] = password,
            ["scope"] = "openid profile email roles offline_access",
            ["code_challenge"] = Base64Url.EncodeToString(SHA256.HashData(Encoding.ASCII.GetBytes(Verificador))),
            ["code_challenge_method"] = "S256",
        };

    private async Task<(HttpStatusCode Estado, JsonElement Json)> PostAsync(string ruta, Dictionary<string, string> campos)
    {
        var respuesta = await sso.Navegador().PostAsync(ruta, new FormUrlEncodedContent(campos));
        var texto = await respuesta.Content.ReadAsStringAsync();
        Assert.True(texto.Length == 0 || texto[0] == '{', texto);
        return (respuesta.StatusCode, texto.Length == 0 ? default : JsonSerializer.Deserialize<JsonElement>(texto));
    }

    private Task<(HttpStatusCode Estado, JsonElement Json)> AutorizarAsync(Dictionary<string, string> campos) =>
        PostAsync("/connect/authorize-challenge", campos);

    private Task<(HttpStatusCode Estado, JsonElement Json)> CanjearAsync(
        string codigo,
        string verificador = Verificador,
        string cliente = "app"
    ) =>
        PostAsync(
            "/connect/token",
            new()
            {
                ["grant_type"] = "authorization_code",
                ["client_id"] = cliente,
                ["code"] = codigo,
                ["code_verifier"] = verificador,
            }
        );

    private async Task<JsonElement> TokensAsync(string nombre)
    {
        var (_, json) = await AutorizarAsync(Peticion(nombre));
        var (estado, tokens) = await CanjearAsync(json.GetProperty("authorization_code").GetString()!);
        Assert.True(estado == HttpStatusCode.OK, tokens.ToString());
        return tokens;
    }

    private Task<(HttpStatusCode Estado, JsonElement Json)> IntrospeccionarAsync(
        string token,
        string cliente = "api",
        string secreto = "secreto-api"
    ) =>
        PostAsync(
            "/connect/introspect",
            new()
            {
                ["client_id"] = cliente,
                ["client_secret"] = secreto,
                ["token"] = token,
            }
        );

    private async Task AssertInactivoAsync(string token)
    {
        var (estado, json) = await IntrospeccionarAsync(token);
        Assert.Equal(HttpStatusCode.OK, estado);
        Assert.False(json.GetProperty("active").GetBoolean());
        Assert.Single(json.EnumerateObject()); // No se da ninguna pista del motivo.
    }

    private static string Acceso(JsonElement tokens) => tokens.GetProperty("access_token").GetString()!;

    private static JsonElement Carga(string jwt) => JsonSerializer.Deserialize<JsonElement>(Base64Url.DecodeFromChars(jwt.Split('.')[1]));

    [Fact]
    public async Task Usuario_y_password_dan_un_JWT_registrado_en_BD_y_validable()
    {
        var nombre = await sso.RegistrarAsync();
        var usuario = await sso.LeerAsync(nombre);
        var jwt = Acceso(await TokensAsync(nombre));

        var carga = Carga(jwt);
        Assert.Equal("api", carga.GetProperty("aud").GetString());
        Assert.False(carga.TryGetProperty("sso_sello", out _));

        await using var db = sso.CrearContexto();
        var fila = await db.Set<OpenIddictEntityFrameworkCoreToken>()
            .SingleAsync(t => t.Subject == usuario.Guid.ToString() && t.Type == TokenTypeIdentifiers.AccessToken);
        Assert.Equal("valid", fila.Status);
        Assert.Null(fila.Payload); // El JWT no se guarda, solo su registro.
        Assert.InRange(fila.ExpirationDate!.Value, DateTime.UtcNow.AddMinutes(13), DateTime.UtcNow.AddMinutes(16));

        var (estado, json) = await IntrospeccionarAsync(jwt);
        Assert.Equal(HttpStatusCode.OK, estado);
        Assert.True(json.GetProperty("active").GetBoolean());
        Assert.Equal(usuario.Guid.ToString(), json.GetProperty("sub").GetString());
    }

    [Fact]
    public async Task Credenciales_erroneas_dan_la_misma_respuesta_exista_o_no_el_usuario()
    {
        var nombre = await sso.RegistrarAsync();
        var existente = await AutorizarAsync(Peticion(nombre, "incorrecta"));
        var inexistente = await AutorizarAsync(Peticion("no-existe", "incorrecta"));
        Assert.Equal(HttpStatusCode.BadRequest, existente.Estado);
        Assert.Equal("access_denied", existente.Json.GetProperty("error").GetString());
        Assert.Equal(existente.Json.ToString(), inexistente.Json.ToString());
        Assert.Equal(1, (await sso.LeerAsync(nombre)).IntentosFallidos);
    }

    [Theory]
    [InlineData("bloqueado", "access_denied")]
    [InlineData("sin verificar", "access_denied")]
    [InlineData("caducada", "redirect_to_web")]
    public async Task Cuentas_no_validas_no_obtienen_codigo(string caso, string error)
    {
        var nombre = await sso.RegistrarAsync(verificado: caso != "sin verificar");
        if (caso == "bloqueado")
            await sso.ModificarAsync(nombre, s => s.SetProperty(u => u.Blocked, true));
        if (caso == "caducada")
            await sso.ModificarAsync(nombre, s =>
                s.SetProperty(u => u.PasswordInicio, DateTime.UtcNow.AddDays(-2))
                    .SetProperty(u => u.PasswordFin, DateTime.UtcNow.AddDays(-1))
            );
        var (estado, json) = await AutorizarAsync(Peticion(nombre));
        Assert.Equal((HttpStatusCode.BadRequest, error), (estado, json.GetProperty("error").GetString()));
    }

    [Fact]
    public async Task Solo_clientes_propios_autenticados_y_por_POST()
    {
        var nombre = await sso.RegistrarAsync();
        Assert.Equal("unauthorized_client", (await AutorizarAsync(Peticion(nombre, cliente: "web"))).Json.GetProperty("error").GetString());
        Assert.Equal(HttpStatusCode.Unauthorized, (await AutorizarAsync(Peticion(nombre, cliente: "app-servidor"))).Estado);
        var conSecreto = Peticion(nombre, cliente: "app-servidor");
        conSecreto["client_secret"] = "secreto-app";
        Assert.Equal(HttpStatusCode.OK, (await AutorizarAsync(conSecreto)).Estado);

        var consulta = await new FormUrlEncodedContent(Peticion(nombre)).ReadAsStringAsync();
        Assert.Equal(HttpStatusCode.BadRequest, (await sso.Navegador().GetAsync("/connect/authorize-challenge?" + consulta)).StatusCode);
        Assert.Null((await sso.LeerAsync(nombre)).BloqueadoHasta);
    }

    [Fact]
    public async Task Password_grant_no_existe()
    {
        var campos = Peticion(await sso.RegistrarAsync());
        campos["grant_type"] = "password";
        Assert.Equal("unsupported_grant_type", (await PostAsync("/connect/token", campos)).Json.GetProperty("error").GetString());
    }

    [Theory]
    [InlineData("code_challenge")]
    [InlineData("username")]
    [InlineData("password")]
    public async Task Parametros_obligatorios(string falta)
    {
        var campos = Peticion("alguien");
        campos.Remove(falta);
        if (falta == "code_challenge")
            campos.Remove("code_challenge_method");
        Assert.Equal("invalid_request", (await AutorizarAsync(campos)).Json.GetProperty("error").GetString());
    }

    [Fact]
    public async Task Codigo_exige_PKCE_y_cliente_correctos_y_sirve_una_vez()
    {
        var nombre = await sso.RegistrarAsync();
        async Task<string> CodigoAsync() => (await AutorizarAsync(Peticion(nombre))).Json.GetProperty("authorization_code").GetString()!;
        Assert.Equal(HttpStatusCode.BadRequest, (await CanjearAsync(await CodigoAsync(), new string('x', 50))).Estado);
        Assert.Equal(HttpStatusCode.BadRequest, (await CanjearAsync(await CodigoAsync(), cliente: "web")).Estado);

        var codigo = await CodigoAsync();
        var (estado, tokens) = await CanjearAsync(codigo);
        Assert.Equal(HttpStatusCode.OK, estado);
        Assert.Equal("invalid_grant", (await CanjearAsync(codigo)).Json.GetProperty("error").GetString());
        await AssertInactivoAsync(Acceso(tokens)); // Reutilizar el código revoca lo ya emitido.
    }

    [Fact]
    public async Task Introspeccion_solo_para_APIs_autorizadas()
    {
        var jwt = Acceso(await TokensAsync(await sso.RegistrarAsync()));
        Assert.Equal(HttpStatusCode.Unauthorized, (await IntrospeccionarAsync(jwt, secreto: "otro")).Estado);
        Assert.NotEqual(HttpStatusCode.OK, (await IntrospeccionarAsync(jwt, "servicio", "secreto-de-prueba")).Estado);
        // Una API que no es la destinataria no puede leer el token.
        Assert.False((await IntrospeccionarAsync(jwt, "otra-api", "secreto-otra")).Json.GetProperty("active").GetBoolean());
    }

    [Fact]
    public async Task Tokens_manipulados_o_revocados_no_estan_activos()
    {
        var nombre = await sso.RegistrarAsync();
        var jwt = Acceso(await TokensAsync(nombre));
        var partes = jwt.Split('.');
        var carga = Encoding.UTF8.GetString(Base64Url.DecodeFromChars(partes[1])).Replace("Usuario", "Admin");
        await AssertInactivoAsync($"{partes[0]}.{Base64Url.EncodeToString(Encoding.UTF8.GetBytes(carga))}.{partes[2]}");
        await AssertInactivoAsync("no-es-un-token");

        Assert.Equal(HttpStatusCode.OK, (await PostAsync("/connect/revoke", new() { ["client_id"] = "app", ["token"] = jwt })).Estado);
        await AssertInactivoAsync(jwt);
    }

    [Fact]
    public async Task Token_caducado_no_esta_activo()
    {
        var nombre = await sso.RegistrarAsync();
        using var corta = sso.WithWebHostBuilder(b =>
            b.ConfigureServices(s =>
                s.Configure<OpenIddict.Server.OpenIddictServerOptions>(o => o.AccessTokenLifetime = TimeSpan.FromSeconds(1))
            )
        );
        var web = corta.CreateClient(new() { BaseAddress = new("https://localhost") });
        async Task<JsonElement> EnviarAsync(string ruta, Dictionary<string, string> campos) =>
            await (await web.PostAsync(ruta, new FormUrlEncodedContent(campos))).Content.ReadFromJsonAsync<JsonElement>();
        async Task<bool> ActivoAsync(string token) =>
            (
                await EnviarAsync(
                    "/connect/introspect",
                    new()
                    {
                        ["client_id"] = "api",
                        ["client_secret"] = "secreto-api",
                        ["token"] = token,
                    }
                )
            )
                .GetProperty("active")
                .GetBoolean();

        var codigo = (await EnviarAsync("/connect/authorize-challenge", Peticion(nombre))).GetProperty("authorization_code").GetString()!;
        var tokens = await EnviarAsync(
            "/connect/token",
            new()
            {
                ["grant_type"] = "authorization_code",
                ["client_id"] = "app",
                ["code"] = codigo,
                ["code_verifier"] = Verificador,
            }
        );
        await Task.Delay(TimeSpan.FromSeconds(2.5));
        Assert.False(await ActivoAsync(Acceso(tokens)));
    }

    [Theory]
    [InlineData("bloqueo")]
    [InlineData("cambio de password")]
    public async Task Bloquear_o_cambiar_password_desactiva_los_tokens(string caso)
    {
        var nombre = await sso.RegistrarAsync();
        var tokens = await TokensAsync(nombre);
        Assert.True((await IntrospeccionarAsync(Acceso(tokens))).Json.GetProperty("active").GetBoolean());
        if (caso == "bloqueo")
            await sso.ModificarAsync(nombre, s => s.SetProperty(u => u.Blocked, true));
        else
            await sso.Navegador()
                .EnviarAsync(
                    "/Cuenta/CambiarPassword",
                    new()
                    {
                        ["Identificador"] = nombre,
                        ["Actual"] = SsoFactory.Password,
                        ["Nueva"] = "otra-clave-bien-larga",
                    }
                );
        await AssertInactivoAsync(Acceso(tokens));
    }

    [Fact]
    public async Task Refresh_token_rota()
    {
        var tokens = await TokensAsync(await sso.RegistrarAsync());
        var anterior = tokens.GetProperty("refresh_token").GetString()!;
        var (estado, nuevos) = await PostAsync(
            "/connect/token",
            new()
            {
                ["grant_type"] = "refresh_token",
                ["client_id"] = "app",
                ["refresh_token"] = anterior,
            }
        );
        Assert.Equal(HttpStatusCode.OK, estado);
        Assert.NotEqual(anterior, nuevos.GetProperty("refresh_token").GetString());
        Assert.Equal("api", Carga(Acceso(nuevos)).GetProperty("aud").GetString());
    }

    [Fact]
    public async Task Limpieza_borra_los_caducados_y_conserva_los_vigentes()
    {
        var (viejo, reciente) = (await sso.RegistrarAsync(), await sso.RegistrarAsync());
        await TokensAsync(viejo);
        await TokensAsync(reciente);
        var (idViejo, idReciente) = ((await sso.LeerAsync(viejo)).Guid.ToString(), (await sso.LeerAsync(reciente)).Guid.ToString());
        await using var db = sso.CrearContexto();
        var tokens = db.Set<OpenIddictEntityFrameworkCoreToken>();
        var antes = await tokens.CountAsync(t => t.Subject == idReciente);
        await tokens
            .Where(t => t.Subject == idViejo)
            .ExecuteUpdateAsync(s =>
                s.SetProperty(t => t.CreationDate, DateTime.UtcNow.AddDays(-30))
                    .SetProperty(t => t.ExpirationDate, DateTime.UtcNow.AddDays(-16))
            );

        await using var ambito = sso.Services.CreateAsyncScope();
        await LimpiezaTokens.LimpiarAsync(ambito.ServiceProvider);
        Assert.Equal(0, await tokens.CountAsync(t => t.Subject == idViejo));
        Assert.Equal(antes, await tokens.CountAsync(t => t.Subject == idReciente));
    }
}
