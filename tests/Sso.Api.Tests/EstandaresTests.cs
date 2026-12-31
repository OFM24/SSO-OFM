using System.Buffers.Text;
using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Sso.Api.Adaptadores;
using Sso.Api.Servicios;
using Sso.Domain;

namespace Sso.Api.Tests;

public class EstandaresTests(SsoFactory sso) : IClassFixture<SsoFactory>
{
    private const string Verificador = "verificador-pkce-de-prueba-con-longitud-suficiente-0123456789";

    internal static string Autorizar(
        string cliente,
        string scope = "openid profile offline_access",
        string uri = SsoFactory.RedirectUri,
        string extra = ""
    ) =>
        QueryHelpers.AddQueryString(
            "/connect/authorize",
            new Dictionary<string, string?>
            {
                ["client_id"] = cliente,
                ["response_type"] = "code",
                ["scope"] = scope,
                ["redirect_uri"] = uri,
                ["code_challenge_method"] = "S256",
                ["code_challenge"] = Base64Url.EncodeToString(SHA256.HashData(Encoding.ASCII.GetBytes(Verificador))),
            }
        ) + extra;

    internal static async Task<JsonElement> TokenAsync(
        HttpClient web,
        string cliente,
        Dictionary<string, string> campos,
        string? secreto = null
    )
    {
        campos["client_id"] = cliente;
        if (secreto is not null)
            campos["client_secret"] = secreto;
        return await (await web.PostAsync("/connect/token", new FormUrlEncodedContent(campos))).Content.ReadFromJsonAsync<JsonElement>();
    }

    private static async Task<JsonElement> CanjearAsync(HttpClient web, string cliente, Uri vuelta, string? secreto = null) =>
        await TokenAsync(
            web,
            cliente,
            new()
            {
                ["grant_type"] = "authorization_code",
                ["code"] = QueryHelpers.ParseQuery(vuelta.Query)["code"].ToString(),
                ["redirect_uri"] = SsoFactory.RedirectUri,
                ["code_verifier"] = Verificador,
            },
            secreto
        );

    internal static async Task<JsonElement> EntrarEnAsync(
        HttpClient web,
        string cliente,
        string scope = "openid profile offline_access",
        string? secreto = null
    ) => await CanjearAsync(web, cliente, (await web.GetAsync(Autorizar(cliente, scope))).Headers.Location!, secreto);

    internal static Dictionary<string, string> Refresco(JsonElement tokens) =>
        new() { ["grant_type"] = "refresh_token", ["refresh_token"] = tokens.GetProperty("refresh_token").GetString()! };

    internal static string? Error(JsonElement respuesta) => respuesta.TryGetProperty("error", out var error) ? error.GetString() : null;

    internal static JsonElement Claims(JsonElement tokens, string cual = "access_token") =>
        JsonSerializer.Deserialize<JsonElement>(Base64Url.DecodeFromChars(tokens.GetProperty(cual).GetString()!.Split('.')[1]));

    private async Task<(string Nombre, HttpClient Web)> UsuarioAsync()
    {
        var (nombre, web) = (await sso.RegistrarAsync(), sso.Navegador());
        await web.LoginAsync(nombre, SsoFactory.Password);
        return (nombre, web);
    }

    private async Task<HttpClient> AdminAsync()
    {
        var admin = sso.Navegador();
        await admin.LoginAsync("admin", SsoFactory.AdminPassword);
        if ((await sso.LeerAsync("admin")) is { MfaActivo: false })
            _secretoAdmin = (await SsoFactory.ActivarMfaAsync(admin)).Secreto;
        else
        {
            await sso.OlvidarPasoTotpAsync("admin");
            await admin.EnviarAsync("/Cuenta/Mfa", new() { ["Codigo"] = SsoFactory.CodigoTotp(_secretoAdmin) });
        }
        return admin;
    }

    private static byte[] _secretoAdmin = [];

    internal static async Task<HttpResponseMessage> EnviarAsync(
        HttpClient web,
        string pagina,
        string accion,
        Dictionary<string, string> campos
    ) => await web.PostAsync(QueryHelpers.AddQueryString(pagina, "handler", accion), await web.FormularioAsync(pagina, campos));

    [Fact]
    public async Task El_descubrimiento_anuncia_jwks_json_PKCE_y_solo_firma_asimetrica()
    {
        var web = sso.Navegador();
        var doc = await web.GetFromJsonAsync<JsonElement>("/.well-known/openid-configuration");
        Assert.EndsWith("/.well-known/jwks.json", doc.GetProperty("jwks_uri").GetString());
        Assert.Equal(["S256"], doc.GetProperty("code_challenge_methods_supported").EnumerateArray().Select(x => x.GetString()));
        Assert.Equal(["RS256"], doc.GetProperty("id_token_signing_alg_values_supported").EnumerateArray().Select(x => x.GetString()));
        Assert.True(doc.GetProperty("backchannel_logout_supported").GetBoolean());

        var clave = Assert.Single((await web.GetFromJsonAsync<JsonElement>("/.well-known/jwks.json")).GetProperty("keys").EnumerateArray());
        Assert.False(clave.TryGetProperty("d", out _)); // Solo la parte pública.
        Assert.Equal(HttpStatusCode.OK, (await web.GetAsync("/.well-known/jwks")).StatusCode);

        var (_, usuario) = await UsuarioAsync();
        var tokens = await EntrarEnAsync(usuario, "web");
        var valido = await new JsonWebTokenHandler().ValidateTokenAsync(
            tokens.GetProperty("access_token").GetString(),
            new()
            {
                IssuerSigningKey = JsonWebKey.Create(clave.GetRawText()),
                ValidIssuer = doc.GetProperty("issuer").GetString(),
                ValidateAudience = false,
            }
        );
        Assert.True(valido.IsValid);
        Assert.InRange(tokens.GetProperty("expires_in").GetInt32(), 5 * 60, 15 * 60);
    }

    [Theory]
    [InlineData("https://app.example.com/callback/")]
    [InlineData("https://app.example.com/callback?x=1")]
    [InlineData("https://app.example.com/Callback")]
    [InlineData("https://otra.app.example.com/callback")]
    [InlineData("https://app.example.com.malo.com/callback")]
    [InlineData("https://app.example.com:8443/callback")]
    public async Task La_URL_de_vuelta_debe_coincidir_exactamente(string uri)
    {
        var respuesta = await sso.Navegador().GetAsync(Autorizar("web", uri: uri));
        Assert.Equal((HttpStatusCode.BadRequest, null), (respuesta.StatusCode, respuesta.Headers.Location));
    }

    [Fact]
    public async Task Reutilizar_un_refresh_token_cierra_la_sesion_en_todas_las_aplicaciones()
    {
        var (nombre, web) = await UsuarioAsync();
        var (una, otra) = (await EntrarEnAsync(web, "web"), await EntrarEnAsync(web, "web"));
        var renovado = await TokenAsync(web, "web", Refresco(una));
        Assert.Null(Error(renovado));
        Assert.NotEqual(una.GetProperty("refresh_token").GetString(), renovado.GetProperty("refresh_token").GetString());

        Assert.Equal("invalid_grant", Error(await TokenAsync(sso.Navegador(), "web", Refresco(una)))); // El ladrón, justo después.
        Assert.Equal("invalid_grant", Error(await TokenAsync(web, "web", Refresco(renovado))));
        Assert.Equal("invalid_grant", Error(await TokenAsync(web, "web", Refresco(otra)))); // Otra aplicación, misma sesión.
        Assert.DoesNotContain(nombre, await web.GetStringAsync("/")); // La cookie del SSO tampoco vale.

        await using var db = sso.CrearContexto();
        var guid = (await sso.LeerAsync(nombre)).Guid;
        Assert.Equal(1, await db.Alertas.CountAsync(a => a.UsuarioGuid == guid && a.Tipo == TipoAlerta.RefreshTokenReutilizado));
        Assert.Equal(1, await db.Auditoria.CountAsync(a => a.UsuarioGuid == guid && a.Tipo == TipoEvento.RefreshTokenReutilizado));
    }

    [Fact]
    public async Task Una_password_con_PBKDF2_pasa_a_Argon2id_al_entrar()
    {
        var nombre = await sso.RegistrarAsync();
        var antiguo = new PasswordHasher<Usuario>().HashPassword(null!, SsoFactory.Password);
        await sso.ModificarAsync(nombre, s => s.SetProperty(u => u.PasswordHash, antiguo));
        for (var i = 0; i < 2; i++)
            Assert.Equal("/", (await sso.Navegador().LoginAsync(nombre, SsoFactory.Password)).Headers.Location!.ToString());
        Assert.StartsWith("$argon2id$", (await sso.LeerAsync(nombre)).PasswordHash);
    }

    [Fact]
    public async Task Una_aplicacion_externa_necesita_el_permiso_del_usuario_y_lo_pierde_si_lo_retira()
    {
        var (_, web) = await UsuarioAsync();
        var peticion = Autorizar("externa", "openid profile email offline_access");
        Assert.Contains("error=consent_required", (await web.GetAsync(peticion + "&prompt=none")).Headers.Location!.Query);
        var pagina = (await web.GetAsync(peticion)).Headers.Location!.ToString();
        Assert.StartsWith("/Cuenta/Consentimiento", pagina);
        var html = await (await web.GetAsync(pagina)).TextoAsync();
        Assert.Contains("Tu dirección de email", html);
        Assert.Contains("https://app.example.com", html);

        var no = await web.EnviarAsync(pagina, new() { ["Aceptar"] = "false" });
        Assert.Contains("error=access_denied", (await web.GetAsync(no.Headers.Location)).Headers.Location!.Query);
        var si = await web.EnviarAsync(pagina, new() { ["Aceptar"] = "true" });
        var tokens = await CanjearAsync(web, "externa", (await web.GetAsync(si.Headers.Location)).Headers.Location!);
        Assert.Null(Error(tokens));

        // No vuelve a preguntar por lo mismo ni por menos, salvo que la aplicación lo pida.
        Assert.StartsWith(
            SsoFactory.RedirectUri,
            (await web.GetAsync(Autorizar("externa", "openid profile"))).Headers.Location!.ToString()
        );
        var otraVez = (await web.GetAsync(peticion + "&prompt=consent")).Headers.Location!.ToString();
        Assert.StartsWith("/Cuenta/Consentimiento", otraVez);
        si = await web.EnviarAsync(otraVez, new() { ["Aceptar"] = "true" });
        Assert.StartsWith(SsoFactory.RedirectUri, (await web.GetAsync(si.Headers.Location)).Headers.Location!.ToString()); // Sin bucle.

        var renovado = await TokenAsync(web, "externa", Refresco(tokens));
        Assert.Null(Error(renovado));
        await web.EnviarAsync("/Cuenta/Aplicaciones", new() { ["id"] = "externa" });
        Assert.Equal("invalid_grant", Error(await TokenAsync(web, "externa", Refresco(renovado))));
        Assert.StartsWith("/Cuenta/Consentimiento", (await web.GetAsync(peticion)).Headers.Location!.ToString());
    }

    [Theory]
    [InlineData("https://malo.example.com/connect/authorize?client_id=externa")]
    [InlineData("//malo.example.com/connect/authorize?client_id=externa")]
    [InlineData("/Cuenta/Sesiones?client_id=externa")]
    [InlineData("/connect/authorize?client_id=externa&redirect_uri=https://malo.example.com")]
    public async Task El_consentimiento_solo_vuelve_a_una_peticion_valida(string returnUrl)
    {
        var (_, web) = await UsuarioAsync();
        Assert.Equal(
            HttpStatusCode.BadRequest,
            (await web.GetAsync(QueryHelpers.AddQueryString("/Cuenta/Consentimiento", "returnUrl", returnUrl))).StatusCode
        );
    }

    [Fact]
    public async Task Los_scopes_no_autorizados_se_rechazan()
    {
        var (_, web) = await UsuarioAsync();
        var respuesta = await web.GetAsync(Autorizar("externa", "openid roles"));
        Assert.Contains("invalid_", respuesta.Headers.Location?.Query ?? await respuesta.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task Un_administrador_registra_una_aplicacion_y_sus_roles_viajan_en_el_token()
    {
        var admin = await AdminAsync();
        var id = "crm-" + Guid.NewGuid().ToString("N")[..8];
        Dictionary<string, string> Campos(string uri) =>
            new()
            {
                ["ClientId"] = id,
                ["Nombre"] = "CRM",
                ["Confidencial"] = "true",
                ["RedirectUris"] = uri,
                ["Scopes"] = "roles",
            };
        Assert.Contains(
            "comodines",
            await (await EnviarAsync(admin, "/Admin/Aplicacion", "Guardar", Campos("https://*.example.com/callback"))).TextoAsync()
        );
        var html = await (await EnviarAsync(admin, "/Admin/Aplicacion", "Guardar", Campos(SsoFactory.RedirectUri))).TextoAsync();
        var secreto = Regex.Match(html, "id=\"secreto\">([^<]+)").Groups[1].Value;
        Assert.Equal(43, secreto.Length);
        Assert.DoesNotContain(secreto, await admin.GetStringAsync("/Admin/Aplicacion/" + id)); // Solo se muestra una vez.
        await using (var db = sso.CrearContexto())
            Assert.Equal(
                0,
                await db
                    .Database.SqlQuery<int>($"SELECT COUNT(*) AS Value FROM OpenIddictApplications WHERE ClientSecret = {secreto}")
                    .SingleAsync()
            );

        foreach (var rol in new[] { "editor", "lector" })
            await EnviarAsync(admin, "/Admin/Aplicacion/" + id, "CrearRol", new() { ["NombreRol"] = rol });
        var (nombre, web) = await UsuarioAsync();
        var ficha = "/Admin/Usuario/" + (await sso.LeerAsync(nombre)).Guid;
        var editor = Regex.Match(await admin.GetStringAsync(ficha), "value=\"([0-9a-f-]{36})\"[^>]*/> editor").Groups[1].Value;
        await EnviarAsync(admin, ficha, "Roles", new() { ["Rol"] = "Usuario", ["RolesAplicacion"] = editor });

        var tokens = await EntrarEnAsync(web, id, "openid roles", secreto);
        Assert.Equal(
            ("editor", "Usuario"),
            (Claims(tokens).GetProperty("roles_aplicacion").GetString(), Claims(tokens, "id_token").GetProperty("role").GetString())
        );
        Assert.False(Claims(await EntrarEnAsync(web, "web", "openid roles")).TryGetProperty("roles_aplicacion", out _)); // Otra aplicación no los ve.

        // El secreto nuevo sustituye al anterior; guardar otros cambios no lo toca.
        html = await (await EnviarAsync(admin, "/Admin/Aplicacion/" + id, "RenovarSecreto", [])).TextoAsync();
        var nuevo = Regex.Match(html, "id=\"secreto\">([^<]+)").Groups[1].Value;
        await EnviarAsync(admin, "/Admin/Aplicacion/" + id, "Guardar", Campos(SsoFactory.RedirectUri));
        Assert.Equal("invalid_client", Error(await EntrarEnAsync(web, id, "openid roles", secreto)));
        Assert.Null(Error(await EntrarEnAsync(web, id, "openid roles", nuevo)));

        await EnviarAsync(admin, "/Admin/Aplicacion/" + id, "Borrar", []);
        Assert.Equal(HttpStatusCode.BadRequest, (await web.GetAsync(Autorizar(id))).StatusCode);
        Assert.Contains("intacto", await (await admin.EnviarAsync("/Admin/Auditoria", [])).TextoAsync());
        await using var final = sso.CrearContexto();
        Assert.True(
            await final.Auditoria.CountAsync(e =>
                e.Tipo == TipoEvento.AdministracionAplicacion && e.ActorGuid != null && e.Detalle!.Contains(id)
            ) >= 6
        );
    }

    [Theory]
    [InlineData("/Admin/Aplicaciones")]
    [InlineData("/Admin/Aplicacion")]
    [InlineData("/Admin/Usuarios")]
    [InlineData("/Admin/Empresas")]
    [InlineData("/Admin/Auditoria")]
    public async Task El_panel_solo_lo_ve_un_administrador(string pagina)
    {
        Assert.Contains("/Cuenta/Login", (await sso.Navegador().GetAsync(pagina)).Headers.Location!.ToString());
        var (_, web) = await UsuarioAsync();
        Assert.Equal(HttpStatusCode.Forbidden, (await web.GetAsync(pagina)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await (await AdminAsync()).GetAsync(pagina)).StatusCode);
    }

    [Fact]
    public async Task Al_cerrar_la_sesion_se_avisa_a_las_aplicaciones_con_un_token_firmado()
    {
        var recibidos = new List<string>();
        var receptor = new Receptor(recibidos);
        await using var app = sso.WithWebHostBuilder(b =>
        {
            b.UseSetting("Sso:Issuer", "https://localhost/");
            b.UseSetting("Sso:Clientes:0:LogoutUri", "https://app.example.com/logout");
            b.ConfigureTestServices(s =>
                s.AddHostedService<AvisosCierre>()
                    .AddHttpClient(NotificadorCierre.Cliente)
                    .ConfigurePrimaryHttpMessageHandler(() => receptor)
            );
        });
        var (nombre, web) = (await sso.RegistrarAsync(), SsoFactory.Navegador(app));
        await web.LoginAsync(nombre, SsoFactory.Password);
        var tokens = await EntrarEnAsync(web, "web");
        await web.PostAsync("/Cuenta/Logout", await web.FormularioAsync("/", []));
        for (var i = 0; i < 100 && recibidos.Count == 0; i++)
            await Task.Delay(100);

        var clave = (await web.GetFromJsonAsync<JsonElement>("/.well-known/jwks.json")).GetProperty("keys")[0].GetRawText();
        var valido = await new JsonWebTokenHandler().ValidateTokenAsync(
            Assert.Single(recibidos),
            new()
            {
                IssuerSigningKey = JsonWebKey.Create(clave),
                ValidIssuer = "https://localhost/",
                ValidAudience = "web",
                ValidTypes = ["logout+jwt"],
            }
        );
        Assert.True(valido.IsValid, valido.Exception?.Message);
        var id = Claims(tokens, "id_token");
        Assert.Equal(
            (id.GetProperty("sub").GetString(), id.GetProperty("sid").GetString()),
            ((string)valido.Claims["sub"], (string)valido.Claims["sid"])
        );
        Assert.Contains("backchannel-logout", valido.Claims["events"].ToString());
        Assert.False(valido.Claims.ContainsKey("nonce"));
        Assert.Equal("invalid_grant", Error(await TokenAsync(web, "web", Refresco(tokens))));
        await using var db = sso.CrearContexto();
        for (var i = 0; i < 50 && !await db.ParticipantesSesion.AnyAsync(p => p.AvisadoEn != null); i++)
            await Task.Delay(100);
        Assert.Equal(1, (await db.ParticipantesSesion.SingleAsync()).Intentos);
    }

    private sealed class Receptor(List<string> recibidos) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage peticion, CancellationToken ct)
        {
            Assert.Equal("https://app.example.com/logout", peticion.RequestUri!.ToString());
            recibidos.Add(QueryHelpers.ParseQuery(await peticion.Content!.ReadAsStringAsync(ct))["logout_token"].ToString());
            return new HttpResponseMessage(HttpStatusCode.OK);
        }
    }

    [Fact]
    public async Task Una_passkey_se_registra_y_abre_sesion_sin_password()
    {
        var (nombre, web) = await UsuarioAsync();
        var movil = new AutenticadorFalso();
        async Task<JsonElement> PasskeyAsync(HttpClient http, string pagina, string accion, Dictionary<string, string> campos) =>
            await (await EnviarAsync(http, pagina, accion, campos)).Content.ReadFromJsonAsync<JsonElement>();

        Assert.NotNull(Error(await PasskeyAsync(web, "/Cuenta/Passkeys", "Preparar", new() { ["Password"] = "incorrecta" })));
        var opciones = (await PasskeyAsync(web, "/Cuenta/Passkeys", "Preparar", new() { ["Password"] = SsoFactory.Password }))
            .GetProperty("opciones")
            .GetString()!;
        var alta = new Dictionary<string, string> { ["Nombre"] = "móvil", ["Respuesta"] = movil.Crear(opciones) };
        Assert.Null(Error(await PasskeyAsync(web, "/Cuenta/Passkeys", "Registrar", new(alta))));
        Assert.NotNull(Error(await PasskeyAsync(web, "/Cuenta/Passkeys", "Registrar", new(alta)))); // El reto ya se usó.
        Assert.Contains("móvil", await (await web.GetAsync("/Cuenta/Passkeys")).TextoAsync());

        async Task<(HttpClient Web, string? Error)> EntrarAsync(Func<string, string> responder)
        {
            var nuevo = sso.Navegador();
            var reto = (await PasskeyAsync(nuevo, "/Cuenta/Login", "PasskeyPreparar", [])).GetProperty("opciones").GetString()!;
            return (nuevo, Error(await PasskeyAsync(nuevo, "/Cuenta/Login", "Passkey", new() { ["Respuesta"] = responder(reto) })));
        }
        var (abierta, error) = await EntrarAsync(r => movil.Firmar(r));
        Assert.Null(error);
        Assert.Contains(nombre, await abierta.GetStringAsync("/"));

        Assert.NotNull((await EntrarAsync(r => movil.Firmar(r, verificado: false))).Error); // Sin PIN ni biometría.
        Assert.NotNull((await EntrarAsync(r => movil.Firmar(r, origen: "https://malo.example.com"))).Error); // Phishing.
        Assert.NotNull((await EntrarAsync(r => movil.Firmar(r, reto: "b3Ryby1yZXRvLWN1YWxxdWllcmE"))).Error);
        Assert.NotNull((await EntrarAsync(r => new AutenticadorFalso(movil.Id).Firmar(r))).Error); // Otra clave privada.
        Assert.NotNull((await EntrarAsync(_ => "{}")).Error);
        Assert.NotNull((await EntrarAsync(_ => "null")).Error);

        await sso.ModificarAsync(nombre, s => s.SetProperty(u => u.Blocked, true));
        Assert.Contains("bloqueada", (await EntrarAsync(r => movil.Firmar(r))).Error);
    }
}
