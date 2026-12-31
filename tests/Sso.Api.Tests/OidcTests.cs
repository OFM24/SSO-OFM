using System.Buffers.Text;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.WebUtilities;

namespace Sso.Api.Tests;

public class OidcTests(SsoFactory sso) : IClassFixture<SsoFactory>
{
    private const string Verificador = "verificador-pkce-de-prueba-con-longitud-suficiente-0123456789";

    private static string Autorizar(string extra = "", bool pkce = true)
    {
        var reto = Base64Url.EncodeToString(SHA256.HashData(Encoding.ASCII.GetBytes(Verificador)));
        return "/connect/authorize?client_id=web&response_type=code&state=abc&scope=openid%20profile%20email%20roles%20offline_access"
            + $"&redirect_uri={Uri.EscapeDataString(SsoFactory.RedirectUri)}"
            + (pkce ? $"&code_challenge={reto}&code_challenge_method=S256" : "")
            + extra;
    }

    private static async Task<(HttpStatusCode, JsonElement)> TokenAsync(HttpClient http, Dictionary<string, string> campos)
    {
        var respuesta = await http.PostAsync("/connect/token", new FormUrlEncodedContent(campos));
        return (respuesta.StatusCode, await respuesta.Content.ReadFromJsonAsync<JsonElement>());
    }

    private static Dictionary<string, string> Codigo(string codigo, string verificador = Verificador) =>
        new()
        {
            ["grant_type"] = "authorization_code",
            ["client_id"] = "web",
            ["code"] = codigo,
            ["redirect_uri"] = SsoFactory.RedirectUri,
            ["code_verifier"] = verificador,
        };

    private static Dictionary<string, string> Refresco(string token) =>
        new()
        {
            ["grant_type"] = "refresh_token",
            ["client_id"] = "web",
            ["refresh_token"] = token,
        };

    /// <summary>Recorre authorize, login y vuelta a authorize como un navegador; devuelve el código.</summary>
    private async Task<(HttpClient Web, string Codigo)> ObtenerCodigoAsync(string nombre, string extra = "")
    {
        var web = sso.Navegador();
        var login = (await web.GetAsync(Autorizar(extra))).Headers.Location!;
        Assert.Contains("/Cuenta/Login", login.ToString());
        var vuelta = await web.LoginAsync(nombre, SsoFactory.Password, login.PathAndQuery);
        var final = (await web.GetAsync(vuelta.Headers.Location)).Headers.Location!;
        Assert.StartsWith(SsoFactory.RedirectUri, final.ToString());
        var parametros = QueryHelpers.ParseQuery(final.Query);
        Assert.Equal("abc", parametros["state"]);
        return (web, parametros["code"]!);
    }

    [Theory]
    [InlineData("")]
    [InlineData("&prompt=login")]
    public async Task Flujo_completo_con_PKCE_userinfo_y_refresh(string extra)
    {
        var nombre = await sso.RegistrarAsync();
        var (web, codigo) = await ObtenerCodigoAsync(nombre, extra);
        var (estado, tokens) = await TokenAsync(web, Codigo(codigo));
        Assert.Equal(HttpStatusCode.OK, estado);

        var carga = Encoding.UTF8.GetString(Base64Url.DecodeFromChars(tokens.GetProperty("access_token").GetString()!.Split('.')[1]));
        Assert.Contains("\"role\":\"Usuario\"", carga);
        Assert.DoesNotContain("sso_sello", carga);

        var peticion = new HttpRequestMessage(HttpMethod.Get, "/connect/userinfo");
        peticion.Headers.Authorization = new AuthenticationHeaderValue("Bearer", tokens.GetProperty("access_token").GetString());
        var info = await (await web.SendAsync(peticion)).Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal((await sso.LeerAsync(nombre)).Guid.ToString(), info.GetProperty("sub").GetString());
        Assert.Equal(nombre + "@example.com", info.GetProperty("email").GetString());

        Assert.Equal(HttpStatusCode.OK, (await TokenAsync(web, Refresco(tokens.GetProperty("refresh_token").GetString()!))).Item1);
    }

    [Fact]
    public async Task Refresh_se_rechaza_si_el_usuario_se_bloquea()
    {
        var nombre = await sso.RegistrarAsync();
        var (web, codigo) = await ObtenerCodigoAsync(nombre);
        var (_, tokens) = await TokenAsync(web, Codigo(codigo));
        await sso.ModificarAsync(nombre, s => s.SetProperty(u => u.Blocked, true));
        var (estado, error) = await TokenAsync(web, Refresco(tokens.GetProperty("refresh_token").GetString()!));
        Assert.Equal((HttpStatusCode.BadRequest, "invalid_grant"), (estado, error.GetProperty("error").GetString()));
    }

    [Fact]
    public async Task Codigo_con_verificador_PKCE_incorrecto_se_rechaza()
    {
        var (web, codigo) = await ObtenerCodigoAsync(await sso.RegistrarAsync());
        Assert.Equal(HttpStatusCode.BadRequest, (await TokenAsync(web, Codigo(codigo, new string('x', 50)))).Item1);
    }

    [Fact]
    public async Task Authorize_exige_PKCE_y_respeta_prompt_none()
    {
        var sinPkce = await sso.Navegador().GetAsync(Autorizar(pkce: false));
        Assert.Equal(HttpStatusCode.BadRequest, sinPkce.StatusCode);
        Assert.Contains("code_challenge", await sinPkce.Content.ReadAsStringAsync());
        var sinSesion = await sso.Navegador().GetAsync(Autorizar("&prompt=none"));
        Assert.Contains("error=login_required", sinSesion.Headers.Location!.Query);
    }

    [Fact]
    public async Task Client_credentials_exige_el_secreto()
    {
        Dictionary<string, string> Campos(string secreto) =>
            new()
            {
                ["grant_type"] = "client_credentials",
                ["client_id"] = "servicio",
                ["client_secret"] = secreto,
            };
        Assert.Equal(HttpStatusCode.OK, (await TokenAsync(sso.Navegador(), Campos("secreto-de-prueba"))).Item1);
        Assert.Equal(HttpStatusCode.Unauthorized, (await TokenAsync(sso.Navegador(), Campos("otro"))).Item1);
    }

    [Theory]
    [InlineData("https://malo.example.net/robo")]
    [InlineData("https://app.example.com/callback/")]
    [InlineData("https://app.example.com/callback?x=1")]
    [InlineData("https://app.example.com/Callback")]
    [InlineData("https://app.example.com.malo.example.net/callback")]
    [InlineData("https://app.example.com:8443/callback")]
    public async Task El_codigo_solo_se_entrega_en_la_URL_registrada(string uri)
    {
        var web = sso.Navegador();
        await web.LoginAsync(await sso.RegistrarAsync(), SsoFactory.Password);
        var respuesta = await web.GetAsync(Autorizar().Replace(Uri.EscapeDataString(SsoFactory.RedirectUri), Uri.EscapeDataString(uri)));
        Assert.Equal((HttpStatusCode.BadRequest, null), (respuesta.StatusCode, respuesta.Headers.Location));
    }
}
