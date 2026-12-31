using System.Net;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;

namespace Sso.Cliente.Tests;

/// <summary>El aviso de cierre lo puede enviar cualquiera: solo debe valer el que firma el SSO para esta aplicación.</summary>
public sealed class CierreTests : IAsyncLifetime
{
    private const string Emisor = "https://sso.test/",
        Aplicacion = "una-app";
    private static readonly Guid Usuario = Guid.NewGuid();
    private readonly RsaSecurityKey _clave = new(RSA.Create(2048)) { KeyId = "k1" };
    private readonly List<CierreSso> _cerradas = [];
    private WebApplication _app = null!;

    public async Task InitializeAsync()
    {
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder
            .Services.AddAuthentication()
            .AddCookie("sesion")
            .AddAccesoSso(
                new()
                {
                    Authority = Emisor,
                    ClientId = Aplicacion,
                    ClientSecret = "secreto",
                    Proteccion = new EphemeralDataProtectionProvider(),
                    EsquemaSesion = "sesion",
                    AlEntrar = _ => Task.FromResult("/"),
                }
            );
        var configuracion = new OpenIdConnectConfiguration { Issuer = Emisor };
        configuracion.SigningKeys.Add(_clave);
        builder.Services.Configure<OpenIdConnectOptions>(AccesoSso.Esquema, o =>
            o.ConfigurationManager = new StaticConfigurationManager<OpenIdConnectConfiguration>(configuracion)
        );
        _app = builder.Build();
        _app.MapCierreSso(
            (_, cierre) =>
            {
                _cerradas.Add(cierre);
                return Task.CompletedTask;
            }
        );
        await _app.StartAsync();
    }

    public async Task DisposeAsync() => await _app.DisposeAsync();

    [Fact]
    public async Task Vale_el_que_firma_el_SSO_para_esta_aplicacion()
    {
        Assert.Equal(HttpStatusCode.OK, await AvisarAsync(Firmar(_ => { })));
        Assert.Equal(new CierreSso("sesion-1", Usuario), Assert.Single(_cerradas));
    }

    [Fact]
    public async Task Basta_con_la_sesion_o_con_el_usuario()
    {
        Assert.Equal(HttpStatusCode.OK, await AvisarAsync(Firmar(t => t.Claims.Remove("sub"))));
        Assert.Equal(HttpStatusCode.OK, await AvisarAsync(Firmar(t => t.Claims.Remove("sid"))));
        Assert.Equal([new("sesion-1", null), new(null, Usuario)], _cerradas);
    }

    public static TheoryData<string, Action<SecurityTokenDescriptor>> Ataques =>
        new()
        {
            { "un token de identidad", t => t.TokenType = "JWT" },
            { "sin el evento", t => t.Claims.Remove("events") },
            { "con otro evento", t => t.Claims["events"] = new Dictionary<string, object> { ["otro"] = new Dictionary<string, object>() } },
            { "con nonce", t => t.Claims["nonce"] = "x" },
            { "para otra aplicación", t => t.Audience = "otra-app" },
            { "de otro emisor", t => t.Issuer = "https://otro.test/" },
            { "caducado", t => (t.NotBefore, t.Expires) = (DateTime.UtcNow.AddMinutes(-5), DateTime.UtcNow.AddMinutes(-1)) },
            { "sin firma", t => t.SigningCredentials = null },
            {
                "firmado por otro",
                t => t.SigningCredentials = new(new RsaSecurityKey(RSA.Create(2048)) { KeyId = "k1" }, SecurityAlgorithms.RsaSha256)
            },
            {
                "con una clave compartida",
                t => t.SigningCredentials = new(new SymmetricSecurityKey(new byte[32]) { KeyId = "k1" }, SecurityAlgorithms.HmacSha256)
            },
            {
                "sin sesión ni usuario",
                t =>
                {
                    t.Claims.Remove("sid");
                    t.Claims.Remove("sub");
                }
            },
        };

    [Theory]
    [MemberData(nameof(Ataques), DisableDiscoveryEnumeration = true)]
    public async Task No_vale(string caso, Action<SecurityTokenDescriptor> cambio)
    {
        Assert.True(await AvisarAsync(Firmar(cambio)) == HttpStatusCode.BadRequest, caso);
        Assert.Empty(_cerradas);
    }

    [Fact]
    public async Task No_vale_algo_que_no_es_un_token()
    {
        Assert.Equal(HttpStatusCode.BadRequest, await AvisarAsync("inventado"));
        Assert.Equal(HttpStatusCode.BadRequest, await AvisarAsync(""));
        Assert.Equal(HttpStatusCode.BadRequest, (await _app.GetTestClient().PostAsync("/api/sso/cierre", null)).StatusCode);
    }

    private async Task<HttpStatusCode> AvisarAsync(string token)
    {
        using var formulario = new FormUrlEncodedContent([new("logout_token", token)]);
        return (await _app.GetTestClient().PostAsync("/api/sso/cierre", formulario)).StatusCode;
    }

    private string Firmar(Action<SecurityTokenDescriptor> cambio)
    {
        var token = new SecurityTokenDescriptor
        {
            Issuer = Emisor,
            Audience = Aplicacion,
            TokenType = "logout+jwt",
            Expires = DateTime.UtcNow.AddMinutes(2),
            SigningCredentials = new(_clave, SecurityAlgorithms.RsaSha256),
            Claims = new Dictionary<string, object>
            {
                ["sub"] = Usuario.ToString(),
                ["sid"] = "sesion-1",
                ["events"] = new Dictionary<string, object>
                {
                    ["http://schemas.openid.net/event/backchannel-logout"] = new Dictionary<string, object>(),
                },
            },
        };
        cambio(token);
        return new JsonWebTokenHandler().CreateToken(token);
    }
}
