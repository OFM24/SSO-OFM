using System.Net;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Sso.Api.Servicios;

namespace Sso.Api.Tests;

public class AjustesRemotosTests
{
    private const string Clave = "clave-de-prueba";

    private static async Task<WebApplication> IniciarAppConfigAsync()
    {
        var app = WebApplication.Create();
        app.Urls.Add("http://127.0.0.1:0");
        app.MapGet("/api/v1/config", (HttpContext http) =>
        {
            if (http.Request.Headers["X-Api-Key"] != Clave)
                return Results.Unauthorized();
            http.Response.Headers.ETag = "\"1\"";
            return Results.Text(
                """
                {"proyecto":"sso","entorno":"prod","flags":{},
                 "valores":{"ConnectionStrings:SsoConnection":"remota","Sso:PasswordVigenciaDias":30,"Sso:MaximoIntentos":3,"Sso:Clientes":[{"ClientId":"web","RedirectUris":["https://a.example.com/cb"]}]}}
                """,
                "application/json"
            );
        });
        await app.StartAsync();
        return app;
    }

    private static ConfigurationManager Configurar(string url, string clave, params string[] args)
    {
        var configuracion = new ConfigurationManager();
        configuracion.AddInMemoryCollection(
            new Dictionary<string, string?>
            {
                ["Sso:PasswordVigenciaDias"] = "90",
                ["APPCONFIG_URL"] = url,
                ["APPCONFIG_KEY"] = clave,
            }
        );
        configuracion.AddAjustesRemotos(args);
        return configuracion;
    }

    [Fact]
    public async Task AppConfig_manda_sobre_appsettings_y_los_argumentos_sobre_AppConfig()
    {
        await using var servidor = await IniciarAppConfigAsync();
        using var configuracion = Configurar(servidor.Urls.Single(), Clave, "--Sso:MaximoIntentos=7");
        Assert.Equal("remota", configuracion.GetConnectionString("SsoConnection"));
        Assert.Equal("30", configuracion["Sso:PasswordVigenciaDias"]);
        Assert.Equal("7", configuracion["Sso:MaximoIntentos"]);
        Assert.Equal(
            "https://a.example.com/cb",
            Assert.Single(configuracion.GetSection("Sso").Get<SsoOptions>()!.Clientes).RedirectUris.Single()
        );
    }

    [Fact]
    public async Task No_arranca_si_AppConfig_rechaza_la_clave()
    {
        await using var servidor = await IniciarAppConfigAsync();
        var error = Assert.Throws<HttpRequestException>(() => Configurar(servidor.Urls.Single(), "otra"));
        Assert.Equal(HttpStatusCode.Unauthorized, error.StatusCode);
    }

    [Fact]
    public void Sin_APPCONFIG_URL_no_cambia_nada()
    {
        using var configuracion = Configurar("", "");
        Assert.Equal("90", configuracion["Sso:PasswordVigenciaDias"]);
    }
}
