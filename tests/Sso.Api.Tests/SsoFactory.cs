using System.Net;
using System.Text.RegularExpressions;
using Artifact.Sso.MySql.Context;
using Artifact.Sso.MySql.Entities;
using Artifact.Sso.MySql.Tests;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;

namespace Sso.Api.Tests;

public class SsoFactory : WebApplicationFactory<Program>, IAsyncLifetime
{
    public const string AdminPassword = "clave-de-prueba-inicial";
    public const string Password = "clave-de-prueba-larga";
    public const string RedirectUri = "https://app.example.com/callback";
    private readonly MySqlFixture _bd = new();

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment("Development");
        foreach (var (clave, valor) in new Dictionary<string, string>
        {
            ["ConnectionStrings:SsoConnection"] = _bd.Cadena,
            ["SSO_ADMIN_USER"] = "admin", ["SSO_ADMIN_EMAIL"] = "admin@example.com", ["SSO_ADMIN_PASSWORD"] = AdminPassword,
            ["Sso:PeticionesPorMinuto"] = "1000",
            ["Sso:Clientes:0:ClientId"] = "web", ["Sso:Clientes:0:RedirectUris:0"] = RedirectUri,
            ["Sso:Clientes:1:ClientId"] = "servicio", ["Sso:Clientes:1:ClientSecret"] = "secreto-de-prueba",
            ["Sso:Clientes:2:ClientId"] = "app", ["Sso:Clientes:2:PrimeraParte"] = "true", ["Sso:Clientes:2:Audiencias:0"] = "api",
            ["Sso:Clientes:3:ClientId"] = "api", ["Sso:Clientes:3:ClientSecret"] = "secreto-api", ["Sso:Clientes:3:Introspeccion"] = "true",
            ["Sso:Clientes:4:ClientId"] = "otra-api", ["Sso:Clientes:4:ClientSecret"] = "secreto-otra", ["Sso:Clientes:4:Introspeccion"] = "true",
            ["Sso:Clientes:5:ClientId"] = "app-servidor", ["Sso:Clientes:5:ClientSecret"] = "secreto-app", ["Sso:Clientes:5:PrimeraParte"] = "true"
        }) builder.UseSetting(clave, valor);
    }

    public Task InitializeAsync() => _bd.InitializeAsync();
    async Task IAsyncLifetime.DisposeAsync()
    {
        await base.DisposeAsync();
        await _bd.DisposeAsync();
    }

    public SsoDbContext CrearContexto() => _bd.CrearContexto();

    public HttpClient Navegador() => CreateClient(new() { BaseAddress = new("https://localhost"), AllowAutoRedirect = false });

    /// <summary>Registra un usuario por la web y, si se pide, lo marca como verificado.</summary>
    public async Task<string> RegistrarAsync(bool verificado = true)
    {
        var nombre = "u" + Guid.NewGuid().ToString("N")[..12];
        var respuesta = await Navegador().EnviarAsync("/Cuenta/Registro", new()
        {
            ["NombreUsuario"] = nombre, ["Email"] = nombre + "@example.com", ["Empresa"] = "Acme", ["Password"] = Password
        });
        Assert.Contains("Cuenta creada", await respuesta.TextoAsync());
        if (verificado) await ModificarAsync(nombre, s => s.SetProperty(u => u.Verificado, true));
        return nombre;
    }

    public async Task ModificarAsync(string nombre, System.Linq.Expressions.Expression<Func<Microsoft.EntityFrameworkCore.Query.SetPropertyCalls<Usuario>, Microsoft.EntityFrameworkCore.Query.SetPropertyCalls<Usuario>>> cambio)
    {
        await using var db = CrearContexto();
        Assert.Equal(1, await db.Usuarios.Where(u => u.NombreUsuario == nombre).ExecuteUpdateAsync(cambio));
    }

    public async Task<Usuario> LeerAsync(string nombre)
    {
        await using var db = CrearContexto();
        return await db.Usuarios.Include(u => u.Objeto).SingleAsync(u => u.NombreUsuario == nombre);
    }
}

public static class NavegadorExtensions
{
    /// <summary>Contenido de formulario con el token antifalsificación que hay en la página.</summary>
    public static async Task<FormUrlEncodedContent> FormularioAsync(this HttpClient http, string pagina, Dictionary<string, string> campos)
    {
        var html = await http.GetStringAsync(pagina);
        campos["__RequestVerificationToken"] = Regex.Match(html, "__RequestVerificationToken\" type=\"hidden\" value=\"([^\"]+)").Groups[1].Value;
        return new FormUrlEncodedContent(campos);
    }

    /// <summary>Abre la página y envía su formulario.</summary>
    public static async Task<HttpResponseMessage> EnviarAsync(this HttpClient http, string ruta, Dictionary<string, string> campos) =>
        await http.PostAsync(ruta, await http.FormularioAsync(ruta, campos));

    public static Task<HttpResponseMessage> LoginAsync(this HttpClient http, string usuario, string password, string ruta = "/Cuenta/Login") =>
        http.EnviarAsync(ruta, new() { ["Identificador"] = usuario, ["Password"] = password });

    public static async Task<string> TextoAsync(this HttpResponseMessage respuesta) =>
        WebUtility.HtmlDecode(await respuesta.Content.ReadAsStringAsync());
}
