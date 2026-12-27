using System.Net;
using System.Text.RegularExpressions;
using Artifact.Sso.MySql.Context;
using Sso.Domain;
using Artifact.Sso.MySql.Tests;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Sso.Api.Adaptadores;

namespace Sso.Api.Tests;

public class SsoFactory : WebApplicationFactory<Program>, IAsyncLifetime
{
    public const string AdminPassword = "clave-de-prueba-inicial";
    public const string Password = "clave-de-prueba-larga";
    public const string RedirectUri = "https://app.example.com/callback";
    private readonly MySqlFixture _bd = new();
    public string Cadena => _bd.Cadena;
    public FiltracionesFalsas Filtraciones { get; } = new();

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment("Development");
        foreach (var (clave, valor) in new Dictionary<string, string>
        {
            ["ConnectionStrings:SsoConnection"] = _bd.Cadena,
            ["SSO_ADMIN_USER"] = "admin", ["SSO_ADMIN_EMAIL"] = "admin@example.com", ["SSO_ADMIN_PASSWORD"] = AdminPassword,
            ["Sso:PeticionesPorMinuto"] = "100000", ["Sso:PeticionesGeneralesPorMinuto"] = "100000", ["Sso:UmbralAtaquePorMinuto"] = "100000",
            ["Sso:Clientes:0:ClientId"] = "web", ["Sso:Clientes:0:RedirectUris:0"] = RedirectUri,
            ["Sso:Clientes:1:ClientId"] = "servicio", ["Sso:Clientes:1:ClientSecret"] = "secreto-de-prueba",
            ["Sso:Clientes:2:ClientId"] = "app", ["Sso:Clientes:2:PrimeraParte"] = "true", ["Sso:Clientes:2:Audiencias:0"] = "api",
            ["Sso:Clientes:3:ClientId"] = "api", ["Sso:Clientes:3:ClientSecret"] = "secreto-api", ["Sso:Clientes:3:Introspeccion"] = "true",
            ["Sso:Clientes:4:ClientId"] = "otra-api", ["Sso:Clientes:4:ClientSecret"] = "secreto-otra", ["Sso:Clientes:4:Introspeccion"] = "true",
            ["Sso:Clientes:5:ClientId"] = "app-servidor", ["Sso:Clientes:5:ClientSecret"] = "secreto-app", ["Sso:Clientes:5:PrimeraParte"] = "true",
            ["Sso:Clientes:6:ClientId"] = "externa", ["Sso:Clientes:6:RedirectUris:0"] = RedirectUri, ["Sso:Clientes:6:Consentimiento"] = "true",
            ["Sso:Clientes:6:Scopes:0"] = "profile", ["Sso:Clientes:6:Scopes:1"] = "email", ["Sso:Clientes:6:Scopes:2"] = "offline_access"
        }) builder.UseSetting(clave, valor);
        builder.ConfigureTestServices(s =>
        {
            s.AddTransient<IStartupFilter, IpDePrueba>();
            s.AddHttpClient<PasswordsFiltradas>().ConfigurePrimaryHttpMessageHandler(() => Filtraciones);
        });
    }

    public Task InitializeAsync() => _bd.InitializeAsync();
    async Task IAsyncLifetime.DisposeAsync()
    {
        await base.DisposeAsync();
        await _bd.DisposeAsync();
    }

    public SsoDbContext CrearContexto() => _bd.CrearContexto();

    public HttpClient Navegador(string? ip = null) => Navegador(this, ip);

    public static HttpClient Navegador(WebApplicationFactory<Program> app, string? ip = null)
    {
        var web = app.CreateClient(new() { BaseAddress = new("https://localhost"), AllowAutoRedirect = false });
        if (ip is not null) web.DefaultRequestHeaders.Add("X-Test-Ip", ip);
        return web;
    }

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

    /// <summary>Activa MFA por la web y devuelve el secreto y los códigos de recuperación.</summary>
    public static async Task<(byte[] Secreto, string[] Codigos, HttpResponseMessage Respuesta)> ActivarMfaAsync(HttpClient web, string? password = null)
    {
        var html = await web.GetStringAsync("/Cuenta/ActivarMfa");
        Assert.Contains("<svg", html);
        var secreto = DesdeBase32(Regex.Match(html, "id=\"clave\">([A-Z2-7]+)").Groups[1].Value);
        var campos = new Dictionary<string, string> { ["Codigo"] = CodigoTotp(secreto) };
        if (password is not null) campos["Password"] = password;
        var respuesta = await web.EnviarAsync("/Cuenta/ActivarMfa", campos);
        return (secreto, [.. Regex.Matches(await respuesta.TextoAsync(), "<code>([A-Z2-7-]{19})</code>").Select(m => m.Groups[1].Value)], respuesta);
    }

    public static string CodigoTotp(byte[] secreto) => Totp.Codigo(secreto, Totp.Paso(DateTimeOffset.UtcNow));

    /// <summary>Permite usar otra vez el código actual sin esperar 30 segundos.</summary>
    public Task OlvidarPasoTotpAsync(string nombre) => ModificarAsync(nombre, s => s.SetProperty(u => u.TotpUltimoPaso, (long?)null));

    private static byte[] DesdeBase32(string texto)
    {
        var bits = string.Concat(texto.Select(c => Convert.ToString("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".IndexOf(c), 2).PadLeft(5, '0')));
        return [.. bits.Chunk(8).Where(b => b.Length == 8).Select(b => Convert.ToByte(new string(b), 2))];
    }

    public async Task ModificarAsync(string nombre, System.Linq.Expressions.Expression<Func<Microsoft.EntityFrameworkCore.Query.SetPropertyCalls<Usuario>, Microsoft.EntityFrameworkCore.Query.SetPropertyCalls<Usuario>>> cambio)
    {
        await using var db = CrearContexto();
        var valor = NombreUsuario.Restaurar(nombre);
        Assert.Equal(1, await db.Usuarios.Where(u => u.NombreUsuario == valor).ExecuteUpdateAsync(cambio));
    }

    public async Task<Usuario> LeerAsync(string nombre)
    {
        await using var db = CrearContexto();
        var valor = NombreUsuario.Restaurar(nombre);
        return await db.Usuarios.Include(u => u.Objeto).SingleAsync(u => u.NombreUsuario == valor);
    }
}

/// <summary>Sustituye a Have I Been Pwned: los tests no llaman a servicios externos.</summary>
public class FiltracionesFalsas : HttpMessageHandler
{
    public const string Filtrada = "clave-filtrada-conocida";
    public bool Caido { get; set; }
    public List<string> Rutas { get; } = [];

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage peticion, CancellationToken ct)
    {
        if (Caido) throw new HttpRequestException("caído");
        lock (Rutas) Rutas.Add(peticion.RequestUri!.PathAndQuery);
        var hash = Convert.ToHexString(System.Security.Cryptography.SHA1.HashData(System.Text.Encoding.UTF8.GetBytes(Filtrada)));
        var lineas = "0000000000000000000000000000000000A:0\r\n" + (peticion.RequestUri!.AbsolutePath.EndsWith(hash[..5]) ? hash[5..] + ":42" : "");
        return Task.FromResult(new HttpResponseMessage { Content = new StringContent(lineas) });
    }
}

/// <summary>Simula la IP del cliente con la cabecera X-Test-Ip.</summary>
public class IpDePrueba : IStartupFilter
{
    public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> siguiente) => app =>
    {
        app.Use((http, next) =>
        {
            http.Connection.RemoteIpAddress = IPAddress.Parse(http.Request.Headers["X-Test-Ip"].FirstOrDefault() ?? "127.0.0.1");
            return next(http);
        });
        siguiente(app);
    };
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
