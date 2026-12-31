using System.Diagnostics;
using System.Net;
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Garnet;
using Garnet.server;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using OpenTelemetry.Logs;
using OpenTelemetry.Trace;
using Sso.Api.Proteccion;
using Sso.Domain;

namespace Sso.Api.Tests;

public class ProteccionTests(SsoFactory sso) : IClassFixture<SsoFactory>
{
    private static int PuertoLibre()
    {
        using var escucha = new TcpListener(IPAddress.Loopback, 0);
        escucha.Start();
        return ((IPEndPoint)escucha.LocalEndpoint).Port;
    }

    private static GarnetServer IniciarRedis(int puerto)
    {
        var servidor = new GarnetServer(
            new GarnetServerOptions
            {
                EndPoints = [new IPEndPoint(IPAddress.Loopback, puerto)],
                MemorySize = "32m",
                PageSize = "1m",
                QuietMode = true,
            }
        );
        servidor.Start();
        return servidor;
    }

    private WebApplicationFactory<Program> Instancia(params (string Clave, string Valor)[] ajustes) =>
        sso.WithWebHostBuilder(b =>
        {
            foreach (var (clave, valor) in ajustes)
                b.UseSetting(clave, valor);
        });

    private static async Task<HttpStatusCode> FallarAsync(HttpClient web) => (await web.PostAsync("/Cuenta/Login", null)).StatusCode;

    [Fact]
    public async Task Limita_por_IP_agrupa_IPv6_y_respeta_las_de_confianza()
    {
        using var app = Instancia(("Sso:PeticionesPorMinuto", "3"), ("Sso:IpsConfianza:0", "10.1.0.0/16"));
        async Task<int> LimitadasAsync(params string[] ips)
        {
            var n = 0;
            foreach (var ip in ips)
                if (await FallarAsync(SsoFactory.Navegador(app, ip)) == HttpStatusCode.TooManyRequests)
                    n++;
            return n;
        }
        await EsperarMargenDeVentanaAsync();
        Assert.Equal(2, await LimitadasAsync("203.0.113.1", "203.0.113.1", "203.0.113.1", "203.0.113.1", "203.0.113.1"));
        Assert.Equal(0, await LimitadasAsync("203.0.113.2"));
        Assert.Equal(1, await LimitadasAsync("2001:db8::1", "2001:db8::2", "2001:db8::3", "2001:db8::4"));
        Assert.Equal(0, await LimitadasAsync("10.1.2.3", "10.1.2.3", "10.1.2.3", "10.1.2.3", "10.1.2.3"));
    }

    [Fact]
    public async Task Limite_general_y_formato_de_error_en_connect()
    {
        using var app = Instancia(("Sso:PeticionesGeneralesPorMinuto", "2"));
        await EsperarMargenDeVentanaAsync();
        var web = SsoFactory.Navegador(app, "203.0.113.3");
        await web.GetAsync("/");
        await web.GetAsync("/");
        var respuesta = await web.PostAsync("/connect/token", null);
        Assert.Equal(HttpStatusCode.TooManyRequests, respuesta.StatusCode);
        Assert.InRange(respuesta.Headers.RetryAfter!.Delta!.Value.TotalSeconds, 1, 60);
        Assert.Equal(
            "temporarily_unavailable",
            (await respuesta.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("error").GetString()
        );
    }

    [Fact]
    public async Task Ataque_distribuido_reduce_el_limite_y_avisa_una_vez()
    {
        using var app = Instancia(("Sso:UmbralAtaquePorMinuto", "6"), ("Sso:PeticionesPorMinuto", "8"));
        await EsperarMargenDeVentanaAsync();
        // Cada intento llega desde una IP distinta: el límite por IP, solo, no lo detectaría.
        for (var i = 1; i <= 8; i++)
            await SsoFactory.Navegador(app, $"198.51.100.{i}").LoginAsync("no-existe", "incorrecta");
        var web = SsoFactory.Navegador(app, "198.51.100.200");
        Assert.NotEqual(HttpStatusCode.TooManyRequests, await FallarAsync(web));
        Assert.NotEqual(HttpStatusCode.TooManyRequests, await FallarAsync(web));
        Assert.Equal(HttpStatusCode.TooManyRequests, await FallarAsync(web)); // 8 / 4 = 2 intentos.
        await using var db = sso.CrearContexto();
        Assert.Equal(1, await db.Alertas.CountAsync(a => a.Tipo == TipoAlerta.AtaqueMasivo));
    }

    [Fact]
    public async Task X_Forwarded_For_solo_se_acepta_de_los_proxies()
    {
        using var app = Instancia(("Sso:PeticionesPorMinuto", "1"), ("Sso:Proxies:0", "10.0.0.1"));
        await EsperarMargenDeVentanaAsync();
        async Task<HttpStatusCode> DesdeAsync(string ip, string reenviada)
        {
            var web = SsoFactory.Navegador(app, ip);
            web.DefaultRequestHeaders.Add("X-Forwarded-For", reenviada);
            return await FallarAsync(web);
        }
        Assert.NotEqual(HttpStatusCode.TooManyRequests, await DesdeAsync("10.0.0.1", "203.0.113.20"));
        Assert.NotEqual(HttpStatusCode.TooManyRequests, await DesdeAsync("10.0.0.1", "203.0.113.21"));
        Assert.Equal(HttpStatusCode.TooManyRequests, await DesdeAsync("10.0.0.1", "203.0.113.21"));
        // Un cliente directo no puede esquivar el límite inventándose la cabecera.
        Assert.NotEqual(HttpStatusCode.TooManyRequests, await DesdeAsync("203.0.113.30", "1.1.1.1"));
        Assert.Equal(HttpStatusCode.TooManyRequests, await DesdeAsync("203.0.113.30", "2.2.2.2"));
    }

    [Fact]
    public async Task Dos_instancias_comparten_limites_cookies_y_tokens()
    {
        var carpeta = Directory.CreateTempSubdirectory("sso-test");
        var puerto = PuertoLibre();
        using var redis = IniciarRedis(puerto);
        try
        {
            string Certificado(string nombre, X509KeyUsageFlags uso)
            {
                using var rsa = RSA.Create(2048);
                var peticion = new CertificateRequest($"CN={nombre}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                peticion.CertificateExtensions.Add(new X509KeyUsageExtension(uso, true));
                using var cert = peticion.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
                var ruta = Path.Combine(carpeta.FullName, nombre + ".pfx");
                File.WriteAllBytes(ruta, cert.Export(X509ContentType.Pfx));
                return ruta;
            }
            var (firma, cifrado) = (
                Certificado("firma", X509KeyUsageFlags.DigitalSignature),
                Certificado("cifrado", X509KeyUsageFlags.KeyEncipherment)
            );
            WebApplicationFactory<Program> Produccion() =>
                sso.WithWebHostBuilder(b =>
                    b.UseEnvironment("Production")
                        .UseSetting("Sso:CertificadoFirma:Path", firma)
                        .UseSetting("Sso:CertificadoCifrado:Pfx", Convert.ToBase64String(File.ReadAllBytes(cifrado)))
                        .UseSetting("ConnectionStrings:Redis", $"127.0.0.1:{puerto}")
                        .UseSetting("Sso:PeticionesPorMinuto", "6")
                        .UseSetting("Sso:Issuer", "https://sso.example.com/")
                );

            var nombre = await sso.RegistrarAsync();
            // Las claves previas son de instancias de desarrollo, que no las cifran.
            await sso.EstrenarClavesAsync();
            using var a = Produccion();
            using var b = Produccion();
            await EsperarMargenDeVentanaAsync();

            // Una cookie emitida por A vale en B.
            var respuesta = await SsoFactory.Navegador(a, "203.0.113.40").LoginAsync(nombre, SsoFactory.Password);
            var cookie = respuesta.Headers.GetValues("Set-Cookie").Single(c => c.StartsWith("__Host-sso=")).Split(';')[0];
            var enB = SsoFactory.Navegador(b);
            enB.DefaultRequestHeaders.Add("Cookie", cookie);
            Assert.Contains(nombre, await enB.GetStringAsync("/"));

            // Un token emitido por A se valida en B.
            async Task<JsonElement> PostAsync(WebApplicationFactory<Program> app, string ruta, Dictionary<string, string> campos) =>
                await (
                    await SsoFactory
                        .Navegador(app)
                        .PostAsync((app == b ? "https://interna" : "https://localhost") + ruta, new FormUrlEncodedContent(campos))
                ).Content.ReadFromJsonAsync<JsonElement>();
            var token = (
                await PostAsync(
                    a,
                    "/connect/token",
                    new()
                    {
                        ["grant_type"] = "client_credentials",
                        ["client_id"] = "servicio",
                        ["client_secret"] = "secreto-de-prueba",
                    }
                )
            )
                .GetProperty("access_token")
                .GetString()!;
            Assert.True(
                (
                    await PostAsync(
                        b,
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
                    .GetBoolean()
            );

            // Las claves compartidas están cifradas en la base de datos.
            await using (var db = sso.CrearContexto())
                Assert.All(await db.DataProtectionKeys.Select(k => k.Xml!).ToListAsync(), x => Assert.Contains("EncryptedData", x));

            // Seis peticiones repartidas agotan el límite común.
            for (var i = 0; i < 6; i++)
                Assert.NotEqual(
                    HttpStatusCode.TooManyRequests,
                    await FallarAsync(SsoFactory.Navegador(i % 2 == 0 ? a : b, "203.0.113.41"))
                );
            Assert.Equal(HttpStatusCode.TooManyRequests, await FallarAsync(SsoFactory.Navegador(a, "203.0.113.41")));
            Assert.Equal(HttpStatusCode.TooManyRequests, await FallarAsync(SsoFactory.Navegador(b, "203.0.113.41")));

            // Sin Redis el servicio sigue, y cada instancia limita por su cuenta.
            redis.Dispose();
            var estados = new List<HttpStatusCode>();
            for (var i = 0; i < 8; i++)
                estados.Add(await FallarAsync(SsoFactory.Navegador(a, "203.0.113.42")));
            Assert.NotEqual(HttpStatusCode.TooManyRequests, estados[0]);
            Assert.Equal(HttpStatusCode.TooManyRequests, estados[^1]);
        }
        finally
        {
            carpeta.Delete(true);
            await sso.EstrenarClavesAsync(); // Las otras pruebas no tienen estos certificados.
        }
    }

    [Fact]
    public async Task Trazas_y_logs_salen_por_OpenTelemetry_sin_datos_secretos()
    {
        List<Activity> trazas = [];
        List<LogRecord> logs = [];
        using var app = sso.WithWebHostBuilder(b =>
            b.ConfigureTestServices(s =>
            {
                s.ConfigureOpenTelemetryTracerProvider(t => t.AddInMemoryExporter(trazas));
                s.ConfigureOpenTelemetryLoggerProvider(l => l.AddInMemoryExporter(logs));
            })
        );
        var nombre = await sso.RegistrarAsync();
        var web = SsoFactory.Navegador(app);
        await web.LoginAsync(nombre, SsoFactory.Password, "/Cuenta/Login?ReturnUrl=%2F%3Fcode%3Dvalor-secreto");
        await web.PostAsync(
            "/connect/authorize-challenge",
            new FormUrlEncodedContent(
                new Dictionary<string, string>
                {
                    ["client_id"] = "app",
                    ["username"] = nombre,
                    ["password"] = SsoFactory.Password,
                    ["otp"] = "otp-secreto",
                    ["code_challenge"] = "reto-de-prueba-con-longitud-suficiente-0123456789",
                    ["code_challenge_method"] = "S256",
                }
            )
        );
        app.Dispose(); // Vacía los exportadores y deja de añadir a las listas.

        // Las trazas son de todo el proceso, incluidos otros tests en paralelo; los logs, solo de esta aplicación.
        var acceso = logs.First(l => l.FormattedMessage?.StartsWith("Acceso Permitido") == true);
        var login = trazas.First(t => t.OperationName == "sso.login" && t.TraceId == acceso.TraceId);
        Assert.Equal("Permitido", login.GetTagItem("sso.resultado"));
        Assert.Contains(trazas, t => t.Source.Name == "MySqlConnector" && t.TraceId == login.TraceId);

        var todo = new StringBuilder();
        foreach (var t in trazas.ToArray())
            todo.AppendLine(t.DisplayName + string.Join('|', t.TagObjects.Select(x => $"{x.Key}={x.Value}")));
        foreach (var l in logs.ToArray())
            todo.AppendLine(l.FormattedMessage + string.Join('|', l.Attributes?.Select(x => $"{x.Key}={x.Value}") ?? []));
        foreach (var secreto in new[] { SsoFactory.Password, "otp-secreto", "valor-secreto" })
            Assert.DoesNotContain(secreto, todo.ToString());
    }

    [Fact]
    public async Task Las_alertas_se_envian_por_correo()
    {
        using var smtp = new TcpListener(IPAddress.Loopback, 0);
        smtp.Start();
        var recibido = RecibirCorreoAsync(smtp);
        using var app = Instancia(
            ("Sso:Smtp:Host", "127.0.0.1"),
            ("Sso:Smtp:Port", ((IPEndPoint)smtp.LocalEndpoint).Port.ToString()),
            ("Sso:Smtp:Remitente", "sso@example.com"),
            ("Sso:Smtp:SinTls", "true")
        );
        var nombre = await sso.RegistrarAsync();
        for (var i = 0; i < 5; i++)
            await SsoFactory.Navegador(app).LoginAsync(nombre, "incorrecta");
        var correo = await recibido.WaitAsync(TimeSpan.FromSeconds(15));
        Assert.Contains($"RCPT TO:<{nombre}@example.com>", correo);
        Assert.Contains("Aviso de seguridad", correo);
    }

    private static async Task<string> RecibirCorreoAsync(TcpListener smtp)
    {
        using var cliente = await smtp.AcceptTcpClientAsync();
        using var lector = new StreamReader(cliente.GetStream());
        await using var escritor = new StreamWriter(cliente.GetStream()) { NewLine = "\r\n", AutoFlush = true };
        await escritor.WriteLineAsync("220 prueba");
        var todo = new StringBuilder();
        var datos = false;
        while (await lector.ReadLineAsync() is { } linea)
        {
            todo.AppendLine(linea);
            if (datos && linea != ".")
                continue;
            if (datos || !linea.StartsWith("DATA"))
                await escritor.WriteLineAsync(linea.StartsWith("QUIT") ? "221 adios" : "250 ok");
            else
                await escritor.WriteLineAsync("354 adelante");
            datos = !datos && linea.StartsWith("DATA");
            if (linea.StartsWith("QUIT"))
                break;
        }
        return todo.ToString();
    }

    [Theory]
    [InlineData("203.0.113.9", "203.0.113.0/24", "203.0.113.9/32")]
    [InlineData("::ffff:203.0.113.9", "203.0.113.0/24", "203.0.113.9/32")]
    [InlineData("2001:db8:1:2:3:4:5:6", "2001:db8:1::/48", "2001:db8:1:2::/64")]
    public void Redes_se_agrupan_bien(string ip, string habitual, string clave)
    {
        Assert.Equal(habitual, Redes.Habitual(IPAddress.Parse(ip)));
        Assert.Equal(clave, Redes.ClaveLimite(IPAddress.Parse(ip)));
    }

    /// <summary>Evita que el cambio de minuto parta el test en dos ventanas.</summary>
    private static async Task EsperarMargenDeVentanaAsync()
    {
        var segundo = DateTimeOffset.UtcNow.ToUnixTimeSeconds() % 60;
        if (segundo > 45)
            await Task.Delay(TimeSpan.FromSeconds(60.2 - segundo));
    }
}
