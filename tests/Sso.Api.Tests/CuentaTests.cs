using System.Net;
using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using Sso.Domain;

namespace Sso.Api.Tests;

public class CuentaTests(SsoFactory sso) : IClassFixture<SsoFactory>
{
    [Fact]
    public async Task Login_correcto_abre_sesion_y_registra_LastLogin()
    {
        var nombre = await sso.RegistrarAsync();
        var web = sso.Navegador();
        Assert.Equal(HttpStatusCode.Redirect, (await web.LoginAsync(nombre + "@example.com", SsoFactory.Password)).StatusCode);
        Assert.Contains(nombre, await web.GetStringAsync("/"));
        Assert.NotNull((await sso.LeerAsync(nombre)).LastLogin);

        await web.PostAsync("/Cuenta/Logout", await web.FormularioAsync("/", new()));
        Assert.DoesNotContain(nombre, await web.GetStringAsync("/"));
    }

    [Theory]
    [InlineData("bloqueado", "bloqueada")]
    [InlineData("sin verificar", "pendiente de verificación")]
    [InlineData("caducada", "vigencia")]
    public async Task Login_rechaza_cuentas_no_validas(string caso, string mensaje)
    {
        var nombre = await sso.RegistrarAsync(verificado: caso != "sin verificar");
        if (caso == "bloqueado")
            await sso.ModificarAsync(nombre, s => s.SetProperty(u => u.Blocked, true));
        if (caso == "caducada")
            await CaducarAsync(nombre);

        Assert.Contains(mensaje, await (await sso.Navegador().LoginAsync(nombre, SsoFactory.Password)).TextoAsync());
        // Sin la contraseña correcta no se revela el estado.
        Assert.Contains("Credenciales no válidas", await (await sso.Navegador().LoginAsync(nombre, "incorrecta")).TextoAsync());
    }

    [Fact]
    public async Task Cinco_fallos_bloquean_temporalmente_y_quedan_auditados()
    {
        var nombre = await sso.RegistrarAsync();
        for (var i = 0; i < 5; i++)
            await sso.Navegador().LoginAsync(nombre, "incorrecta");
        Assert.Equal(HttpStatusCode.OK, (await sso.Navegador().LoginAsync(nombre, SsoFactory.Password)).StatusCode);

        var usuario = await sso.LeerAsync(nombre);
        Assert.True(usuario.BloqueadoHasta > DateTime.UtcNow);
        await using var db = sso.CrearContexto();
        Assert.Equal(6, await db.Auditoria.CountAsync(a => a.UsuarioGuid == usuario.Guid && a.Tipo == TipoEvento.Acceso));
        Assert.Equal(1, await db.Alertas.CountAsync(a => a.UsuarioGuid == usuario.Guid && a.Tipo == TipoAlerta.CuentaBloqueadaPorFallos));
    }

    [Fact]
    public async Task Cambiar_password_caducada_impide_reutilizar_y_cierra_sesiones()
    {
        const string nueva = "otra-clave-bien-larga";
        var nombre = await sso.RegistrarAsync();
        var web = sso.Navegador();
        await web.LoginAsync(nombre, SsoFactory.Password);
        await CaducarAsync(nombre);

        Task<HttpResponseMessage> Cambiar(string actual, string siguiente) =>
            sso.Navegador()
                .EnviarAsync(
                    "/Cuenta/CambiarPassword",
                    new()
                    {
                        ["Identificador"] = nombre,
                        ["Actual"] = actual,
                        ["Nueva"] = siguiente,
                    }
                );

        Assert.Contains("reciente", await (await Cambiar(SsoFactory.Password, SsoFactory.Password)).TextoAsync());
        Assert.Contains("Contraseña cambiada", await (await Cambiar(SsoFactory.Password, nueva)).TextoAsync());
        Assert.Contains("reciente", await (await Cambiar(nueva, SsoFactory.Password)).TextoAsync());

        Assert.DoesNotContain(nombre, await web.GetStringAsync("/"));
        Assert.Equal(HttpStatusCode.Redirect, (await sso.Navegador().LoginAsync(nombre, nueva)).StatusCode);
    }

    [Fact]
    public async Task ApiSecret_se_muestra_una_vez_se_guarda_como_hash_y_no_se_ofrece_en_el_menu()
    {
        var nombre = await sso.RegistrarAsync();
        var web = sso.Navegador();
        Assert.Equal(HttpStatusCode.Redirect, (await web.GetAsync("/Cuenta/ApiSecret")).StatusCode);
        await web.LoginAsync(nombre, SsoFactory.Password);
        foreach (var pagina in new[] { "/", "/Cuenta/Seguridad" })
            Assert.DoesNotContain("ApiSecret", await web.GetStringAsync(pagina)); // Ningún endpoint lo acepta aún.
        var html = await (await web.EnviarAsync("/Cuenta/ApiSecret", new())).TextoAsync();
        var secreto = Regex.Match(html, "id=\"secreto\">([^<]+)").Groups[1].Value;
        Assert.StartsWith("sso_", secreto);
        Assert.Equal(Secretos.Hash(secreto), (await sso.LeerAsync(nombre)).ApiSecretHash);
        Assert.DoesNotContain(secreto, await web.GetStringAsync("/Cuenta/ApiSecret"));
    }

    [Fact]
    public async Task Admin_verifica_y_bloquea_pero_un_usuario_normal_no_puede()
    {
        var nombre = await sso.RegistrarAsync(verificado: false);
        var ruta = $"/admin/usuarios/{(await sso.LeerAsync(nombre)).Guid}/";
        var admin = sso.Navegador();
        admin.DefaultRequestHeaders.Add("X-Test-Ip", "127.0.0.1");
        await admin.LoginAsync("admin", SsoFactory.AdminPassword);
        Assert.Equal(HttpStatusCode.Unauthorized, (await admin.PostAsync(ruta + "verificar", null)).StatusCode); // Aún sin segundo factor.
        Assert.Equal(10, (await SsoFactory.ActivarMfaAsync(admin)).Codigos.Length);

        Assert.Equal(HttpStatusCode.BadRequest, (await admin.PostAsync(ruta + "verificar", null)).StatusCode);
        admin.DefaultRequestHeaders.Add("X-Requested-With", "test");
        Assert.Equal(HttpStatusCode.NoContent, (await admin.PostAsync(ruta + "verificar", null)).StatusCode);
        Assert.True((await sso.LeerAsync(nombre)).Objeto.Validated);

        var web = sso.Navegador();
        web.DefaultRequestHeaders.Add("X-Requested-With", "test");
        Assert.Equal(HttpStatusCode.Unauthorized, (await web.PostAsync(ruta + "desbloquear", null)).StatusCode);
        await web.LoginAsync(nombre, SsoFactory.Password);
        Assert.Equal(HttpStatusCode.Forbidden, (await web.PostAsync(ruta + "desbloquear", null)).StatusCode);

        Assert.Equal(HttpStatusCode.NoContent, (await admin.PostAsync(ruta + "bloquear", null)).StatusCode);
        Assert.DoesNotContain(nombre, await web.GetStringAsync("/")); // La sesión abierta deja de valer.
    }

    [Theory]
    [InlineData("con@arroba", "x@example.com", "clave-larga-valida", "nombre de usuario debe")]
    [InlineData("valido1", "no-es-email", "clave-larga-valida", "email no es válido")]
    [InlineData("valido1", "x@example.com", "corta", "La contraseña debe tener")]
    [InlineData("valido1", "x@example.com", "clave-valido1-larga", "no puede contener")]
    public async Task Registro_valida_los_datos(string nombre, string email, string password, string mensaje)
    {
        var respuesta = await sso.Navegador()
            .EnviarAsync(
                "/Cuenta/Registro",
                new()
                {
                    ["NombreUsuario"] = nombre,
                    ["Email"] = email,
                    ["Empresa"] = "Acme",
                    ["Password"] = password,
                }
            );
        Assert.Contains(mensaje, await respuesta.TextoAsync());
    }

    [Fact]
    public async Task Passwords_filtradas_se_rechazan_sin_enviar_el_hash_completo()
    {
        async Task<string> RegistrarAsync(string nombre) =>
            await (
                await sso.Navegador()
                    .EnviarAsync(
                        "/Cuenta/Registro",
                        new()
                        {
                            ["NombreUsuario"] = nombre,
                            ["Email"] = nombre + "@example.com",
                            ["Empresa"] = "Acme",
                            ["Password"] = FiltracionesFalsas.Filtrada,
                        }
                    )
            ).TextoAsync();
        Assert.Contains("filtraciones conocidas", await RegistrarAsync("filtrada1"));
        Assert.All(sso.Filtraciones.Rutas, r => Assert.Matches("^/range/[0-9A-F]{5}$", r));

        sso.Filtraciones.Caido = true; // Si el servicio no responde, no se bloquea el registro.
        try
        {
            Assert.Contains("Solicitud recibida", await RegistrarAsync("filtrada2"));
        }
        finally
        {
            sso.Filtraciones.Caido = false;
        }
    }

    [Fact]
    public async Task Login_no_redirige_a_otros_sitios()
    {
        var nombre = await sso.RegistrarAsync();
        var respuesta = await sso.Navegador().LoginAsync(nombre, SsoFactory.Password, "/Cuenta/Login?ReturnUrl=https://malo.example.com");
        Assert.Equal("/", respuesta.Headers.Location?.ToString());
    }

    [Fact]
    public async Task Health_responde_con_la_base_de_datos() => Assert.Equal("Healthy", await sso.Navegador().GetStringAsync("/health"));

    private Task CaducarAsync(string nombre) =>
        sso.ModificarAsync(nombre, s =>
            s.SetProperty(u => u.PasswordInicio, DateTime.UtcNow.AddDays(-2)).SetProperty(u => u.PasswordFin, DateTime.UtcNow.AddDays(-1))
        );
}
