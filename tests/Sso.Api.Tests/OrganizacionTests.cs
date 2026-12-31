using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Hosting;
using Microsoft.EntityFrameworkCore;
using Sso.Domain;
using static Sso.Api.Tests.EstandaresTests;

namespace Sso.Api.Tests;

/// <summary>Empresas, permisos y aplicaciones asignadas, por la web y por los endpoints de tokens.</summary>
public class OrganizacionTests(SsoFactory sso) : IClassFixture<SsoFactory>
{
    private static byte[] _secretoAdmin = [];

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

    private static string Nombre(string prefijo) => prefijo + " " + Guid.NewGuid().ToString("N")[..8];

    /// <summary>La crea por el panel y devuelve la ruta de su ficha y su GUID.</summary>
    private static async Task<(string Ficha, string Guid)> CrearEmpresaAsync(HttpClient admin, string nombre, string? matriz = null)
    {
        var campos = new Dictionary<string, string> { ["RazonSocial"] = nombre };
        if (matriz is not null)
            campos["Matriz"] = matriz;
        var respuesta = await admin.EnviarAsync("/Admin/Empresas", campos);
        Assert.Equal(HttpStatusCode.Redirect, respuesta.StatusCode);
        var ficha = respuesta.Headers.Location!.ToString();
        return (ficha, ficha.Split('/')[^1]);
    }

    private async Task<string> FichaAsync(string nombre) => "/Admin/Usuario/" + (await sso.LeerAsync(nombre)).Guid;

    private async Task<JsonElement> ConPasswordAsync(string nombre, string cliente) =>
        await TokenAsync(
            sso.Navegador(),
            cliente,
            new()
            {
                ["grant_type"] = "password",
                ["username"] = nombre,
                ["password"] = SsoFactory.Password,
                ["scope"] = "openid profile offline_access",
            }
        );

    [Fact]
    public async Task Un_usuario_nuevo_entra_en_una_aplicacion_cuando_su_empresa_la_tiene()
    {
        var admin = await AdminAsync();
        var (matriz, filial) = (Nombre("Matriz"), Nombre("Filial"));
        var (_, guidMatriz) = await CrearEmpresaAsync(admin, matriz);
        var (fichaFilial, guidFilial) = await CrearEmpresaAsync(admin, filial, guidMatriz);
        var html = await admin.GetStringAsync("/Admin/Empresas");
        Assert.True(html.IndexOf(matriz, StringComparison.Ordinal) < html.IndexOf(filial, StringComparison.Ordinal));

        Assert.Matches($"nivel-1\"><a[^>]*>{filial}<", html); // Sangrada bajo su matriz.

        var nombre = await sso.RegistrarAsync(verificado: false);
        var ficha = await FichaAsync(nombre);
        Assert.Contains("Al registrarse indicó: Acme", WebUtility.HtmlDecode(await admin.GetStringAsync(ficha)));
        await EnviarAsync(admin, ficha, "Accion", new() { ["accion"] = "verificar" });
        var web = sso.Navegador();
        await web.LoginAsync(nombre, SsoFactory.Password);
        Assert.Contains("error=access_denied", (await web.GetAsync(Autorizar("web"))).Headers.Location!.Query); // Aún sin empresa.

        await EnviarAsync(admin, ficha, "Empresa", new() { ["Empresa"] = guidFilial });
        Assert.Contains("error=access_denied", (await web.GetAsync(Autorizar("web"))).Headers.Location!.Query);
        Assert.NotNull(Error(await ConPasswordAsync(nombre, "app")));

        html = await admin.GetStringAsync(fichaFilial);
        string App(string id) => Regex.Match(html, $"value=\"([0-9a-f-]{{36}})\"[^>]*/> [^<]*<code>{id}</code>").Groups[1].Value;
        Assert.Equal(
            HttpStatusCode.Redirect,
            (await EnviarAsync(admin, fichaFilial, "Aplicaciones", new() { ["Aplicaciones"] = App("web") })).StatusCode
        );
        var tokens = await EntrarEnAsync(web, "web", "openid profile roles offline_access");
        Assert.Equal(
            (filial, guidFilial, "Usuario"),
            (
                Claims(tokens).GetProperty("empresa").GetString(),
                Claims(tokens).GetProperty("empresa_id").GetString(),
                Claims(tokens).GetProperty("role").GetString()
            )
        );

        // Al quitársela, deja de poder renovar.
        await EnviarAsync(admin, fichaFilial, "Aplicaciones", []);
        Assert.Equal("invalid_grant", Error(await TokenAsync(web, "web", Refresco(tokens))));
    }

    [Fact]
    public async Task Una_aplicacion_que_exige_rol_aparece_en_el_inicio_solo_a_quien_se_le_da()
    {
        var admin = await AdminAsync();
        var empresa = Nombre("Club");
        await CrearEmpresaAsync(admin, empresa);
        var (ana, luis) = (await sso.RegistrarAsync(), await sso.RegistrarAsync());
        foreach (var u in new[] { ana, luis })
            await sso.AsignarAsync(u, empresa); // La empresa tiene todas las aplicaciones.
        var (webAna, webLuis) = (sso.Navegador(), sso.Navegador());
        await webAna.LoginAsync(ana, SsoFactory.Password);
        await webLuis.LoginAsync(luis, SsoFactory.Password);
        Assert.DoesNotContain("gimnasio.example.com", await webAna.GetStringAsync("/"));
        Assert.Contains("error=access_denied", (await webAna.GetAsync(Autorizar("gimnasio"))).Headers.Location!.Query);

        var ficha = await FichaAsync(ana);
        var rol = Regex
            .Match(await admin.GetStringAsync(ficha), "name=\"RolesAplicacion\" value=\"([0-9a-f-]{36})\"[^>]*/> atleta")
            .Groups[1]
            .Value;
        Assert.Equal(
            HttpStatusCode.Redirect,
            (await EnviarAsync(admin, ficha, "Roles", new() { ["Rol"] = "Usuario", ["RolesAplicacion"] = rol })).StatusCode
        );
        Assert.Contains("href=\"https://gimnasio.example.com/entrar\">Gimnasio<", await webAna.GetStringAsync("/"));
        var tokens = await EntrarEnAsync(webAna, "gimnasio", "openid profile roles offline_access");
        Assert.Equal("atleta", Claims(tokens).GetProperty("roles_aplicacion").GetString());
        Assert.DoesNotContain("gimnasio.example.com", await webLuis.GetStringAsync("/")); // Misma empresa, sin el rol.

        await EnviarAsync(admin, ficha, "Roles", new() { ["Rol"] = "Usuario" }); // Al quitárselo deja de verla y de poder renovar.
        Assert.DoesNotContain("gimnasio.example.com", await webAna.GetStringAsync("/"));
        Assert.Equal("invalid_grant", Error(await TokenAsync(webAna, "gimnasio", Refresco(tokens))));
    }

    [Fact]
    public async Task Deshabilitar_la_matriz_corta_el_acceso_de_las_filiales()
    {
        var admin = await AdminAsync();
        var (fichaMatriz, guidMatriz) = await CrearEmpresaAsync(admin, Nombre("Matriz"));
        var filial = Nombre("Filial");
        await CrearEmpresaAsync(admin, filial, guidMatriz);
        var nombre = await sso.RegistrarAsync();
        await sso.AsignarAsync(nombre, filial);
        var web = sso.Navegador();
        await web.LoginAsync(nombre, SsoFactory.Password);
        var tokens = await EntrarEnAsync(web, "web", "openid profile roles offline_access");
        Assert.Null(Error(tokens));

        await EnviarAsync(admin, fichaMatriz, "Habilitar", new() { ["habilitar"] = "false" });
        Assert.Equal("invalid_grant", Error(await TokenAsync(web, "web", Refresco(tokens))));
        Assert.Equal(HttpStatusCode.OK, (await sso.Navegador().LoginAsync(nombre, SsoFactory.Password)).StatusCode); // Se queda en el formulario, con el error.
        await EnviarAsync(admin, fichaMatriz, "Habilitar", new() { ["habilitar"] = "true" });
        Assert.Equal(HttpStatusCode.Redirect, (await sso.Navegador().LoginAsync(nombre, SsoFactory.Password)).StatusCode);
    }

    [Fact]
    public async Task Un_administrador_de_empresa_solo_ve_su_rama_y_pierde_el_panel_al_momento()
    {
        var admin = await AdminAsync();
        var (suya, ajena, hija) = (Nombre("Suya"), Nombre("Ajena"), Nombre("Hija"));
        var (_, guidSuya) = await CrearEmpresaAsync(admin, suya);
        var (fichaAjena, _) = await CrearEmpresaAsync(admin, ajena);
        var (jefe, compa, extrano) = (await sso.RegistrarAsync(), await sso.RegistrarAsync(), await sso.RegistrarAsync());
        foreach (var u in new[] { jefe, compa })
            await sso.AsignarAsync(u, suya);
        var fichaJefe = await FichaAsync(jefe);
        await EnviarAsync(admin, fichaJefe, "Roles", new() { ["Rol"] = "AdminEmpresa" });

        var web = sso.Navegador();
        await web.LoginAsync(jefe, SsoFactory.Password);
        await SsoFactory.ActivarMfaAsync(web); // También se le exige segundo factor.
        var inicio = await web.GetStringAsync("/");
        Assert.Contains("/Admin/Empresas", inicio);
        Assert.DoesNotContain("/Admin/Auditoria", inicio);
        foreach (var pagina in new[] { "/Admin/Aplicaciones", "/Admin/Auditoria" })
            Assert.Equal(HttpStatusCode.Forbidden, (await web.GetAsync(pagina)).StatusCode);
        var (empresas, usuarios) = (await web.GetStringAsync("/Admin/Empresas"), await web.GetStringAsync("/Admin/Usuarios"));
        Assert.Contains(suya, empresas);
        Assert.DoesNotContain(ajena, empresas);
        Assert.Contains(compa, usuarios);
        Assert.DoesNotContain(extrano, usuarios);
        foreach (var ficha in new[] { fichaAjena, await FichaAsync(extrano), await FichaAsync("admin") })
            Assert.Equal(HttpStatusCode.NotFound, (await web.GetAsync(ficha)).StatusCode);

        await CrearEmpresaAsync(web, hija, guidSuya);
        Assert.Contains(
            "Elige la empresa",
            await (await web.EnviarAsync("/Admin/Empresas", new() { ["RazonSocial"] = "Raíz" })).TextoAsync()
        );
        Assert.Contains(
            "más permisos",
            await (await EnviarAsync(web, await FichaAsync(compa), "Roles", new() { ["Rol"] = "Admin" })).TextoAsync()
        );
        await using (var db = sso.CrearContexto())
            Assert.True(await db.Auditoria.AnyAsync(e => e.Tipo == TipoEvento.AdministracionEmpresa && e.Detalle!.Contains(hija)));

        await EnviarAsync(admin, fichaJefe, "Roles", new() { ["Rol"] = "Usuario" });
        Assert.Equal(HttpStatusCode.Forbidden, (await web.GetAsync("/Admin/Empresas")).StatusCode); // Sin volver a entrar.
    }

    [Fact]
    public async Task A_quien_solo_administra_por_un_acceso_se_le_pide_segundo_factor_al_entrar()
    {
        var admin = await AdminAsync();
        var (otra, nombre) = (Nombre("Otra"), await sso.RegistrarAsync());
        var (_, guid) = await CrearEmpresaAsync(admin, otra);
        await EnviarAsync(admin, await FichaAsync(nombre), "Conceder", new() { ["Rol"] = "AdminEmpresa", ["Empresa"] = guid });

        var web = sso.Navegador();
        Assert.Contains("/Cuenta/ActivarMfa", (await web.LoginAsync(nombre, SsoFactory.Password)).Headers.Location!.ToString());
        await SsoFactory.ActivarMfaAsync(web);
        Assert.Contains("/Admin/Empresas", await web.GetStringAsync("/"));
        Assert.Contains(otra, await web.GetStringAsync("/Admin/Empresas"));
        Assert.DoesNotContain("handler=Desactivar", await web.GetStringAsync("/Cuenta/Seguridad"));
    }

    [Fact]
    public async Task Una_fecha_mal_escrita_no_concede_un_acceso_sin_fin()
    {
        var admin = await AdminAsync();
        var (_, guid) = await CrearEmpresaAsync(admin, Nombre("Otra"));
        var ficha = await FichaAsync(await sso.RegistrarAsync());
        Task<HttpResponseMessage> ConcederAsync(string hasta) =>
            EnviarAsync(
                admin,
                ficha,
                "Conceder",
                new()
                {
                    ["Rol"] = "AdminEmpresa",
                    ["Empresa"] = guid,
                    ["Hasta"] = hasta,
                }
            );
        Assert.Contains("Revisa los datos", await (await ConcederAsync("mañana")).TextoAsync());
        Assert.Contains("Revisa los datos", await (await EnviarAsync(admin, ficha, "Roles", new() { ["Rol"] = "Jefe" })).TextoAsync());
        await ConcederAsync("2099-12-31");
        var html = await admin.GetStringAsync(ficha);
        Assert.Contains("hasta el 2099-12-31 incluido", html);
        await EnviarAsync(
            admin,
            ficha,
            "Retirar",
            new() { ["acceso"] = Regex.Match(html, "name=\"acceso\" value=\"([^\"]+)").Groups[1].Value }
        );
        Assert.DoesNotContain("incluido", await admin.GetStringAsync(ficha));
    }

    [Fact]
    public async Task Una_aplicacion_deshabilitada_no_admite_usuarios_ni_tokens_largos()
    {
        var admin = await AdminAsync();
        var nombre = await sso.RegistrarAsync();
        var web = sso.Navegador();
        await web.LoginAsync(nombre, SsoFactory.Password);
        var campos = new Dictionary<string, string>
        {
            ["Nombre"] = "copias",
            ["Api"] = "otra-api",
            ["Meses"] = "6",
            ["Password"] = SsoFactory.Password,
        };
        campos["Codigo"] = (await SsoFactory.ActivarMfaAsync(web, SsoFactory.Password)).Codigos[0];
        var token = Regex
            .Match(await (await EnviarAsync(web, "/Cuenta/Tokens", "Crear", campos)).TextoAsync(), "id=\"token\">([^<]+)")
            .Groups[1]
            .Value;
        async Task<JsonElement> ValidarAsync() =>
            await (
                await sso.Navegador()
                    .PostAsync(
                        "/connect/introspect",
                        new FormUrlEncodedContent(
                            new Dictionary<string, string>
                            {
                                ["client_id"] = "otra-api",
                                ["client_secret"] = "secreto-otra",
                                ["token"] = token,
                            }
                        )
                    )
            ).Content.ReadFromJsonAsync<JsonElement>();
        var valido = await ValidarAsync();
        Assert.Equal((true, "Acme"), (valido.GetProperty("active").GetBoolean(), valido.GetProperty("empresa").GetString()));
        Assert.True(Guid.TryParse(valido.GetProperty("empresa_id").GetString(), out _));

        await EnviarAsync(admin, "/Admin/Aplicacion/otra-api", "Habilitar", new() { ["habilitar"] = "false" });
        Assert.False((await ValidarAsync()).GetProperty("active").GetBoolean());
        Assert.DoesNotContain("value=\"otra-api\"", await web.GetStringAsync("/Cuenta/Tokens"));
        await EnviarAsync(admin, "/Admin/Aplicacion/otra-api", "Habilitar", new() { ["habilitar"] = "true" });
        Assert.True((await ValidarAsync()).GetProperty("active").GetBoolean());
    }

    [Fact]
    public async Task Al_arrancar_con_issuer_este_SSO_queda_registrado()
    {
        for (var i = 0; i < 2; i++)
        {
            await using var app = sso.WithWebHostBuilder(b => b.UseSetting("Sso:Issuer", "https://sso.example.com/"));
            Assert.Equal(HttpStatusCode.OK, (await SsoFactory.Navegador(app).GetAsync("/Cuenta/Login")).StatusCode);
        }
        await using var db = sso.CrearContexto();
        Assert.Single(await db.ProveedoresSso.Where(p => p.Issuer.Contains("sso.example.com")).ToListAsync());
    }
}
