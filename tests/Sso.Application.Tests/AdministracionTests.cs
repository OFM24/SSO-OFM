using Microsoft.Extensions.DependencyInjection;
using Sso.Domain;
using Sso.Domain.Organizacion;
using Sso.Domain.Tests;

namespace Sso.Application.Tests;

/// <summary>Quién puede administrar qué: Grupo › (Sur › Logística, Este).</summary>
public class AdministracionTests
{
    private static readonly ContextoAcceso Casa = new(TipoSesion.Web, null, "10.0.0.1", "10.0.0.0/24", null, null);
    private readonly RelojFalso _reloj = new();
    private readonly Falsos _falsos = new();
    private readonly IServiceProvider _servicios;
    private readonly Empresa _grupo,
        _sur,
        _logistica,
        _este;
    private readonly Usuario _admin,
        _delSur,
        _ana,
        _luis;

    public AdministracionTests()
    {
        _servicios = _falsos.Servicios(_reloj);
        var org = _falsos.Organizacion;
        _grupo = org.Crear("Grupo");
        _sur = org.Crear("Sur", _grupo);
        _logistica = org.Crear("Logística", _sur);
        _este = org.Crear("Este", _grupo);
        _admin = Crear("admin", Catalogo.RolAdmin, _grupo);
        _delSur = Crear("jefe", Catalogo.RolAdminEmpresa, _sur);
        _ana = Crear("ana", Catalogo.RolUsuario, _logistica);
        _luis = Crear("luis", Catalogo.RolUsuario, _este);
    }

    private Usuario Crear(string nombre, Rol rol, Empresa empresa)
    {
        var usuario = Catalogo.NuevoUsuario(nombre, rol, empresa.Objeto);
        usuario.Verificar();
        _falsos.Usuarios.Add(usuario);
        return usuario;
    }

    private AdministrarEmpresas Empresas => _servicios.GetRequiredService<AdministrarEmpresas>();
    private AdministrarPermisos Permisos => _servicios.GetRequiredService<AdministrarPermisos>();
    private ConsultarUsuarios Consulta => _servicios.GetRequiredService<ConsultarUsuarios>();
    private AdministrarUsuarios Usuarios => _servicios.GetRequiredService<AdministrarUsuarios>();

    private static Actor Por(Usuario usuario) => new(usuario.Guid, Casa);

    [Fact]
    public async Task Cada_administrador_ve_solo_sus_ramas()
    {
        Assert.Equal(["Este", "Grupo", "Logística", "Sur"], (await Empresas.ListarAsync(_admin.Guid)).Select(e => e.RazonSocial));
        Assert.Equal(["Logística", "Sur"], (await Empresas.ListarAsync(_delSur.Guid)).Select(e => e.RazonSocial));
        foreach (var nadie in new[] { _ana.Guid, Guid.NewGuid() })
            Assert.Empty(await Empresas.ListarAsync(nadie));
        Assert.Equal(["ana", "jefe"], (await Consulta.BuscarAsync(null, _delSur.Guid)).Select(u => u.NombreUsuario.Valor).Order());
        Assert.NotNull(await Consulta.FichaAsync(_ana.Guid, _delSur.Guid));
        Assert.Null(await Consulta.FichaAsync(_luis.Guid, _delSur.Guid));
        Assert.Null(await Empresas.FichaAsync(_este.Guid, _delSur.Guid));
    }

    [Fact]
    public async Task Fuera_de_su_rama_no_se_puede_cambiar_nada()
    {
        var jefe = Por(_delSur);
        Assert.False(await Usuarios.BloquearAsync(_luis.Guid, jefe));
        Assert.False(await Usuarios.BloquearAsync(_admin.Guid, jefe));
        Assert.True(await Usuarios.BloquearAsync(_ana.Guid, jefe));
        Assert.Contains("no existe", (await Empresas.CambiarAsync(_este.Guid, "X", null, jefe)).Error);
        Assert.Contains("no existe", (await Empresas.HabilitarAsync(_grupo.Guid, false, jefe)).Error);
        Assert.Contains("no existe", (await Empresas.CrearAsync("X", null, _este.Guid, jefe)).Error);
        Assert.Contains("Elige", (await Empresas.CrearAsync("X", null, null, jefe)).Error);
        Assert.Contains(
            "no existe",
            (await Empresas.EstablecerAplicacionesAsync(_sur.Guid, [_falsos.Organizacion.Aplicaciones[0].Guid], jefe)).Error
        );
        Assert.Equal((false, false, 4), (_luis.Blocked, _admin.Blocked, _falsos.Organizacion.Empresas.Count));
        Assert.Empty(_falsos.Organizacion.Asignaciones);
    }

    [Fact]
    public async Task Una_filial_nueva_cuelga_de_su_matriz_y_queda_auditada()
    {
        var (error, guid) = await Empresas.CrearAsync(" Talleres ", "b-1234567", _logistica.Guid, Por(_delSur));
        Assert.Null(error);
        var nueva = _falsos.Organizacion.Empresas.Single(e => e.Guid == guid);
        Assert.Equal(
            ("Talleres", "B1234567", _logistica.ObjetoGuid),
            (nueva.RazonSocial, nueva.IdentificadorFiscal!.Valor, nueva.Objeto.PadreGuid)
        );
        var evento = _falsos.Eventos[^1];
        Assert.Equal((TipoEvento.AdministracionEmpresa, _delSur.Guid), (evento.Tipo, evento.ActorGuid));
        Assert.NotNull((await Empresas.CrearAsync("Otra", "B1234567", null, Por(_admin))).Error);
    }

    [Fact]
    public async Task Mover_exige_administrar_el_origen_y_el_destino()
    {
        Assert.Contains("matriz", (await Empresas.MoverAsync(_sur.Guid, _logistica.Guid, Por(_delSur))).Error); // Se saldría de Grupo.
        Assert.Contains("no existe", (await Empresas.MoverAsync(_logistica.Guid, _este.Guid, Por(_delSur))).Error);
        Assert.NotNull((await Empresas.MoverAsync(_grupo.Guid, _logistica.Guid, Por(_admin))).Error); // Ciclo.
        Assert.Null((await Empresas.MoverAsync(_logistica.Guid, _este.Guid, Por(_admin))).Error);
        Assert.True(_ana.Objeto.EstaEn(_este.ObjetoGuid));
        Assert.Equal(4, _falsos.Organizacion.Bloqueos);
    }

    [Fact]
    public async Task Deshabilitar_una_empresa_deja_fuera_a_su_rama_pero_no_a_quien_lo_hace()
    {
        Assert.Contains("dependes", (await Empresas.HabilitarAsync(_sur.Guid, false, Por(_delSur))).Error);
        Assert.Null((await Empresas.HabilitarAsync(_sur.Guid, false, Por(_admin))).Error);
        Assert.Equal((false, true), (_ana.PuedeUsarTokens, _luis.PuedeUsarTokens));
        Assert.Null((await Empresas.HabilitarAsync(_sur.Guid, true, Por(_admin))).Error);
        Assert.True(_ana.PuedeUsarTokens);
    }

    [Fact]
    public async Task Las_filiales_no_heredan_las_aplicaciones_de_la_matriz()
    {
        var (org, acceso) = (_falsos.Organizacion, _servicios.GetRequiredService<AccesoAplicaciones>());
        Assert.Null((await Empresas.EstablecerAplicacionesAsync(_sur.Guid, [org.Aplicaciones[0].Guid, Guid.NewGuid()], Por(_admin))).Error);
        Assert.Equal(_sur, (await acceso.ConsultarAsync(_delSur, "api"))?.Empresa);
        Assert.Null(await acceso.ConsultarAsync(_ana, "api"));
        Assert.Null(await acceso.ConsultarAsync(_delSur, "otra"));

        var asignacion = Assert.Single(org.Asignaciones);
        await Empresas.EstablecerAplicacionesAsync(_sur.Guid, [org.Aplicaciones[0].Guid], Por(_admin));
        Assert.Same(asignacion, Assert.Single(org.Asignaciones)); // Conserva desde cuándo la tiene.
        org.Aplicaciones[0].Deshabilitar();
        Assert.Null(await acceso.ConsultarAsync(_delSur, "api"));
        await Empresas.EstablecerAplicacionesAsync(_sur.Guid, [], Por(_admin));
        Assert.Empty(org.Asignaciones);
    }

    [Fact]
    public async Task El_login_para_una_aplicacion_exige_que_su_empresa_la_tenga()
    {
        Task<ResultadoLogin> EntrarAsync() =>
            _servicios.GetRequiredService<IniciarSesion>().ConPasswordAsync("ana", "clave", Casa with { Cliente = "api" }, null);
        _ana.EstablecerPassword(_falsos.Hash("clave"), _reloj.Momento.UtcDateTime, TimeSpan.FromDays(1));
        Assert.Equal(ResultadoAcceso.AplicacionNoAsignada, (await EntrarAsync()).Estado);
        Assert.Empty(_falsos.Sesiones);
        await Empresas.EstablecerAplicacionesAsync(_logistica.Guid, [_falsos.Organizacion.Aplicaciones[0].Guid], Por(_admin));
        Assert.Equal(ResultadoAcceso.Permitido, (await EntrarAsync()).Estado);
    }

    [Fact]
    public async Task Nadie_da_mas_permisos_de_los_que_tiene()
    {
        var jefe = Por(_delSur);
        Assert.Contains("más permisos", await Permisos.AsignarRolesAsync(_ana.Guid, CodigoRol.Admin, [], jefe));
        Assert.Null(await Permisos.AsignarRolesAsync(_ana.Guid, CodigoRol.AdminEmpresa, [Guid.NewGuid()], jefe));
        Assert.Equal((CodigoRol.AdminEmpresa, "rol: AdminEmpresa"), (_ana.Rol.Codigo, _falsos.Eventos[^1].Detalle)); // Los roles de aplicaciones no los toca.
        Assert.Contains("no existe", await Permisos.AsignarEmpresaAsync(_ana.Guid, _este.Guid, jefe));
        Assert.Contains("no existe", await Permisos.AsignarEmpresaAsync(_luis.Guid, _sur.Guid, jefe));
        Assert.Null(await Permisos.AsignarEmpresaAsync(_ana.Guid, _sur.Guid, jefe));
        Assert.Equal(_sur.ObjetoGuid, _ana.Objeto.PadreGuid);
    }

    [Fact]
    public async Task Un_acceso_a_otra_empresa_vale_hasta_que_caduca_o_se_retira()
    {
        var (admin, hasta) = (Por(_admin), _reloj.Momento.UtcDateTime.AddDays(1));
        Assert.Contains("ningún permiso", await Permisos.ConcederAccesoAsync(_luis.Guid, _sur.Guid, CodigoRol.Usuario, null, admin));
        Assert.NotNull(await Permisos.ConcederAccesoAsync(_luis.Guid, _sur.Guid, CodigoRol.Admin, null, admin));
        Assert.Contains("no existe", await Permisos.ConcederAccesoAsync(_ana.Guid, _este.Guid, CodigoRol.AdminEmpresa, null, Por(_delSur)));

        Assert.Null(await Permisos.ConcederAccesoAsync(_luis.Guid, _sur.Guid, CodigoRol.AdminEmpresa, null, admin));
        Assert.Null(await Permisos.ConcederAccesoAsync(_luis.Guid, _sur.Guid, CodigoRol.AdminEmpresa, hasta, admin));
        var acceso = Assert.Single(_falsos.Organizacion.Accesos); // Conceder otra vez sustituye al anterior.
        Assert.Equal(["Logística", "Sur"], (await Empresas.ListarAsync(_luis.Guid)).Select(e => e.RazonSocial));
        _reloj.Momento = hasta;
        Assert.Empty(await Empresas.ListarAsync(_luis.Guid));

        Assert.False(await Permisos.RetirarAccesoAsync(_ana.Guid, acceso.Guid, admin)); // No es suyo.
        Assert.True(await Permisos.RetirarAccesoAsync(_luis.Guid, acceso.Guid, admin));
        Assert.Empty(_falsos.Organizacion.Accesos);
    }

    [Fact]
    public async Task Quien_solo_administra_por_un_acceso_tambien_necesita_segundo_factor()
    {
        _luis.EstablecerPassword(_falsos.Hash("clave"), _reloj.Momento.UtcDateTime, TimeSpan.FromDays(30));
        Task<ResultadoLogin> EntrarAsync() => _servicios.GetRequiredService<IniciarSesion>().ConPasswordAsync("luis", "clave", Casa);
        Assert.Equal(ResultadoAcceso.Permitido, (await EntrarAsync()).Estado);
        var hasta = _reloj.Momento.UtcDateTime.AddDays(1);
        Assert.Null(await Permisos.ConcederAccesoAsync(_luis.Guid, _sur.Guid, CodigoRol.AdminEmpresa, hasta, Por(_admin)));
        Assert.Equal(ResultadoAcceso.MfaPorActivar, (await EntrarAsync()).Estado);

        var mfa = _servicios.GetRequiredService<GestionMfa>();
        var secreto = await mfa.ObtenerSecretoPendienteAsync(_luis);
        var codigos = (await mfa.ActivarAsync(_luis, null, "", Totp.Codigo(secreto, Totp.Paso(_reloj.Momento)), Casa)).Codigos!;
        await mfa.DesactivarAsync(_luis, "clave", codigos[0], Casa);
        Assert.True(_luis.MfaActivo);
        _reloj.Momento = hasta; // Caducado el acceso, vuelve a ser cosa suya.
        await mfa.DesactivarAsync(_luis, "clave", codigos[1], Casa);
        Assert.False(_luis.MfaActivo);
        Assert.Equal(ResultadoAcceso.Permitido, (await EntrarAsync()).Estado);
    }

    [Fact]
    public async Task Solo_quien_gestiona_aplicaciones_puede_verlas_y_cambiarlas()
    {
        var casos = _servicios.GetRequiredService<AdministrarAplicaciones>();
        var servidor = new DatosCliente
        {
            ClientId = "servidor",
            Nombre = "Servidor",
            Confidencial = true,
        };
        Assert.Null((await casos.GuardarAsync(servidor, nueva: true, Por(_admin))).Error);
        _falsos.Eventos.Clear();
        foreach (var nadie in new[] { Por(_delSur), Por(_ana), new Actor(Guid.NewGuid(), Casa) })
        {
            Assert.Empty(await casos.ListarAsync(nadie.Guid));
            Assert.Null(await casos.FichaAsync("servidor", nadie.Guid));
            Assert.Contains("No puedes", (await casos.GuardarAsync(new() { ClientId = "spa", Nombre = "SPA" }, nueva: true, nadie)).Error);
            Assert.Null(await casos.RenovarSecretoAsync("servidor", nadie));
            Assert.False(await casos.BorrarAsync("servidor", nadie));
            Assert.Contains("No puedes", await casos.CrearRolAsync("servidor", "editor", nadie));
            await casos.HabilitarAsync("api", false, nadie);
        }
        Assert.Equal(["api", "servidor"], (await casos.ListarAsync(_admin.Guid)).Select(a => a.ClientId));
        Assert.True((await casos.FichaAsync("api", _admin.Guid))!.Habilitada);
        Assert.Empty(_falsos.Eventos);
    }

    [Fact]
    public async Task La_auditoria_completa_exige_su_permiso_y_sin_el_no_se_da_por_intacta()
    {
        var auditoria = _servicios.GetRequiredService<ConsultarAuditoria>();
        await Usuarios.BloquearAsync(_ana.Guid, Por(_delSur));
        Assert.Empty(await auditoria.UltimosAsync(_delSur.Guid, null, 50));
        Assert.False((await auditoria.ComprobarAsync(_delSur.Guid)).Comprobada);
        Assert.Single(await auditoria.UltimosAsync(_admin.Guid, null, 50));
        Assert.Equal((true, null), await auditoria.ComprobarAsync(_admin.Guid));
    }

    [Fact]
    public async Task Avisar_del_cierre_de_sesion_exige_un_emisor_tambien_en_la_configuracion()
    {
        var datos = new DatosCliente
        {
            ClientId = "crm",
            Nombre = "CRM",
            LogoutUri = "https://crm.example.com/logout",
        };
        var (panel, configuracion) = (
            _servicios.GetRequiredService<AdministrarAplicaciones>(),
            _servicios.GetRequiredService<AplicacionesDeConfiguracion>()
        );
        Assert.Contains("Sso:Issuer", (await panel.GuardarAsync(datos, nueva: true, Por(_admin))).Error);
        await Assert.ThrowsAsync<DominioException>(() => configuracion.GuardarAsync(datos, null, []));
        _falsos.Disponible = true;
        Assert.Null((await panel.GuardarAsync(datos, nueva: true, Por(_admin))).Error);
        await configuracion.GuardarAsync(datos, null, []);
    }

    [Fact]
    public async Task Este_SSO_se_registra_una_sola_vez()
    {
        var caso = _servicios.GetRequiredService<RegistrarSsoPropio>();
        for (var i = 0; i < 2; i++)
            await caso.EjecutarAsync("https://sso.example.com/");
        Assert.Null(Assert.Single(_falsos.Organizacion.Proveedores).Objeto.PadreGuid);
    }
}
