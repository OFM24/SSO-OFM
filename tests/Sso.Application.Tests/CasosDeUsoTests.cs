using Microsoft.Extensions.DependencyInjection;
using Sso.Domain;
using Sso.Domain.Organizacion;

namespace Sso.Application.Tests;

/// <summary>Reglas de los casos de uso, sin base de datos ni web.</summary>
public class CasosDeUsoTests
{
    private const string Password = "clave-larga-valida";
    private static readonly ContextoAcceso Casa = new(TipoSesion.Web, null, "10.0.0.1", "10.0.0.0/24", null, null);
    private readonly RelojFalso _reloj = new();
    private readonly Falsos _falsos = new();
    private readonly IServiceProvider _servicios;

    public CasosDeUsoTests() => _servicios = _falsos.Servicios(_reloj);

    private Actor Admin => new(_falsos.Admin.Guid, Casa);

    private T Caso<T>()
        where T : notnull => _servicios.GetRequiredService<T>();

    private Task<ResultadoLogin> LoginAsync(string password = Password, string? otp = null, ContextoAcceso? desde = null) =>
        Caso<IniciarSesion>().ConPasswordAsync("ana", password, desde ?? Casa, otp);

    private async Task<Usuario> CrearAsync(bool administrador = false)
    {
        var registro = Caso<RegistrarUsuario>();
        Assert.Null(
            await (
                administrador
                    ? registro.PrimerAdministradorAsync("ana", "ana@example.com", Password, "Acme")
                    : registro.EjecutarAsync("ana", "ana@example.com", Password, "Acme")
            )
        );
        var usuario = Assert.Single(_falsos.Usuarios);
        if (administrador)
            return usuario;
        Assert.Null(usuario.Objeto.EmpresaMasCercana); // Lo que escribe al registrarse no le da entrada a ninguna.
        var empresa = _falsos.Organizacion.Crear("Acme");
        _falsos.Organizacion.Asignar(
            new EmpresaAplicacion(empresa.Guid, _falsos.Organizacion.Aplicaciones[0].Guid, _reloj.Momento.UtcDateTime)
        );
        Assert.Null(await Caso<AdministrarPermisos>().AsignarEmpresaAsync(usuario.Guid, empresa.Guid, Admin));
        Assert.True(await Caso<AdministrarUsuarios>().VerificarAsync(usuario.Guid, Admin));
        _falsos.Eventos.Clear();
        return usuario;
    }

    private async Task<(byte[] Secreto, IReadOnlyList<string> Codigos)> ActivarMfaAsync(Usuario usuario)
    {
        var mfa = Caso<GestionMfa>();
        var secreto = await mfa.ObtenerSecretoPendienteAsync(usuario);
        var resultado = await mfa.ActivarAsync(usuario, null, "", Codigo(secreto), Casa);
        Assert.Null(resultado.Error);
        _falsos.Sesiones.Clear();
        return (secreto, resultado.Codigos!);
    }

    private string Codigo(byte[] secreto) => Totp.Codigo(secreto, Totp.Paso(_reloj.Momento));

    [Fact]
    public async Task Login_correcto_abre_una_sesion_y_lo_audita()
    {
        await CrearAsync();
        var resultado = await LoginAsync();
        Assert.Equal((ResultadoAcceso.Permitido, _reloj.Momento.UtcDateTime.AddHours(8)), (resultado.Estado, resultado.Sesion!.Expira));
        Assert.Equal([ResultadoAcceso.Permitido], _falsos.Auditoria);
        Assert.Equal(_reloj.Momento.UtcDateTime, resultado.Usuario!.LastLogin);
    }

    [Fact]
    public async Task Un_usuario_inexistente_cuesta_lo_mismo_y_da_la_misma_respuesta()
    {
        Assert.Equal(new ResultadoLogin(ResultadoAcceso.CredencialesInvalidas, null, null), await LoginAsync());
        Assert.Equal(1, _falsos.VerificacionesFicticias);
        await CrearAsync();
        Assert.Equal(new ResultadoLogin(ResultadoAcceso.CredencialesInvalidas, null, null), await LoginAsync("incorrecta"));
    }

    [Fact]
    public async Task El_estado_de_la_cuenta_solo_se_revela_con_la_password_correcta()
    {
        (await CrearAsync()).Bloquear();
        Assert.Equal(ResultadoAcceso.CredencialesInvalidas, (await LoginAsync("incorrecta")).Estado);
        Assert.Equal(ResultadoAcceso.Bloqueado, (await LoginAsync()).Estado);
        Assert.Empty(_falsos.Sesiones);
    }

    [Fact]
    public async Task La_password_caduca_a_los_90_dias()
    {
        await CrearAsync();
        _reloj.Momento += TimeSpan.FromDays(90);
        Assert.Equal(ResultadoAcceso.PasswordNoVigente, (await LoginAsync()).Estado);
        Assert.Null(await Caso<CambiarPassword>().EjecutarAsync("ana", Password, "otra-clave-bien-larga", null, Casa));
        Assert.Equal(ResultadoAcceso.Permitido, (await LoginAsync("otra-clave-bien-larga")).Estado);
    }

    [Fact]
    public async Task Con_segundo_factor_acertar_la_password_no_abre_sesion_ni_olvida_los_fallos()
    {
        var usuario = await CrearAsync();
        var (secreto, codigos) = await ActivarMfaAsync(usuario);
        var ultimo = usuario.LastLogin;
        _reloj.Momento += TimeSpan.FromMinutes(1);

        Assert.Equal((ResultadoAcceso.MfaRequerido, null), ((await LoginAsync()).Estado, (await LoginAsync()).Sesion));
        Assert.Equal(ResultadoAcceso.MfaInvalido, (await LoginAsync(otp: "abcdef")).Estado);
        Assert.Equal((1, ultimo), (_falsos.Fallos[usuario.Guid], usuario.LastLogin));
        Assert.Empty(_falsos.Sesiones);

        Assert.True((await LoginAsync(otp: Codigo(secreto))).Sesion!.Mfa);
        Assert.Equal(ResultadoAcceso.MfaInvalido, (await LoginAsync(otp: Codigo(secreto))).Estado); // Ya consumido.
        Assert.Equal(ResultadoAcceso.Permitido, (await LoginAsync(otp: codigos[0])).Estado);
        Assert.Equal(ResultadoAcceso.MfaInvalido, (await LoginAsync(otp: codigos[0])).Estado);
    }

    [Fact]
    public async Task Un_administrador_debe_activar_el_segundo_factor_y_no_puede_quitarlo()
    {
        var admin = await CrearAsync(administrador: true);
        Assert.Equal((ResultadoAcceso.MfaPorActivar, null), ((await LoginAsync()).Estado, (await LoginAsync()).Sesion));
        var (_, codigos) = await ActivarMfaAsync(admin);
        Assert.Null(await Caso<GestionMfa>().DesactivarAsync(admin, Password, codigos[0], Casa));
        Assert.True(admin.MfaActivo);
    }

    [Fact]
    public async Task El_ultimo_fallo_permitido_avisa_por_correo()
    {
        await CrearAsync();
        for (var i = 0; i < 4; i++)
            await LoginAsync("incorrecta");
        Assert.Empty(_falsos.Alertas);
        await LoginAsync("incorrecta");
        Assert.Equal(TipoAlerta.CuentaBloqueadaPorFallos, Assert.Single(_falsos.Alertas).Tipo);
        Assert.Equal("ana@example.com", Assert.Single(_falsos.Correos).Para);
    }

    [Fact]
    public async Task Cada_bloqueo_dura_el_doble_que_el_anterior_hasta_un_tope()
    {
        await CrearAsync();
        var duraciones = new List<double>();
        for (var vez = 0; vez < 5; vez++)
        {
            for (var i = 0; i < 5; i++)
                await LoginAsync("incorrecta");
            duraciones.Add((_falsos.UltimoBloqueo!.Value - _reloj.GetUtcNow().UtcDateTime).TotalMinutes);
        }
        Assert.Equal([15, 30, 60, 120, 120], duraciones);
    }

    [Fact]
    public async Task Solo_avisa_de_accesos_desde_un_origen_nuevo_si_hay_otros_anteriores()
    {
        await CrearAsync();
        await LoginAsync();
        await LoginAsync();
        Assert.Empty(_falsos.Alertas);
        await LoginAsync(desde: Casa with { Red = "192.0.2.0/24" });
        Assert.Equal(TipoAlerta.AccesoNuevo, Assert.Single(_falsos.Alertas).Tipo);
    }

    [Fact]
    public async Task Cambiar_la_password_cierra_las_sesiones_y_no_admite_una_reciente()
    {
        await CrearAsync();
        var (_, usuario, sesion) = await LoginAsync();
        var sello = usuario!.SecurityStamp.ToString();
        Task<SesionValida?> ValidarAsync() => Caso<Sesiones>().ValidarAsync(usuario.Guid.ToString(), sello, sesion!.Guid.ToString());
        Assert.NotNull(await ValidarAsync());

        var cambio = Caso<CambiarPassword>();
        Assert.Contains("reciente", await cambio.EjecutarAsync("ana", Password, Password, null, Casa));
        Assert.Null(await cambio.EjecutarAsync("ana", Password, "otra-clave-bien-larga", null, Casa));
        Assert.Null(await ValidarAsync());
        Assert.Contains("reciente", await cambio.EjecutarAsync("ana", "otra-clave-bien-larga", Password, null, Casa));
    }

    [Fact]
    public async Task Registro_rechaza_duplicados_y_passwords_filtradas()
    {
        await CrearAsync();
        var registro = Caso<RegistrarUsuario>();
        // Ni la respuesta ni el resultado dicen que ya existe: se entera quien recibe el correo.
        foreach (var (nombre, email) in new[] { ("ana", "otra@example.com"), ("otra", "ana@example.com") })
        {
            Assert.Null(await registro.EjecutarAsync(nombre, email, Password, "Acme"));
            Assert.Equal(email, _falsos.Correos[^1].Para);
        }
        Assert.Single(_falsos.Usuarios);
        _falsos.Filtrada = true;
        Assert.Contains("filtraciones", await registro.EjecutarAsync("eva", "eva@example.com", Password, "Acme"));
        Assert.Single(_falsos.Usuarios);
    }

    [Fact]
    public async Task Restablecer_el_segundo_factor_cierra_sesiones_y_borra_los_codigos()
    {
        var usuario = await CrearAsync();
        await ActivarMfaAsync(usuario);
        Assert.True(await Caso<AdministrarUsuarios>().RestablecerMfaAsync(usuario.Guid, Admin));
        Assert.Equal((false, 0, 0), (usuario.MfaActivo, _falsos.Codigos.Count, _falsos.Sesiones.Count));
        Assert.False(await Caso<AdministrarUsuarios>().BloquearAsync(Guid.NewGuid(), Admin));
    }

    [Fact]
    public async Task Un_token_de_larga_duracion_caduca_a_los_dos_anos_y_hay_un_maximo_por_usuario()
    {
        var usuario = await CrearAsync();
        var (secreto, _) = await ActivarMfaAsync(usuario);
        var tokens = Caso<TokensLargaDuracion>();
        async Task<(string? Error, string? Valor)> PedirAsync()
        {
            _reloj.Momento += TimeSpan.FromMinutes(1); // Cada código sirve una sola vez.
            return await tokens.CrearAsync(usuario, "copias", "api", 24, Password, Codigo(secreto), Casa);
        }
        var (error, valor) = await PedirAsync();
        Assert.Null(error);
        var emitido = _reloj.Momento;
        for (var i = 1; i < TokenLargaDuracion.MaximoPorUsuario; i++)
            Assert.Null((await PedirAsync()).Error);
        Assert.Contains("más de 10", (await PedirAsync()).Error);

        _reloj.Momento = emitido.AddYears(2).AddSeconds(-1);
        Assert.NotNull(await tokens.ValidarAsync(valor!)); // Aunque la contraseña caducó a los 90 días.
        _reloj.Momento = emitido.AddYears(2);
        Assert.Null(await tokens.ValidarAsync(valor!));
    }

    [Fact]
    public async Task Al_entrar_se_renueva_un_hash_antiguo_sin_cerrar_sesiones()
    {
        var usuario = await CrearAsync();
        var sello = usuario.SecurityStamp;
        _falsos.PrefijoHash = "nuevo:";
        await LoginAsync("incorrecta");
        Assert.StartsWith("hash:", usuario.PasswordHash);
        Assert.Equal(ResultadoAcceso.Permitido, (await LoginAsync()).Estado);
        Assert.Equal(("nuevo:" + Password, sello), (usuario.PasswordHash, usuario.SecurityStamp));
    }

    [Fact]
    public async Task Reutilizar_un_refresh_token_cierra_la_sesion_y_avisa_una_vez()
    {
        var usuario = await CrearAsync();
        var sesion = (await LoginAsync()).Sesion!;
        for (var i = 0; i < 2; i++)
            await Caso<Sesiones>().CerrarPorReutilizacionAsync(usuario.Guid.ToString(), sesion.Guid.ToString(), Casa);
        Assert.Empty(_falsos.Sesiones);
        Assert.Equal(TipoAlerta.RefreshTokenReutilizado, Assert.Single(_falsos.Alertas).Tipo);
        Assert.Single(_falsos.Eventos, e => e.Tipo == TipoEvento.RefreshTokenReutilizado);
    }

    [Fact]
    public async Task Una_passkey_abre_sesion_con_dos_factores_salvo_cuenta_bloqueada_o_contador_repetido()
    {
        var usuario = await CrearAsync(administrador: true); // Obligado a tener segundo factor: la passkey lo cumple.
        var passkey = new Passkey(usuario.Guid, "móvil", [1], [2], 0, _reloj.Momento.UtcDateTime);
        var login = Caso<IniciarSesion>();
        Assert.True((await login.ConPasskeyAsync(passkey, 1, Casa)).Sesion!.Mfa);
        Assert.Null((await login.ConPasskeyAsync(passkey, 0, Casa)).Sesion);
        usuario.Bloquear();
        Assert.Equal(
            (ResultadoAcceso.Bloqueado, null),
            ((await login.ConPasskeyAsync(passkey, 2, Casa)).Estado, (await login.ConPasskeyAsync(passkey, 3, Casa)).Sesion)
        );
    }

    [Fact]
    public async Task Un_administrador_asigna_roles_pero_no_cambia_el_suyo()
    {
        var usuario = await CrearAsync();
        var casos = Caso<AdministrarPermisos>();
        Assert.Contains("propio", await casos.AsignarRolesAsync(_falsos.Admin.Guid, CodigoRol.Usuario, [], Admin));
        foreach (var nadie in new[] { usuario.Guid, Guid.NewGuid() })
            Assert.Contains("no existe", await casos.AsignarRolesAsync(usuario.Guid, CodigoRol.Admin, [], new(nadie, Casa)));
        _falsos.RolesApp.Add(new RolAplicacion("crm", "editor"));
        Assert.Null(await casos.AsignarRolesAsync(usuario.Guid, CodigoRol.Admin, [_falsos.RolesApp[0].Guid], Admin));
        Assert.Equal(CodigoRol.Admin, usuario.Rol.Codigo);
        var evento = _falsos.Eventos[^1];
        Assert.Equal((TipoEvento.AdministracionUsuario, "rol: Admin; en aplicaciones: crm/editor"), (evento.Tipo, evento.Detalle));
        Assert.NotNull(evento.ActorGuid);
    }

    [Theory]
    [InlineData("https://app.example.com/callback", true)]
    [InlineData("http://localhost:5000/callback", true)]
    [InlineData("com.empresa.app:/callback", true)]
    [InlineData("http://app.example.com/callback", false)]
    [InlineData("https://*.example.com/callback", false)]
    [InlineData("https://app.example.com/callback#x", false)]
    [InlineData("https://user@app.example.com/callback", false)]
    [InlineData("javascript:alert(1)", false)]
    [InlineData("/callback", false)]
    public async Task Solo_se_registran_URL_de_vuelta_seguras(string uri, bool valida)
    {
        var (error, secreto) = await Caso<AdministrarAplicaciones>()
            .GuardarAsync(
                new()
                {
                    ClientId = "spa",
                    Nombre = "SPA",
                    RedirectUris = [uri],
                },
                nueva: true,
                Admin
            );
        Assert.Equal((valida, null), (error is null, secreto));
        Assert.Equal(valida, _falsos.Aplicaciones.Any(a => a.ClientId == "spa"));
    }

    [Fact]
    public async Task El_secreto_se_entrega_al_crearlo_y_lo_de_la_configuracion_no_se_toca()
    {
        var casos = Caso<AdministrarAplicaciones>();
        var app = new DatosCliente
        {
            ClientId = "servidor",
            Nombre = "Servidor",
            Confidencial = true,
        };
        Assert.Equal(43, (await casos.GuardarAsync(app, true, Admin)).Secreto!.Length); // 256 bits.
        Assert.Equal((null, null), await casos.GuardarAsync(app with { Nombre = "Otro" }, false, Admin));
        Assert.Contains("Ya existe", (await casos.GuardarAsync(app, true, Admin)).Error);
        Assert.Contains("no es una API", (await casos.GuardarAsync(app with { Audiencias = ["servidor"] }, false, Admin)).Error);
        Assert.Contains("configuración", (await casos.GuardarAsync(app with { ClientId = "api" }, false, Admin)).Error);
        Assert.False(await casos.BorrarAsync("api", Admin));
        Assert.Contains(
            "secreto",
            (
                await casos.GuardarAsync(
                    new()
                    {
                        ClientId = "x",
                        Nombre = "X",
                        Introspeccion = true,
                    },
                    true,
                    Admin
                )
            ).Error
        );
    }
}
