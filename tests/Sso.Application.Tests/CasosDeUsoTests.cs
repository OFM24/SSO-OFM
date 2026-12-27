using Microsoft.Extensions.DependencyInjection;
using Sso.Domain;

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

    private T Caso<T>() where T : notnull => _servicios.GetRequiredService<T>();
    private Task<ResultadoLogin> LoginAsync(string password = Password, string? otp = null, ContextoAcceso? desde = null) =>
        Caso<IniciarSesion>().ConPasswordAsync("ana", password, desde ?? Casa, otp);

    private async Task<Usuario> CrearAsync(bool administrador = false)
    {
        var registro = Caso<RegistrarUsuario>();
        Assert.Null(await (administrador ? registro.PrimerAdministradorAsync("ana", "ana@example.com", Password, "Acme") : registro.EjecutarAsync("ana", "ana@example.com", Password, "Acme")));
        var usuario = Assert.Single(_falsos.Usuarios);
        if (!administrador) Assert.True(await Caso<AdministrarUsuarios>().VerificarAsync(usuario.Guid, "admin"));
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
        for (var i = 0; i < 4; i++) await LoginAsync("incorrecta");
        Assert.Empty(_falsos.Alertas);
        await LoginAsync("incorrecta");
        Assert.Equal(TipoAlerta.CuentaBloqueadaPorFallos, Assert.Single(_falsos.Alertas).Tipo);
        Assert.Equal("ana@example.com", Assert.Single(_falsos.Correos).Para);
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
        Assert.Contains("no están disponibles", await registro.EjecutarAsync("ana", "otra@example.com", Password, "Acme"));
        _falsos.Filtrada = true;
        Assert.Contains("filtraciones", await registro.EjecutarAsync("eva", "eva@example.com", Password, "Acme"));
        Assert.Single(_falsos.Usuarios);
    }

    [Fact]
    public async Task Restablecer_el_segundo_factor_cierra_sesiones_y_borra_los_codigos()
    {
        var usuario = await CrearAsync();
        await ActivarMfaAsync(usuario);
        Assert.True(await Caso<AdministrarUsuarios>().RestablecerMfaAsync(usuario.Guid, "admin"));
        Assert.Equal((false, 0, 0), (usuario.MfaActivo, _falsos.Codigos.Count, _falsos.Sesiones.Count));
        Assert.False(await Caso<AdministrarUsuarios>().BloquearAsync(Guid.NewGuid(), "admin"));
    }

    [Fact]
    public async Task Un_token_de_larga_duracion_caduca_a_los_seis_meses_y_hay_un_maximo_por_usuario()
    {
        var usuario = await CrearAsync();
        var (secreto, _) = await ActivarMfaAsync(usuario);
        var tokens = Caso<TokensLargaDuracion>();
        async Task<(string? Error, string? Valor)> PedirAsync()
        {
            _reloj.Momento += TimeSpan.FromMinutes(1); // Cada código sirve una sola vez.
            return await tokens.CrearAsync(usuario, "copias", "api", 6, Password, Codigo(secreto), Casa);
        }
        var (error, valor) = await PedirAsync();
        Assert.Null(error);
        var emitido = _reloj.Momento;
        for (var i = 1; i < TokenLargaDuracion.MaximoPorUsuario; i++) Assert.Null((await PedirAsync()).Error);
        Assert.Contains("más de 10", (await PedirAsync()).Error);

        _reloj.Momento = emitido.AddMonths(6).AddSeconds(-1);
        Assert.NotNull(await tokens.ValidarAsync(valor!)); // Aunque la contraseña caducó a los 90 días.
        _reloj.Momento = emitido.AddMonths(6);
        Assert.Null(await tokens.ValidarAsync(valor!));
    }
}
