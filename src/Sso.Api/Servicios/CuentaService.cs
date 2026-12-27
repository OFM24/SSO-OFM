using System.Text.RegularExpressions;
using Artifact.Sso.MySql.Entities;
using Artifact.Sso.MySql.Repositories;
using Artifact.Sso.MySql.Security;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using MySqlConnector;

namespace Sso.Api.Servicios;

/// <param name="Usuario">Presente si la contraseña era correcta y solo falta, como mucho, el segundo factor.</param>
/// <param name="Sesion">Presente solo si el acceso se completó.</param>
public record ResultadoLogin(ResultadoAcceso Estado, Usuario? Usuario, SesionUsuario? Sesion);

public record SesionValida(Usuario Usuario, SesionUsuario Sesion);

public partial class CuentaService(IUsuarioRepository usuarios, ISeguridadRepository seguridad, PasswordService passwords, MfaService mfa,
    PasswordsFiltradas filtradas, AlertasService alertas, IOptions<SsoOptions> opciones, ILogger<CuentaService> log)
{
    public static readonly TimeSpan VigenciaWeb = TimeSpan.FromHours(8);
    public static readonly TimeSpan VigenciaTokens = TimeSpan.FromDays(14);
    private const int PasswordLongitudMaxima = 128;
    private readonly SsoOptions _opciones = opciones.Value;

    /// <summary>Comprueba usuario y contraseña y, si se indica, el segundo factor.</summary>
    public async Task<ResultadoLogin> LoginAsync(string identificador, string password, ContextoAcceso contexto, string? codigoMfa = null, CancellationToken ct = default)
    {
        using var traza = Telemetria.Trazas.StartActivity("sso.login");
        var (estado, usuario) = await VerificarCredencialesAsync(identificador, password, contexto.Ip, ct);
        // El estado de la cuenta solo se revela a quien conoce la contraseña.
        if (estado == ResultadoAcceso.Permitido) estado = usuario!.ComprobarAcceso(DateTime.UtcNow);
        if (estado != ResultadoAcceso.Permitido) return await RechazarAsync(estado, usuario, contexto, ct);

        if (usuario!.MfaActivo)
            return string.IsNullOrEmpty(codigoMfa)
                ? await RechazarAsync(ResultadoAcceso.MfaRequerido, usuario, contexto, ct)
                : await ComprobarMfaAsync(usuario, codigoMfa, contexto, ct);
        if (_opciones.MfaObligatorioAdmin && usuario.RolId == Rol.AdminId)
            return await RechazarAsync(ResultadoAcceso.MfaPorActivar, usuario, contexto, ct);
        return await CompletarAsync(usuario, contexto, conMfa: false, ct);
    }

    /// <summary>Segundo paso del acceso web, tras una contraseña correcta.</summary>
    public async Task<ResultadoLogin> LoginMfaAsync(Usuario usuario, string codigo, ContextoAcceso contexto, CancellationToken ct = default)
    {
        using var traza = Telemetria.Trazas.StartActivity("sso.login_mfa");
        var estado = usuario.ComprobarAcceso(DateTime.UtcNow);
        return estado == ResultadoAcceso.Permitido
            ? await ComprobarMfaAsync(usuario, codigo, contexto, ct)
            : await RechazarAsync(estado, usuario, contexto, ct);
    }

    private async Task<ResultadoLogin> ComprobarMfaAsync(Usuario usuario, string codigo, ContextoAcceso contexto, CancellationToken ct)
    {
        if (await mfa.ValidarAsync(usuario, codigo, ct)) return await CompletarAsync(usuario, contexto, conMfa: true, ct);
        await RegistrarFalloAsync(usuario, contexto.Ip, ct);
        return await RechazarAsync(ResultadoAcceso.MfaInvalido, usuario, contexto, ct);
    }

    /// <summary>Abre la sesión. Quien llama ya ha comprobado todos los factores.</summary>
    public async Task<ResultadoLogin> CompletarAsync(Usuario usuario, ContextoAcceso contexto, bool conMfa, CancellationToken ct = default)
    {
        var (hayAnteriores, conocido) = await seguridad.ComprobarOrigenAsync(usuario.Guid, contexto.DispositivoId, contexto.Red, ct);
        var ahora = DateTime.UtcNow;
        usuario.LastLogin = ahora;
        // Solo aquí: si se hiciera al acertar la contraseña, permitiría probar códigos MFA sin límite.
        usuario.IntentosFallidos = 0;
        usuario.BloqueadoHasta = null;
        var sesion = new SesionUsuario
        {
            UsuarioGuid = usuario.Guid, Tipo = contexto.Tipo, Cliente = contexto.Cliente, DispositivoId = contexto.DispositivoId,
            Ip = contexto.Ip, Red = contexto.Red, UserAgent = contexto.UserAgent, Mfa = conMfa, FechaCreado = ahora, UltimoUso = ahora,
            Expira = ahora + (contexto.Tipo == TipoSesion.Web ? VigenciaWeb : VigenciaTokens)
        };
        seguridad.Agregar(sesion);
        await RegistrarAccesoAsync(ResultadoAcceso.Permitido, usuario, contexto, ct);
        if (hayAnteriores && !conocido)
            await alertas.CrearAsync(TipoAlerta.AccesoNuevo, usuario, contexto.Ip,
                $"Acceso desde un dispositivo y una red nuevos: {ContextoAcceso.DescribirDispositivo(contexto.UserAgent)}.", ct);
        return new ResultadoLogin(ResultadoAcceso.Permitido, usuario, sesion);
    }

    private async Task<ResultadoLogin> RechazarAsync(ResultadoAcceso estado, Usuario? usuario, ContextoAcceso contexto, CancellationToken ct)
    {
        await RegistrarAccesoAsync(estado, usuario, contexto, ct);
        return new ResultadoLogin(estado, estado is ResultadoAcceso.MfaRequerido or ResultadoAcceso.MfaPorActivar ? usuario : null, null);
    }

    private async Task RegistrarAccesoAsync(ResultadoAcceso estado, Usuario? usuario, ContextoAcceso contexto, CancellationToken ct)
    {
        usuarios.Auditar(usuario?.Guid, estado, contexto.Ip);
        await usuarios.GuardarAsync(ct);
        System.Diagnostics.Activity.Current?.SetTag("sso.resultado", estado.ToString());
        Telemetria.Logins.Add(1, new KeyValuePair<string, object?>("resultado", estado.ToString()));
        // No se registra el identificador escrito: a veces es la contraseña, tecleada en el campo equivocado.
        log.Log(estado is ResultadoAcceso.Permitido or ResultadoAcceso.MfaRequerido ? LogLevel.Information : LogLevel.Warning,
            "Acceso {Resultado}: usuario {UsuarioGuid}, IP {Ip}, tipo {Tipo}, cliente {Cliente}", estado, usuario?.Guid, contexto.Ip, contexto.Tipo, contexto.Cliente);
    }

    /// <summary>Devuelve un mensaje de error, o null si el usuario se creó (pendiente de verificar).</summary>
    public async Task<string?> RegistrarAsync(string nombreUsuario, string email, string password, string empresa,
        int rolId = Rol.UsuarioId, bool verificado = false, CancellationToken ct = default)
    {
        nombreUsuario = nombreUsuario.Trim();
        email = email.Trim().ToLowerInvariant();
        empresa = empresa.Trim();
        if (!NombreValido().IsMatch(nombreUsuario))
            return "El nombre de usuario debe tener entre 3 y 64 caracteres: letras sin acento, números, punto, guion o guion bajo.";
        if (email.Length > 254 || !EmailValido().IsMatch(email)) return "El email no es válido.";
        if (empresa.Length is 0 or > 150) return "La empresa es obligatoria (máximo 150 caracteres).";
        if (await ValidarPasswordAsync(password, nombreUsuario, email, ct) is { } error) return error;

        const string duplicado = "El nombre de usuario o el email no están disponibles.";
        if (await usuarios.ExisteAsync(nombreUsuario, email, ct)) return duplicado;

        var usuario = new Usuario
        {
            NombreUsuario = nombreUsuario, Email = email, RolId = rolId, Verificado = verificado,
            Objeto = new Objeto { Tipo = TipoObjeto.Usuario, Empresa = empresa, Sistema = "SSO", Validated = verificado }
        };
        usuario.EstablecerPassword(passwords.Hash(password), DateTime.UtcNow, TimeSpan.FromDays(_opciones.PasswordVigenciaDias));
        usuarios.Agregar(usuario);
        try
        {
            await usuarios.GuardarAsync(ct);
        }
        catch (DbUpdateException ex) when (ex.InnerException is MySqlException { ErrorCode: MySqlErrorCode.DuplicateKeyEntry })
        {
            return duplicado; // Otra petición registró los mismos datos a la vez.
        }
        log.LogInformation("Usuario {UsuarioGuid} registrado", usuario.Guid);
        return null;
    }

    /// <summary>Permite cambiar también una contraseña fuera de vigencia. Devuelve un error, o null si se cambió.</summary>
    public async Task<string?> CambiarPasswordAsync(string identificador, string actual, string nueva, string? codigoMfa, ContextoAcceso contexto, CancellationToken ct = default)
    {
        var (estado, usuario) = await VerificarCredencialesAsync(identificador, actual, contexto.Ip, ct);
        if (estado == ResultadoAcceso.Permitido) estado = usuario!.ComprobarAcceso(DateTime.UtcNow);
        if (estado is not (ResultadoAcceso.Permitido or ResultadoAcceso.PasswordNoVigente))
        {
            await RegistrarAccesoAsync(estado, usuario, contexto, ct);
            return MensajeDe(estado);
        }
        // Antes que el segundo factor, para no gastar un código si la contraseña nueva no sirve.
        if (await ValidarPasswordAsync(nueva, usuario!.NombreUsuario, usuario.Email, ct) is { } error) return error;
        var anteriores = await usuarios.UltimosPasswordHashAsync(usuario.Guid, _opciones.PasswordHistorico, ct);
        if (anteriores.Prepend(usuario.PasswordHash).Any(h => passwords.Verificar(h, nueva)))
            return "La contraseña nueva no puede ser igual a una reciente.";
        if (await ExigirMfaAsync(usuario, codigoMfa, contexto, ct) is { } errorMfa) return errorMfa;

        usuarios.AgregarHistorico(usuario);
        usuario.EstablecerPassword(passwords.Hash(nueva), DateTime.UtcNow, TimeSpan.FromDays(_opciones.PasswordVigenciaDias));
        usuario.IntentosFallidos = 0;
        await usuarios.GuardarAsync(ct);
        await seguridad.CerrarSesionesAsync(usuario.Guid, ct: ct);
        await alertas.CrearAsync(TipoAlerta.PasswordCambiada, usuario, contexto.Ip, "Se ha cambiado la contraseña y se han cerrado todas las sesiones.", ct);
        return null;
    }

    /// <summary>Pide de nuevo contraseña y segundo factor antes de una operación sensible. Devuelve un error, o null.</summary>
    public async Task<string?> ConfirmarIdentidadAsync(Usuario usuario, string password, string? codigoMfa, ContextoAcceso contexto, CancellationToken ct = default)
    {
        var (estado, _) = await VerificarCredencialesAsync(usuario.NombreUsuario, password, contexto.Ip, ct);
        if (estado == ResultadoAcceso.Permitido) return await ExigirMfaAsync(usuario, codigoMfa, contexto, ct);
        await RegistrarAccesoAsync(estado, usuario, contexto, ct);
        return MensajeDe(estado);
    }

    private async Task<string?> ExigirMfaAsync(Usuario usuario, string? codigo, ContextoAcceso contexto, CancellationToken ct)
    {
        if (!usuario.MfaActivo) return null;
        if (string.IsNullOrEmpty(codigo)) return MensajeDe(ResultadoAcceso.MfaRequerido);
        if (await mfa.ValidarAsync(usuario, codigo, ct)) return null;
        await RegistrarFalloAsync(usuario, contexto.Ip, ct);
        await RegistrarAccesoAsync(ResultadoAcceso.MfaInvalido, usuario, contexto, ct);
        return MensajeDe(ResultadoAcceso.MfaInvalido);
    }

    public async Task<string?> RotarApiSecretAsync(Guid guid, CancellationToken ct = default)
    {
        if (await usuarios.ObtenerAsync(guid, ct) is not { } usuario) return null;
        var secreto = ApiSecretService.Rotar(usuario, DateTime.UtcNow.AddDays(_opciones.ApiSecretVigenciaDias));
        await usuarios.GuardarAsync(ct);
        log.LogInformation("API secret renovado: usuario {UsuarioGuid}", guid);
        return secreto;
    }

    /// <summary>Sesión emitida antes, o null si ya no es válida.</summary>
    /// <param name="ampliar">Prolonga la sesión este tiempo desde ahora.</param>
    public Task<SesionValida?> ValidarSesionAsync(string? guid, string? sello, string? sesion, TimeSpan? ampliar = null, CancellationToken ct = default) =>
        ValidarHuellaAsync(guid, Guid.TryParse(sello, out var valor) ? Servicios.Sesion.Huella(valor) : null, sesion, ampliar, ct);

    /// <summary>Igual que <see cref="ValidarSesionAsync"/>, a partir de la huella que lleva el access token.</summary>
    public async Task<SesionValida?> ValidarHuellaAsync(string? guid, string? huella, string? sesion, TimeSpan? ampliar = null, CancellationToken ct = default)
    {
        if (huella is null || !Guid.TryParse(guid, out var id) || !Guid.TryParse(sesion, out var idSesion)) return null;
        var usuario = await usuarios.ObtenerAsync(id, ct);
        if (usuario is null || Servicios.Sesion.Huella(usuario.SecurityStamp) != huella) return null;
        // El bloqueo temporal frena intentos de login; no debe permitir que un tercero cierre sesiones ajenas.
        if (usuario.ComprobarAcceso(DateTime.UtcNow) is not (ResultadoAcceso.Permitido or ResultadoAcceso.BloqueoTemporal)) return null;
        if (await seguridad.ObtenerSesionAsync(idSesion, id, ct) is not { } abierta) return null;

        var ahora = DateTime.UtcNow;
        var expira = ampliar is { } tiempo ? ahora + tiempo : abierta.Expira;
        // Se evita escribir en cada petición: basta con una precisión de minutos.
        if (ahora - abierta.UltimoUso > TimeSpan.FromMinutes(5) || expira - abierta.Expira > TimeSpan.FromHours(1))
            await seguridad.RegistrarUsoAsync(idSesion, expira, ct);
        return new SesionValida(usuario, abierta);
    }

    public static string MensajeDe(ResultadoAcceso estado) => estado switch
    {
        ResultadoAcceso.Bloqueado or ResultadoAcceso.ObjetoDeshabilitado => "La cuenta está bloqueada. Contacta con un administrador.",
        ResultadoAcceso.NoVerificado => "La cuenta está pendiente de verificación.",
        ResultadoAcceso.PasswordNoVigente => "La contraseña está fuera de su periodo de vigencia. Cámbiala para continuar.",
        ResultadoAcceso.MfaRequerido => "Introduce el código de tu aplicación de autenticación.",
        ResultadoAcceso.MfaInvalido => "El código no es válido o ya se ha usado.",
        _ => "Credenciales no válidas o cuenta bloqueada temporalmente."
    };

    private async Task<(ResultadoAcceso, Usuario?)> VerificarCredencialesAsync(string identificador, string password, string? ip, CancellationToken ct)
    {
        if (password.Length > PasswordLongitudMaxima) return (ResultadoAcceso.CredencialesInvalidas, null);
        var usuario = await usuarios.BuscarPorLoginAsync(identificador, ct);
        if (usuario is null || usuario.BloqueadoHasta > DateTime.UtcNow)
        {
            passwords.VerificarFicticio(password);
            await alertas.RegistrarFalloAsync(ct);
            return (usuario is null ? ResultadoAcceso.CredencialesInvalidas : ResultadoAcceso.BloqueoTemporal, usuario);
        }
        if (passwords.Verificar(usuario.PasswordHash, password)) return (ResultadoAcceso.Permitido, usuario);
        await RegistrarFalloAsync(usuario, ip, ct);
        return (ResultadoAcceso.CredencialesInvalidas, usuario);
    }

    private async Task RegistrarFalloAsync(Usuario usuario, string? ip, CancellationToken ct)
    {
        if (await usuarios.RegistrarFalloAsync(usuario.Guid, _opciones.MaximoIntentos, DateTime.UtcNow.AddMinutes(_opciones.BloqueoMinutos), ct))
            await alertas.CrearAsync(TipoAlerta.CuentaBloqueadaPorFallos, usuario, ip,
                $"Cuenta bloqueada {_opciones.BloqueoMinutos} minutos tras {_opciones.MaximoIntentos} intentos fallidos.", ct);
        await alertas.RegistrarFalloAsync(ct);
    }

    private async Task<string?> ValidarPasswordAsync(string password, string nombreUsuario, string email, CancellationToken ct)
    {
        if (password.Length < _opciones.PasswordLongitudMinima || password.Length > PasswordLongitudMaxima)
            return $"La contraseña debe tener entre {_opciones.PasswordLongitudMinima} y {PasswordLongitudMaxima} caracteres.";
        if (password.Contains(nombreUsuario, StringComparison.OrdinalIgnoreCase) || password.Contains(email, StringComparison.OrdinalIgnoreCase))
            return "La contraseña no puede contener el nombre de usuario ni el email.";
        return await filtradas.EstaFiltradaAsync(password, ct)
            ? "Esta contraseña aparece en filtraciones conocidas. Elige otra." : null;
    }

    [GeneratedRegex(@"\A[A-Za-z0-9._-]{3,64}\z")]
    private static partial Regex NombreValido();

    [GeneratedRegex(@"\A[^@\s]+@[^@\s]+\.[^@\s]+\z")]
    private static partial Regex EmailValido();
}
