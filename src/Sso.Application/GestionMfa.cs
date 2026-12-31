using Sso.Domain;
using Sso.Domain.Puertos;

namespace Sso.Application;

/// <param name="Sesion">Sesión abierta al activar, si se hizo a mitad de un login.</param>
public record ResultadoActivacion(string? Error, IReadOnlyList<string>? Codigos = null, SesionUsuario? Sesion = null);

/// <summary>El usuario administra su propio segundo factor.</summary>
public class GestionMfa(SegundoFactor mfa, VerificadorCredenciales credenciales, IniciarSesion login, ISeguridadRepository seguridad, Autorizador autorizador, Alertas alertas, Auditoria auditoria,
    TimeProvider reloj)
{
    public Task<byte[]> ObtenerSecretoPendienteAsync(Usuario usuario, CancellationToken ct = default) => mfa.ObtenerPendienteAsync(usuario, ct);

    public Task<int> CodigosDisponiblesAsync(Usuario usuario, CancellationToken ct = default) => seguridad.CodigosDisponiblesAsync(usuario.Guid, ct);

    public async Task<bool> PuedeDesactivarAsync(Usuario usuario, CancellationToken ct = default) => !await autorizador.ExigeSegundoFactorAsync(usuario, ct);

    /// <param name="sesion">Sesión actual, o null si el usuario está a mitad del login y ya acertó la contraseña.</param>
    public async Task<ResultadoActivacion> ActivarAsync(Usuario usuario, SesionUsuario? sesion, string password, string codigo, ContextoAcceso contexto, CancellationToken ct = default)
    {
        // Con la sesión ya abierta se pide la contraseña: quien use un equipo ajeno no debe poder adueñarse de la cuenta.
        if (sesion is not null)
        {
            if (await credenciales.ConfirmarIdentidadAsync(usuario, password, null, contexto, ct) is { } error) return new(error);
        }
        else if (usuario.ComprobarAcceso(reloj.Ahora()) is var estado and not ResultadoAcceso.Permitido) return new(Mensajes.De(estado));

        if (await mfa.ActivarAsync(usuario, codigo, ct) is not { } codigos) return new(Mensajes.De(ResultadoAcceso.MfaInvalido));
        await AvisarAsync(usuario, "Se ha activado la verificación en dos pasos.", contexto, ct);
        if (sesion is null) return new(null, codigos, (await login.CompletarAsync(usuario, contexto, conMfa: true, ct)).Sesion);
        await seguridad.MarcarMfaAsync(sesion.Guid, ct);
        return new(null, codigos);
    }

    public async Task<(string? Error, IReadOnlyList<string>? Codigos)> RegenerarCodigosAsync(Usuario usuario, string password, string? codigo, ContextoAcceso contexto, CancellationToken ct = default)
    {
        if (!usuario.MfaActivo) return (null, null);
        if (await credenciales.ConfirmarIdentidadAsync(usuario, password, codigo, contexto, ct) is { } error) return (error, null);
        var codigos = await mfa.RegenerarCodigosAsync(usuario, ct);
        await AvisarAsync(usuario, "Se han generado códigos de recuperación nuevos.", contexto, ct);
        return (null, codigos);
    }

    /// <summary>No hace nada si el usuario está obligado a tener segundo factor. Devuelve un error, o null.</summary>
    public async Task<string?> DesactivarAsync(Usuario usuario, string password, string? codigo, ContextoAcceso contexto, CancellationToken ct = default)
    {
        if (!usuario.MfaActivo) return null;
        if (await credenciales.ConfirmarIdentidadAsync(usuario, password, codigo, contexto, ct) is { } error) return error;
        if (!await PuedeDesactivarAsync(usuario, ct)) return null;
        await mfa.DesactivarAsync(usuario, ct);
        await AvisarAsync(usuario, "Se ha desactivado la verificación en dos pasos.", contexto, ct);
        return null;
    }

    private async Task AvisarAsync(Usuario usuario, string detalle, ContextoAcceso contexto, CancellationToken ct)
    {
        await auditoria.RegistrarAsync(TipoEvento.MfaModificado, usuario.Guid, contexto, detalle, ct: ct);
        await alertas.CrearAsync(TipoAlerta.MfaModificado, usuario, contexto.Ip, detalle, ct);
    }
}
