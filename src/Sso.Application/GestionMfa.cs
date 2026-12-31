using Sso.Domain;
using Sso.Domain.Puertos;

namespace Sso.Application;

/// <param name="Sesion">Sesión abierta al activar, si se hizo a mitad de un login.</param>
public record ResultadoActivacion(string? Error, IReadOnlyList<string>? Codigos = null, SesionUsuario? Sesion = null);

/// <summary>El usuario administra su propio segundo factor.</summary>
public class GestionMfa(
    SegundoFactor mfa,
    VerificadorCredenciales credenciales,
    IniciarSesion login,
    IUsuarioRepository usuarios,
    ISeguridadRepository seguridad,
    Autorizador autorizador,
    IUnidadDeTrabajo trabajo,
    Alertas alertas,
    Auditoria auditoria,
    TimeProvider reloj
)
{
    public Task<byte[]> ObtenerSecretoPendienteAsync(Usuario usuario, CancellationToken ct = default) =>
        mfa.ObtenerPendienteAsync(usuario, ct);

    public Task<int> CodigosDisponiblesAsync(Usuario usuario, CancellationToken ct = default) =>
        seguridad.CodigosDisponiblesAsync(usuario.Guid, ct);

    public async Task<bool> PuedeDesactivarAsync(Usuario usuario, CancellationToken ct = default) =>
        !await autorizador.ExigeSegundoFactorAsync(usuario, ct);

    /// <param name="sesion">Sesión actual, o null si el usuario está a mitad del login y ya acertó la contraseña.</param>
    public async Task<ResultadoActivacion> ActivarAsync(
        Usuario usuario,
        SesionUsuario? sesion,
        string password,
        string codigo,
        ContextoAcceso contexto,
        CancellationToken ct = default
    )
    {
        // Con la sesión ya abierta se pide la contraseña: quien use un equipo ajeno no debe poder adueñarse de la cuenta.
        if (sesion is not null)
        {
            if (await credenciales.ConfirmarIdentidadAsync(usuario, password, null, contexto, ct) is { } error)
                return new(error);
        }
        else if (usuario.ComprobarAcceso(reloj.Ahora()) is var estado and not ResultadoAcceso.Permitido)
            return new(Mensajes.De(estado));

        var cambio = await CambiarAsync(
            usuario.Guid,
            "Se ha activado la verificación en dos pasos.",
            contexto,
            async u =>
            {
                var codigos = await mfa.ActivarAsync(u, codigo, ct);
                if (codigos is not null && sesion is not null)
                    await seguridad.MarcarMfaAsync(sesion.Guid, ct);
                return codigos;
            },
            ct
        );
        if (cambio is not var (activado, nuevos))
            return new(Mensajes.De(ResultadoAcceso.MfaInvalido));
        return new(null, nuevos, sesion is null ? (await login.CompletarAsync(activado, contexto, conMfa: true, ct)).Sesion : null);
    }

    public async Task<(string? Error, IReadOnlyList<string>? Codigos)> RegenerarCodigosAsync(
        Usuario usuario,
        string password,
        string? codigo,
        ContextoAcceso contexto,
        CancellationToken ct = default
    )
    {
        if (!usuario.MfaActivo)
            return (null, null);
        if (await credenciales.ConfirmarIdentidadAsync(usuario, password, codigo, contexto, ct) is { } error)
            return (error, null);
        var cambio = await CambiarAsync(
            usuario.Guid,
            "Se han generado códigos de recuperación nuevos.",
            contexto,
            async u => await mfa.RegenerarCodigosAsync(u, ct),
            ct
        );
        return (null, cambio?.Codigos);
    }

    /// <summary>No hace nada si el usuario está obligado a tener segundo factor. Devuelve un error, o null.</summary>
    public async Task<string?> DesactivarAsync(
        Usuario usuario,
        string password,
        string? codigo,
        ContextoAcceso contexto,
        CancellationToken ct = default
    )
    {
        if (!usuario.MfaActivo)
            return null;
        if (await credenciales.ConfirmarIdentidadAsync(usuario, password, codigo, contexto, ct) is { } error)
            return error;
        if (!await PuedeDesactivarAsync(usuario, ct))
            return null;
        await CambiarAsync(
            usuario.Guid,
            "Se ha desactivado la verificación en dos pasos.",
            contexto,
            async u =>
            {
                await mfa.DesactivarAsync(u, ct);
                return [];
            },
            ct
        );
        return null;
    }

    /// <summary>El cambio y su auditoría se guardan juntos. Null si no llega a hacerse.</summary>
    /// <param name="cambio">Devuelve los códigos de recuperación que quedan por enseñar, o null si no cambia nada.</param>
    private async Task<(Usuario Usuario, IReadOnlyList<string> Codigos)?> CambiarAsync(
        Guid guid,
        string detalle,
        ContextoAcceso contexto,
        Func<Usuario, Task<IReadOnlyList<string>?>> cambio,
        CancellationToken ct
    )
    {
        var hecho = await trabajo.EnTransaccionAsync<(Usuario Usuario, IReadOnlyList<string> Codigos)?>(
            async () =>
            {
                var usuario = (await usuarios.ObtenerAsync(guid, ct))!; // Aquí dentro: si hay que repetirlo, parte de lo guardado.
                if (await cambio(usuario) is not { } codigos)
                    return null;
                await auditoria.RegistrarAsync(TipoEvento.MfaModificado, guid, contexto, detalle, ct: ct);
                return (usuario, codigos);
            },
            ct
        );
        // Después de guardar y aunque quien lo pidió se haya ido: un correo no se puede deshacer.
        if (hecho is var (cambiado, _))
            await alertas.CrearAsync(TipoAlerta.MfaModificado, cambiado, contexto.Ip, detalle, CancellationToken.None);
        return hecho;
    }
}
