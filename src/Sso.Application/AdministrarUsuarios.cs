using Sso.Domain;
using Sso.Domain.Puertos;

namespace Sso.Application;

/// <summary>Cambios de un administrador en el estado de otra cuenta. Dan false si no existe o no está en las ramas que administra.</summary>
public class AdministrarUsuarios(
    UsuariosGestionables gestionables,
    IUnidadDeTrabajo trabajo,
    ISeguridadRepository seguridad,
    ITokenRepository tokens,
    IPasskeyRepository passkeys,
    SegundoFactor mfa,
    Alertas alertas,
    TimeProvider reloj
)
{
    public Task<bool> VerificarAsync(Guid guid, Actor actor, CancellationToken ct = default) =>
        EjecutarAsync("verificar", guid, actor, u => u.Verificar(), null, ct);

    public Task<bool> DesbloquearAsync(Guid guid, Actor actor, CancellationToken ct = default) =>
        EjecutarAsync("desbloquear", guid, actor, u => u.Desbloquear(), null, ct);

    public Task<bool> BloquearAsync(Guid guid, Actor actor, CancellationToken ct = default) =>
        EjecutarAsync("bloquear", guid, actor, u => u.Bloquear(), u => CerrarAccesosAsync(u.Guid, ct), ct);

    /// <summary>Por ejemplo, si se ha filtrado alguno.</summary>
    public Task<bool> RevocarTokensAsync(Guid guid, Actor actor, CancellationToken ct = default) =>
        EjecutarAsync("revocar-tokens", guid, actor, _ => { }, u => tokens.RevocarTodosAsync(u.Guid, reloj.Ahora(), ct), ct);

    /// <summary>Para quien pierde el móvil y los códigos de recuperación.</summary>
    public async Task<bool> RestablecerMfaAsync(Guid guid, Actor actor, CancellationToken ct = default)
    {
        Usuario? restablecido = null;
        var hecho = await EjecutarAsync(
            "restablecer-mfa",
            guid,
            actor,
            u => u.RestablecerMfa(),
            async u =>
            {
                await mfa.DesactivarAsync(u, ct); // Borra también los códigos de recuperación.
                await passkeys.BorrarTodasAsync(u.Guid, ct);
                await CerrarAccesosAsync(u.Guid, ct);
                restablecido = u;
            },
            ct
        );
        // Después de guardar y aunque quien lo pidió se haya ido: un correo no se puede deshacer.
        if (hecho)
            await alertas.CrearAsync(
                TipoAlerta.MfaModificado,
                restablecido,
                null,
                "Un administrador ha restablecido el segundo factor de la cuenta y borrado sus passkeys.",
                CancellationToken.None
            );
        return hecho;
    }

    /// <summary>No basta con comprobar el bloqueo: al desbloquear la cuenta volverían a valer.</summary>
    private async Task CerrarAccesosAsync(Guid usuario, CancellationToken ct)
    {
        await seguridad.CerrarSesionesAsync(usuario, reloj.Ahora(), ct: ct);
        await tokens.RevocarTodosAsync(usuario, reloj.Ahora(), ct);
    }

    /// <summary>El cambio, sus efectos y la auditoría se guardan juntos: una cuenta no se queda bloqueada con los tokens sin revocar.</summary>
    private Task<bool> EjecutarAsync(
        string accion,
        Guid guid,
        Actor actor,
        Action<Usuario> cambio,
        Func<Usuario, Task>? efectos,
        CancellationToken ct
    ) =>
        trabajo.EnTransaccionAsync(
            async () =>
            {
                if (await gestionables.BuscarAsync(guid, actor.Guid, ct) is not var (_, usuario))
                    return false;
                cambio(usuario);
                if (efectos is not null)
                    await efectos(usuario);
                await gestionables.AuditarAsync(accion, guid, actor, ct); // Al final: bloquea la cadena, que es de todos.
                return true;
            },
            ct
        );
}
