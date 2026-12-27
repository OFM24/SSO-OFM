using Microsoft.Extensions.Logging;
using Sso.Domain;
using Sso.Domain.Puertos;

namespace Sso.Application;

/// <summary>Acciones de un administrador sobre otra cuenta. Devuelven false si no existe.</summary>
public class AdministrarUsuarios(IUsuarioRepository usuarios, ISeguridadRepository seguridad, SegundoFactor mfa, Alertas alertas, ILogger<AdministrarUsuarios> log)
{
    public Task<bool> VerificarAsync(Guid guid, string? admin, CancellationToken ct = default) =>
        EjecutarAsync("verificar", guid, admin, u => u.Verificar(), null, ct);

    public Task<bool> DesbloquearAsync(Guid guid, string? admin, CancellationToken ct = default) =>
        EjecutarAsync("desbloquear", guid, admin, u => u.Desbloquear(), null, ct);

    public Task<bool> BloquearAsync(Guid guid, string? admin, CancellationToken ct = default) =>
        EjecutarAsync("bloquear", guid, admin, u => u.Bloquear(), u => seguridad.CerrarSesionesAsync(u.Guid, ct: ct), ct);

    /// <summary>Para quien pierde el móvil y los códigos de recuperación.</summary>
    public Task<bool> RestablecerMfaAsync(Guid guid, string? admin, CancellationToken ct = default) =>
        EjecutarAsync("restablecer-mfa", guid, admin, u => u.RestablecerMfa(), async u =>
        {
            await mfa.DesactivarAsync(u, ct); // Borra también los códigos de recuperación.
            await seguridad.CerrarSesionesAsync(u.Guid, ct: ct);
            await alertas.CrearAsync(TipoAlerta.MfaModificado, u, null, "Un administrador ha restablecido el segundo factor de la cuenta.", ct);
        }, ct);

    private async Task<bool> EjecutarAsync(string accion, Guid guid, string? admin, Action<Usuario> cambio, Func<Usuario, Task>? despues, CancellationToken ct)
    {
        if (await usuarios.ObtenerAsync(guid, ct) is not { } usuario) return false;
        cambio(usuario);
        await usuarios.GuardarAsync(ct);
        if (despues is not null) await despues(usuario);
        log.LogWarning("Administración: {Accion} sobre {UsuarioGuid} por {AdminGuid}", accion, guid, admin);
        return true;
    }
}
