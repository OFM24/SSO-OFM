using Microsoft.Extensions.Logging;
using Sso.Domain;
using Sso.Domain.Puertos;

namespace Sso.Application;

/// <summary>Acciones de un administrador sobre otra cuenta. Devuelven false si no existe.</summary>
public class AdministrarUsuarios(IUsuarioRepository usuarios, ISeguridadRepository seguridad, ITokenRepository tokens, IPasskeyRepository passkeys,
    IRolRepository roles, SegundoFactor mfa, Alertas alertas, Auditoria auditoria, ILogger<AdministrarUsuarios> log)
{
    public Task<bool> VerificarAsync(Guid guid, string? admin, ContextoAcceso? contexto = null, CancellationToken ct = default) =>
        EjecutarAsync("verificar", guid, admin, contexto, u => u.Verificar(), null, ct);

    public Task<bool> DesbloquearAsync(Guid guid, string? admin, ContextoAcceso? contexto = null, CancellationToken ct = default) =>
        EjecutarAsync("desbloquear", guid, admin, contexto, u => u.Desbloquear(), null, ct);

    public Task<bool> BloquearAsync(Guid guid, string? admin, ContextoAcceso? contexto = null, CancellationToken ct = default) =>
        EjecutarAsync("bloquear", guid, admin, contexto, u => u.Bloquear(), u => CerrarAccesosAsync(u.Guid, ct), ct);

    /// <summary>Por ejemplo, si se ha filtrado alguno.</summary>
    public Task<bool> RevocarTokensAsync(Guid guid, string? admin, ContextoAcceso? contexto = null, CancellationToken ct = default) =>
        EjecutarAsync("revocar-tokens", guid, admin, contexto, _ => { }, u => tokens.RevocarTodosAsync(u.Guid, ct), ct);

    /// <summary>Para quien pierde el móvil y los códigos de recuperación.</summary>
    public Task<bool> RestablecerMfaAsync(Guid guid, string? admin, ContextoAcceso? contexto = null, CancellationToken ct = default) =>
        EjecutarAsync("restablecer-mfa", guid, admin, contexto, u => u.RestablecerMfa(), async u =>
        {
            await mfa.DesactivarAsync(u, ct); // Borra también los códigos de recuperación.
            await passkeys.BorrarTodasAsync(u.Guid, ct);
            await CerrarAccesosAsync(u.Guid, ct);
            await alertas.CrearAsync(TipoAlerta.MfaModificado, u, null, "Un administrador ha restablecido el segundo factor de la cuenta y borrado sus passkeys.", ct);
        }, ct);

    public Task<Usuario?> ObtenerAsync(Guid guid, CancellationToken ct = default) => usuarios.ObtenerAsync(guid, ct);
    public Task<IReadOnlyList<Usuario>> BuscarAsync(string? texto, CancellationToken ct = default) => usuarios.ListarAsync(texto, 50, ct);
    public Task<IReadOnlyList<Rol>> RolesGlobalesAsync(CancellationToken ct = default) => usuarios.RolesAsync(ct);
    public Task<IReadOnlyList<RolAplicacion>> RolesDeAsync(Guid guid, CancellationToken ct = default) => roles.DeUsuarioAsync(guid, ct: ct);

    /// <summary>Asigna el rol global y los de cada aplicación. Los tokens ya emitidos lo reflejan al renovarse. Devuelve un error, o null.</summary>
    public async Task<string?> AsignarRolesAsync(Guid guid, int rolGlobal, IReadOnlyCollection<Guid> rolesAplicacion, string? admin, ContextoAcceso contexto, CancellationToken ct = default)
    {
        if (await usuarios.ObtenerAsync(guid, ct) is not { } usuario) return "El usuario no existe.";
        if ((await usuarios.RolesAsync(ct)).SingleOrDefault(r => r.Id == rolGlobal) is not { } global) return "El rol no existe.";
        // Así siempre queda, al menos, el administrador que hace el cambio.
        if (rolGlobal != usuario.RolId && guid.ToString() == admin) return "No puedes cambiar tu propio rol global.";
        var elegidos = (await roles.ListarAsync(ct: ct)).Where(r => rolesAplicacion.Contains(r.Guid)).ToList();
        await roles.EstablecerAsync(guid, [.. elegidos.Select(r => r.Guid)], ct);
        var detalle = $"roles: {string.Join(", ", elegidos.Select(r => $"{r.ClienteId}/{r.Nombre}").Prepend(global.Nombre))}";
        await EjecutarAsync(detalle, guid, admin, contexto, u => u.CambiarRol(rolGlobal), null, ct);
        return null;
    }

    /// <summary>No basta con comprobar el bloqueo: al desbloquear la cuenta volverían a valer.</summary>
    private async Task CerrarAccesosAsync(Guid usuario, CancellationToken ct)
    {
        await seguridad.CerrarSesionesAsync(usuario, ct: ct);
        await tokens.RevocarTodosAsync(usuario, ct);
    }

    private async Task<bool> EjecutarAsync(string accion, Guid guid, string? admin, ContextoAcceso? contexto, Action<Usuario> cambio, Func<Usuario, Task>? despues, CancellationToken ct)
    {
        if (await usuarios.ObtenerAsync(guid, ct) is not { } usuario) return false;
        cambio(usuario);
        await auditoria.RegistrarAsync(TipoEvento.AdministracionUsuario, guid, contexto, accion, actor: admin, ct: ct); // Guarda también el cambio.
        if (despues is not null) await despues(usuario);
        log.LogWarning("Administración: {Accion} sobre {UsuarioGuid} por {AdminGuid}", accion, guid, admin);
        return true;
    }
}
