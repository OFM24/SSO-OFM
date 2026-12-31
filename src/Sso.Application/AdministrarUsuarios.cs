using Microsoft.Extensions.Logging;
using Sso.Domain;
using Sso.Domain.Organizacion;
using Sso.Domain.Puertos;

namespace Sso.Application;

/// <param name="RolesAsignables">Vacío si quien pregunta solo puede ver al usuario.</param>
/// <param name="AsignaRolesDeAplicacion">Si no, <paramref name="RolesDeAplicacion"/> es solo para consulta.</param>
public record FichaUsuario(Usuario Usuario, IReadOnlyList<Acceso> Accesos, IReadOnlyList<RolAplicacion> RolesDeAplicacion,
    bool PuedeGestionar, IReadOnlyList<Rol> RolesAsignables, bool AsignaRolesDeAplicacion);

/// <summary>Acciones de un administrador sobre otra cuenta. Las que devuelven bool dan false si no existe o no está en las ramas que administra.</summary>
public class AdministrarUsuarios(IUsuarioRepository usuarios, IObjetoRepository objetos, IEmpresaRepository empresas, IAccesoRepository accesos, Autorizador autorizador,
    IUnidadDeTrabajo trabajo, ISeguridadRepository seguridad, ITokenRepository tokens, IPasskeyRepository passkeys, IRolRepository roles, SegundoFactor mfa, Alertas alertas, Auditoria auditoria,
    TimeProvider reloj, ILogger<AdministrarUsuarios> log)
{
    private const string NoExiste = "El usuario no existe.";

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
    public async Task<bool> RestablecerMfaAsync(Guid guid, string? admin, ContextoAcceso? contexto = null, CancellationToken ct = default)
    {
        var hecho = await EjecutarAsync("restablecer-mfa", guid, admin, contexto, u => u.RestablecerMfa(), async u =>
        {
            await mfa.DesactivarAsync(u, ct); // Borra también los códigos de recuperación.
            await passkeys.BorrarTodasAsync(u.Guid, ct);
            await CerrarAccesosAsync(u.Guid, ct);
        }, ct);
        // Después de guardar y aunque quien lo pidió se haya ido: un correo no se puede deshacer.
        if (hecho && await usuarios.ObtenerAsync(guid, CancellationToken.None) is { } usuario)
            await alertas.CrearAsync(TipoAlerta.MfaModificado, usuario, null, "Un administrador ha restablecido el segundo factor de la cuenta y borrado sus passkeys.", CancellationToken.None);
        return hecho;
    }

    public async Task<IReadOnlyList<Usuario>> BuscarAsync(string? texto, string? admin, CancellationToken ct = default) =>
        await autorizador.DeAsync(admin, ct) is { } autoridad ? await usuarios.ListarAsync(texto, 50, autoridad.Ramas(Permiso.VerUsuarios), ct) : [];

    /// <summary>Nulo si no existe o quien pregunta no puede verlo.</summary>
    public async Task<FichaUsuario?> FichaAsync(Guid guid, string? admin, CancellationToken ct = default)
    {
        if (await autorizador.DeAsync(admin, ct) is not { } autoridad || await usuarios.ObtenerAsync(guid, ct) is not { } usuario
            || !autoridad.Puede(Permiso.VerUsuarios, usuario.Objeto)) return null;
        var gestiona = autoridad.PuedeGestionar(usuario);
        return new FichaUsuario(usuario, await accesos.DeUsuarioAsync(guid, ct), await roles.DeUsuarioAsync(guid, ct: ct), gestiona,
            gestiona ? [.. (await usuarios.RolesAsync(ct)).Where(r => autoridad.PuedeAsignar(r, usuario.Objeto))] : [],
            gestiona && autoridad.Tiene(Permiso.GestionarRoles));
    }

    /// <summary>Asigna el rol y los de cada aplicación. Los tokens ya emitidos lo reflejan al renovarse. Devuelve un error, o null.</summary>
    /// <param name="rolesAplicacion">Se ignora si el administrador no puede asignarlos.</param>
    public Task<string?> AsignarRolesAsync(Guid guid, CodigoRol codigo, IReadOnlyCollection<Guid> rolesAplicacion, string? admin, ContextoAcceso contexto, CancellationToken ct = default) =>
        trabajo.EnTransaccionAsync<string?>(async () =>
        {
            if (await GestionableAsync(guid, admin, ct) is not var (autoridad, usuario)) return NoExiste;
            var rol = (await usuarios.RolesAsync(ct)).Single(r => r.Codigo == codigo);
            if (!autoridad.PuedeAsignar(rol, usuario.Objeto)) return "No puedes asignar un rol con más permisos que el tuyo.";
            // Así siempre queda, al menos, el administrador que hace el cambio.
            if (rol.Guid != usuario.RolGuid && guid == autoridad.Usuario.Guid) return "No puedes cambiar tu propio rol.";
            var detalle = $"rol: {codigo}";
            if (autoridad.Tiene(Permiso.GestionarRoles))
            {
                var elegidos = (await roles.ListarAsync(ct: ct)).Where(r => rolesAplicacion.Contains(r.Guid)).ToList();
                await roles.EstablecerAsync(guid, [.. elegidos.Select(r => r.Guid)], ct);
                detalle += $"; en aplicaciones: {string.Join(", ", elegidos.Select(r => $"{r.ClienteId}/{r.Nombre}"))}";
            }
            usuario.CambiarRol(rol);
            await AuditarAsync(detalle, guid, admin, contexto, ct);
            return null;
        }, ct);

    /// <summary>Decide a qué empresa pertenece. Devuelve un error, o null.</summary>
    public Task<string?> AsignarEmpresaAsync(Guid guid, Guid empresa, string? admin, ContextoAcceso contexto, CancellationToken ct = default) =>
        IntentarAsync(async () =>
        {
            var (autoridad, usuario, destino) = await ConEmpresaAsync(guid, empresa, admin, ct);
            // Su rol pasa a valer en la empresa nueva.
            if (!autoridad.PuedeAsignar(usuario.Rol, destino.Objeto)) throw new DominioException("No puedes dar su rol en esa empresa.");
            await objetos.ObtenerAsync(usuario.ObjetoGuid, ct); // Completa el objeto con su tipo, que decide de qué puede colgar.
            usuario.AsignarA(destino.Objeto);
            await AuditarAsync($"empresa: {destino.RazonSocial} ({destino.Guid})", guid, admin, contexto, ct);
        });

    /// <summary>Le da un rol en otra empresa y su rama. Si ya lo tenía, cambia hasta cuándo. Devuelve un error, o null.</summary>
    public Task<string?> ConcederAccesoAsync(Guid guid, Guid empresa, CodigoRol codigo, DateTime? hastaUtc, string? admin, ContextoAcceso contexto, CancellationToken ct = default) =>
        IntentarAsync(async () =>
        {
            var (autoridad, _, destino) = await ConEmpresaAsync(guid, empresa, admin, ct);
            var rol = (await usuarios.RolesAsync(ct)).Single(r => r.Codigo == codigo);
            if (!rol.Administra) throw new DominioException("Ese rol no da ningún permiso.");
            if (!autoridad.PuedeAsignar(rol, destino.Objeto)) throw new DominioException("No puedes asignar un rol con más permisos que el tuyo.");
            var acceso = new Acceso(guid, destino.Objeto, rol, reloj.Ahora(), hastaUtc);
            foreach (var anterior in (await accesos.DeUsuarioAsync(guid, ct)).Where(a => a.ObjetoGuid == acceso.ObjetoGuid && a.RolGuid == rol.Guid)) accesos.Borrar(anterior);
            accesos.Agregar(acceso);
            await AuditarAsync($"conceder {codigo} en {destino.RazonSocial} hasta {hastaUtc?.ToString("yyyy-MM-dd") ?? "nuevo aviso"}", guid, admin, contexto, ct);
        });

    public async Task<bool> RetirarAccesoAsync(Guid guid, Guid acceso, string? admin, ContextoAcceso contexto, CancellationToken ct = default)
    {
        if (await GestionableAsync(guid, admin, ct) is not var (autoridad, _)
            || (await accesos.DeUsuarioAsync(guid, ct)).SingleOrDefault(a => a.Guid == acceso) is not { } existente
            || !autoridad.Puede(Permiso.GestionarUsuarios, await objetos.ObtenerAsync(existente.ObjetoGuid, ct))) return false;
        accesos.Borrar(existente);
        await AuditarAsync($"retirar {existente.Rol.Codigo} en {existente.Objeto.Nombre}", guid, admin, contexto, ct);
        return true;
    }

    private async Task<(Autoridad, Usuario)?> GestionableAsync(Guid guid, string? admin, CancellationToken ct) =>
        await autorizador.DeAsync(admin, ct) is { } autoridad && await usuarios.ObtenerAsync(guid, ct) is { } usuario && autoridad.PuedeGestionar(usuario) ? (autoridad, usuario) : null;

    /// <summary>El usuario y una empresa sobre la que se le va a dar algo: hay que administrar a los usuarios de ambos lados.</summary>
    private async Task<(Autoridad, Usuario, Empresa)> ConEmpresaAsync(Guid guid, Guid empresa, string? admin, CancellationToken ct)
    {
        if (await GestionableAsync(guid, admin, ct) is not var (autoridad, usuario)) throw new DominioException(NoExiste);
        if (await empresas.ObtenerAsync(empresa, ct) is not { } destino || !autoridad.Puede(Permiso.GestionarUsuarios, destino.Objeto)) throw new DominioException("La empresa no existe.");
        return (autoridad, usuario, destino);
    }

    /// <summary>No basta con comprobar el bloqueo: al desbloquear la cuenta volverían a valer.</summary>
    private async Task CerrarAccesosAsync(Guid usuario, CancellationToken ct)
    {
        await seguridad.CerrarSesionesAsync(usuario, ct: ct);
        await tokens.RevocarTodosAsync(usuario, ct);
    }

    /// <summary>El cambio, sus efectos y la auditoría se guardan juntos: una cuenta no se queda bloqueada con los tokens sin revocar.</summary>
    private Task<bool> EjecutarAsync(string accion, Guid guid, string? admin, ContextoAcceso? contexto, Action<Usuario> cambio, Func<Usuario, Task>? efectos, CancellationToken ct) =>
        trabajo.EnTransaccionAsync(async () =>
        {
            if (await GestionableAsync(guid, admin, ct) is not var (_, usuario)) return false;
            cambio(usuario);
            if (efectos is not null) await efectos(usuario);
            await AuditarAsync(accion, guid, admin, contexto, ct); // Al final: bloquea la cadena, que es de todos.
            return true;
        }, ct);

    /// <summary>Guarda también los cambios pendientes.</summary>
    private async Task AuditarAsync(string accion, Guid guid, string? admin, ContextoAcceso? contexto, CancellationToken ct)
    {
        await auditoria.RegistrarAsync(TipoEvento.AdministracionUsuario, guid, contexto, accion, actor: admin, ct: ct);
        log.LogWarning("Administración: {Accion} sobre {UsuarioGuid} por {AdminGuid}", accion, guid, admin);
    }

    private static async Task<string?> IntentarAsync(Func<Task> accion)
    {
        try
        {
            await accion();
            return null;
        }
        catch (DominioException ex)
        {
            return ex.Message;
        }
    }
}
