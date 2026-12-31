using Sso.Domain;
using Sso.Domain.Organizacion;
using Sso.Domain.Puertos;

namespace Sso.Application;

/// <summary>Qué puede hacer otra cuenta y dónde: su empresa, sus roles y sus accesos a otras empresas. Nadie da más de lo que tiene.</summary>
public class AdministrarPermisos(
    UsuariosGestionables gestionables,
    IUsuarioRepository usuarios,
    IObjetoRepository objetos,
    IEmpresaRepository empresas,
    IAccesoRepository accesos,
    IRolRepository roles,
    IUnidadDeTrabajo trabajo,
    TimeProvider reloj
)
{
    private const string NoExiste = "El usuario no existe.";

    /// <summary>Asigna el rol y los de cada aplicación. Los tokens ya emitidos lo reflejan al renovarse. Devuelve un error, o null.</summary>
    /// <param name="rolesAplicacion">Se ignora si el administrador no puede asignarlos.</param>
    public Task<string?> AsignarRolesAsync(
        Guid guid,
        CodigoRol codigo,
        IReadOnlyCollection<Guid> rolesAplicacion,
        Actor actor,
        CancellationToken ct = default
    ) =>
        trabajo.EnTransaccionAsync<string?>(
            async () =>
            {
                if (await gestionables.BuscarAsync(guid, actor.Guid, ct) is not var (autoridad, usuario))
                    return NoExiste;
                var rol = (await usuarios.RolesAsync(ct)).Single(r => r.Codigo == codigo);
                if (!autoridad.PuedeAsignar(rol, usuario.Objeto))
                    return "No puedes asignar un rol con más permisos que el tuyo.";
                // Así siempre queda, al menos, el administrador que hace el cambio.
                if (rol.Guid != usuario.RolGuid && guid == autoridad.Usuario.Guid)
                    return "No puedes cambiar tu propio rol.";
                var detalle = $"rol: {codigo}";
                if (autoridad.Tiene(Permiso.GestionarRoles))
                {
                    var elegidos = (await roles.ListarAsync(ct: ct)).Where(r => rolesAplicacion.Contains(r.Guid)).ToList();
                    await roles.EstablecerAsync(guid, [.. elegidos.Select(r => r.Guid)], ct);
                    detalle += $"; en aplicaciones: {string.Join(", ", elegidos.Select(r => $"{r.ClienteId}/{r.Nombre}"))}";
                }
                usuario.CambiarRol(rol);
                await gestionables.AuditarAsync(detalle, guid, actor, ct);
                return null;
            },
            ct
        );

    /// <summary>Decide a qué empresa pertenece. Devuelve un error, o null.</summary>
    public Task<string?> AsignarEmpresaAsync(Guid guid, Guid empresa, Actor actor, CancellationToken ct = default) =>
        IntentarAsync(async () =>
        {
            var (autoridad, usuario, destino) = await ConEmpresaAsync(guid, empresa, actor.Guid, ct);
            // Su rol pasa a valer en la empresa nueva.
            if (!autoridad.PuedeAsignar(usuario.Rol, destino.Objeto))
                throw new DominioException("No puedes dar su rol en esa empresa.");
            usuario.AsignarA(destino.Objeto);
            await gestionables.AuditarAsync($"empresa: {destino.RazonSocial} ({destino.Guid})", guid, actor, ct);
        });

    /// <summary>Le da un rol en otra empresa y su rama. Si ya lo tenía, cambia hasta cuándo. Devuelve un error, o null.</summary>
    public Task<string?> ConcederAccesoAsync(
        Guid guid,
        Guid empresa,
        CodigoRol codigo,
        DateTime? hastaUtc,
        Actor actor,
        CancellationToken ct = default
    ) =>
        IntentarAsync(async () =>
        {
            var (autoridad, _, destino) = await ConEmpresaAsync(guid, empresa, actor.Guid, ct);
            var rol = (await usuarios.RolesAsync(ct)).Single(r => r.Codigo == codigo);
            if (!rol.Administra)
                throw new DominioException("Ese rol no da ningún permiso.");
            if (!autoridad.PuedeAsignar(rol, destino.Objeto))
                throw new DominioException("No puedes asignar un rol con más permisos que el tuyo.");
            var acceso = new Acceso(guid, destino.Objeto, rol, reloj.Ahora(), hastaUtc);
            foreach (
                var anterior in (await accesos.DeUsuarioAsync(guid, ct)).Where(a =>
                    a.ObjetoGuid == acceso.ObjetoGuid && a.RolGuid == rol.Guid
                )
            )
                accesos.Borrar(anterior);
            accesos.Agregar(acceso);
            await gestionables.AuditarAsync(
                $"conceder {codigo} en {destino.RazonSocial} hasta {hastaUtc?.ToString("yyyy-MM-dd") ?? "nuevo aviso"}",
                guid,
                actor,
                ct
            );
        });

    /// <summary>Devuelve false si el usuario no lo tiene o el administrador no lo es de esa empresa.</summary>
    public async Task<bool> RetirarAccesoAsync(Guid guid, Guid acceso, Actor actor, CancellationToken ct = default)
    {
        if (
            await gestionables.BuscarAsync(guid, actor.Guid, ct) is not var (autoridad, _)
            || (await accesos.DeUsuarioAsync(guid, ct)).SingleOrDefault(a => a.Guid == acceso) is not { } existente
            || !autoridad.Puede(Permiso.GestionarUsuarios, await objetos.ObtenerAsync(existente.ObjetoGuid, ct))
        )
            return false;
        accesos.Borrar(existente);
        await gestionables.AuditarAsync($"retirar {existente.Rol.Codigo} en {existente.Objeto.Nombre}", guid, actor, ct);
        return true;
    }

    /// <summary>El usuario y una empresa sobre la que se le va a dar algo: hay que administrar a los usuarios de ambos lados.</summary>
    private async Task<(Autoridad, Usuario, Empresa)> ConEmpresaAsync(Guid guid, Guid empresa, Guid admin, CancellationToken ct)
    {
        if (await gestionables.BuscarAsync(guid, admin, ct) is not var (autoridad, usuario))
            throw new DominioException(NoExiste);
        if (await empresas.ObtenerAsync(empresa, ct) is not { } destino || !autoridad.Puede(Permiso.GestionarUsuarios, destino.Objeto))
            throw new DominioException("La empresa no existe.");
        return (autoridad, usuario, destino);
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
