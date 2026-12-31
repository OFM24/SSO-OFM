using Sso.Domain;
using Sso.Domain.Organizacion;
using Sso.Domain.Puertos;

namespace Sso.Application;

/// <param name="RolesAsignables">Vacío si quien pregunta solo puede ver al usuario.</param>
/// <param name="RolesDeAplicacionAsignables">Nulo si quien pregunta no puede asignarlos: <paramref name="RolesDeAplicacion"/> es solo para consulta.</param>
public record FichaUsuario(
    Usuario Usuario,
    IReadOnlyList<Acceso> Accesos,
    IReadOnlyList<RolAplicacion> RolesDeAplicacion,
    bool PuedeGestionar,
    IReadOnlyList<Rol> RolesAsignables,
    IReadOnlyList<RolAplicacion>? RolesDeAplicacionAsignables
);

/// <summary>Los usuarios que un administrador puede ver, y qué puede hacer con cada uno.</summary>
public class ConsultarUsuarios(IUsuarioRepository usuarios, IAccesoRepository accesos, IRolRepository roles, Autorizador autorizador)
{
    public async Task<IReadOnlyList<Usuario>> BuscarAsync(string? texto, Guid admin, CancellationToken ct = default) =>
        await autorizador.DeAsync(admin, ct) is { } autoridad
            ? await usuarios.ListarAsync(texto, 50, autoridad.Ramas(Permiso.VerUsuarios), ct)
            : [];

    /// <summary>Nulo si no existe o quien pregunta no puede verlo.</summary>
    public async Task<FichaUsuario?> FichaAsync(Guid guid, Guid admin, CancellationToken ct = default)
    {
        if (
            await autorizador.DeAsync(admin, ct) is not { } autoridad
            || await usuarios.ObtenerAsync(guid, ct) is not { } usuario
            || !autoridad.Puede(Permiso.VerUsuarios, usuario.Objeto)
        )
            return null;
        var gestiona = autoridad.PuedeGestionar(usuario);
        return new FichaUsuario(
            usuario,
            await accesos.DeUsuarioAsync(guid, ct),
            await roles.DeUsuarioAsync(guid, ct: ct),
            gestiona,
            gestiona ? [.. (await usuarios.RolesAsync(ct)).Where(r => autoridad.PuedeAsignar(r, usuario.Objeto))] : [],
            gestiona && autoridad.Tiene(Permiso.GestionarRoles) ? await roles.ListarAsync(ct: ct) : null
        );
    }
}
