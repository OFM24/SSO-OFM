using Microsoft.Extensions.Logging;
using Sso.Domain;
using Sso.Domain.Organizacion;
using Sso.Domain.Puertos;

namespace Sso.Application;

/// <summary>Lo que comparten los casos de uso que cambian la cuenta de otro: comprobar que se puede y anotarlo.</summary>
public class UsuariosGestionables(
    IUsuarioRepository usuarios,
    Autorizador autorizador,
    Auditoria auditoria,
    ILogger<UsuariosGestionables> log
)
{
    /// <summary>Null si no existe o no está en las ramas que administra: para él es lo mismo.</summary>
    internal async Task<(Autoridad Autoridad, Usuario Usuario)?> BuscarAsync(Guid guid, Guid admin, CancellationToken ct) =>
        await autorizador.DeAsync(admin, ct) is { } autoridad
        && await usuarios.ObtenerAsync(guid, ct) is { } usuario
        && autoridad.PuedeGestionar(usuario)
            ? (autoridad, usuario)
            : null;

    /// <summary>Guarda también los cambios pendientes.</summary>
    internal async Task AuditarAsync(string accion, Guid guid, Actor actor, CancellationToken ct)
    {
        await auditoria.RegistrarAsync(TipoEvento.AdministracionUsuario, guid, actor, accion, ct);
        log.LogWarning("Administración: {Accion} sobre {UsuarioGuid} por {AdminGuid}", accion, guid, actor.Guid);
    }
}
