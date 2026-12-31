using Sso.Domain;
using Sso.Domain.Puertos;

namespace Sso.Application;

/// <summary>El registro entero, para quien tiene permiso de verlo.</summary>
public class ConsultarAuditoria(IAuditoriaRepository repositorio, Autorizador autorizador)
{
    /// <param name="usuario">Nulo para ver los de todos.</param>
    /// <param name="antesDe">Solo los anteriores a este Id, para paginar.</param>
    public async Task<IReadOnlyList<EventoAuditoria>> UltimosAsync(
        Guid admin,
        Guid? usuario,
        int cantidad,
        long? antesDe = null,
        CancellationToken ct = default
    ) => await PuedeAsync(admin, ct) ? await repositorio.UltimosAsync(usuario, cantidad, antesDe, ct) : [];

    /// <summary>Recorre el registro entero. Alterado es el Id del primer evento que se ha cambiado o que falta, o null si está intacto.</summary>
    public async Task<(bool Comprobada, long? Alterado)> ComprobarAsync(Guid admin, CancellationToken ct = default) =>
        await PuedeAsync(admin, ct) ? (true, await repositorio.BuscarAlteracionAsync(ct)) : (false, null);

    private async Task<bool> PuedeAsync(Guid admin, CancellationToken ct) =>
        (await autorizador.DeAsync(admin, ct))?.Tiene(Permiso.VerAuditoria) == true;
}
