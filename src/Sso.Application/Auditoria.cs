using Sso.Domain;
using Sso.Domain.Puertos;

namespace Sso.Application;

/// <summary>Registro inmutable de lo que ocurre con las cuentas y la configuración.</summary>
public class Auditoria(IAuditoriaRepository repositorio, TimeProvider reloj)
{
    /// <summary>Guarda también los cambios pendientes, en la misma transacción.</summary>
    internal Task RegistrarAsync(TipoEvento tipo, Guid? usuario, ContextoAcceso? contexto, string? detalle = null, ResultadoAcceso? resultado = null,
        Guid? actor = null, CancellationToken ct = default) =>
        repositorio.RegistrarAsync(new EventoAuditoria(tipo, usuario, reloj.Ahora(), contexto?.Ip, contexto?.UserAgent, detalle, resultado,
            actor), ct);

    /// <summary>Lo que hace un administrador.</summary>
    internal Task RegistrarAsync(TipoEvento tipo, Guid? usuario, Actor actor, string detalle, CancellationToken ct) =>
        RegistrarAsync(tipo, usuario, actor.Contexto, detalle, actor: actor.Guid, ct: ct);

    public Task<IReadOnlyList<EventoAuditoria>> UltimosAsync(Guid? usuario, int cantidad, long? antesDe = null, CancellationToken ct = default) =>
        repositorio.UltimosAsync(usuario, cantidad, antesDe, ct);

    /// <summary>Un usuario con la sesión abierta entra, o no puede entrar, en una aplicación.</summary>
    public Task RegistrarAplicacionAsync(Guid usuario, ContextoAcceso contexto, ResultadoAcceso resultado, CancellationToken ct = default) =>
        RegistrarAsync(TipoEvento.Acceso, usuario, contexto, $"Aplicación {contexto.Cliente}.", resultado, ct: ct);

    /// <param name="scopes">Nulo si el usuario retira el permiso.</param>
    public Task RegistrarConsentimientoAsync(Guid usuario, string clientId, IEnumerable<string>? scopes, ContextoAcceso contexto, CancellationToken ct = default) =>
        RegistrarAsync(scopes is null ? TipoEvento.ConsentimientoRetirado : TipoEvento.ConsentimientoConcedido, usuario, contexto,
            scopes is null ? clientId : $"{clientId}: {string.Join(' ', scopes)}", ct: ct);

    /// <summary>Id del primer evento alterado o que falta, o null si el registro está intacto.</summary>
    public Task<long?> BuscarAlteracionAsync(CancellationToken ct = default) => repositorio.BuscarAlteracionAsync(ct);
}
