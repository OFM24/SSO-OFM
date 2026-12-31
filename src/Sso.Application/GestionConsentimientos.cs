using Sso.Application.Puertos;
using Sso.Domain;
using Sso.Domain.Puertos;

namespace Sso.Application;

/// <summary>El usuario decide qué aplicaciones de terceros reciben sus datos.</summary>
public class GestionConsentimientos(IConsentimientos consentimientos, IUnidadDeTrabajo trabajo, Auditoria auditoria)
{
    /// <summary>Lo pide toda petición de OpenID Connect: se guarda, pero no se le pregunta ni se le enseña.</summary>
    private const string Implicito = "openid";

    public Task<IReadOnlyList<Consentimiento>> ListarAsync(Guid usuario, CancellationToken ct = default) =>
        consentimientos.ListarAsync(usuario, ct);

    public Task ConcederAsync(
        Guid usuario,
        string clientId,
        IReadOnlyCollection<string> scopes,
        ContextoAcceso contexto,
        CancellationToken ct = default
    ) =>
        trabajo.EnTransaccionAsync(
            async () =>
            {
                await consentimientos.ConcederAsync(usuario, clientId, scopes.Append(Implicito), ct);
                await auditoria.RegistrarAsync(
                    TipoEvento.ConsentimientoConcedido,
                    usuario,
                    contexto,
                    $"{clientId}: {string.Join(' ', scopes)}",
                    ct: ct
                );
                return true;
            },
            ct
        );

    public Task RetirarAsync(Guid usuario, string clientId, ContextoAcceso contexto, CancellationToken ct = default) =>
        trabajo.EnTransaccionAsync(
            async () =>
            {
                if (!await consentimientos.RetirarAsync(usuario, clientId, ct))
                    return false;
                await auditoria.RegistrarAsync(TipoEvento.ConsentimientoRetirado, usuario, contexto, clientId, ct: ct);
                return true;
            },
            ct
        );
}
