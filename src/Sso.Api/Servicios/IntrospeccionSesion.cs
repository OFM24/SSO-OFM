using OpenIddict.Abstractions;
using OpenIddict.Server;
using Sso.Application;
using static OpenIddict.Abstractions.OpenIddictConstants;
using static OpenIddict.Server.OpenIddictServerEvents;

namespace Sso.Api.Servicios;

/// <summary>
/// Se suma a las comprobaciones de OpenIddict (firma, caducidad y estado en la BD): un token de usuario deja de
/// estar activo si la cuenta se bloquea, cambia de contraseña o cierra la sesión.
/// </summary>
public sealed class IntrospeccionSesion(Sesiones sesiones) : IOpenIddictServerHandler<ValidateIntrospectionRequestContext>
{
    public static void Registrar(OpenIddictServerBuilder servidor) =>
        servidor.AddEventHandler<ValidateIntrospectionRequestContext>(h =>
            h.UseScopedHandler<IntrospeccionSesion>()
                .SetOrder(OpenIddictServerHandlers.Introspection.ValidateAuthorizedParty.Descriptor.Order + 500)
        );

    public async ValueTask HandleAsync(ValidateIntrospectionRequestContext contexto)
    {
        var token = contexto.GenericTokenPrincipal!;
        var huella = token.GetClaim(Sesion.ClaimHuella);
        if (huella is null)
            return; // Client credentials: no hay usuario detrás.
        if (
            await sesiones.ValidarHuellaAsync(
                token.GetClaim(Claims.Subject),
                huella,
                token.GetClaim(Sesion.ClaimSesion),
                ct: contexto.CancellationToken
            )
            is null
        )
            contexto.Reject(Errors.InvalidToken, "The user session is no longer valid."); // OpenIddict responde active: false.
    }
}
