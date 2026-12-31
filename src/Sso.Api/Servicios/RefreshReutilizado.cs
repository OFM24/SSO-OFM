using Microsoft.AspNetCore;
using OpenIddict.Abstractions;
using OpenIddict.Server;
using Sso.Application;
using static OpenIddict.Abstractions.OpenIddictConstants;
using static OpenIddict.Server.OpenIddictServerEvents;

namespace Sso.Api.Servicios;

/// <summary>
/// OpenIddict ya rechaza un refresh token o un código consumidos y revoca los de su autorización. Aquí se cierra además la sesión de la que
/// salió, y con ella la cookie del SSO y los tokens de las demás aplicaciones.
/// </summary>
public sealed class RefreshReutilizado(IOpenIddictTokenManager tokens, Sesiones sesiones) : IOpenIddictServerHandler<ValidateTokenContext>
{
    public static void Registrar(OpenIddictServerBuilder servidor) =>
        servidor.AddEventHandler<ValidateTokenContext>(h =>
            h.UseScopedHandler<RefreshReutilizado>().SetOrder(OpenIddictServerHandlers.Protection.ValidateTokenEntry.Descriptor.Order - 500)
        );

    public async ValueTask HandleAsync(ValidateTokenContext contexto)
    {
        if (
            contexto.EndpointType != OpenIddictServerEndpointType.Token
            || contexto.TokenId is null
            || contexto.Principal is not { } principal
            || !(
                principal.HasTokenType(TokenTypeIdentifiers.RefreshToken)
                || principal.HasTokenType(TokenTypeIdentifiers.Private.AuthorizationCode)
            )
        )
            return;
        if (
            await tokens.FindByIdAsync(contexto.TokenId, contexto.CancellationToken) is not { } entrada
            || !await tokens.HasStatusAsync(entrada, Statuses.Redeemed, contexto.CancellationToken)
        )
            return;
        var http = contexto.Transaction.GetHttpRequest()!.HttpContext;
        await sesiones.CerrarPorReutilizacionAsync(
            principal.GetClaim(Claims.Subject),
            principal.GetClaim(Sesion.ClaimSesion),
            ContextoHttp.Aplicacion(http, contexto.Request?.ClientId ?? ""),
            contexto.CancellationToken
        );
    }
}
