using System.Security.Claims;
using OpenIddict.Abstractions;
using OpenIddict.Server;
using Sso.Application;
using Sso.Domain;
using Sso.Domain.Puertos;
using Sso.Api.Endpoints;
using static OpenIddict.Abstractions.OpenIddictConstants;
using static OpenIddict.Server.OpenIddictServerEvents;

namespace Sso.Api.Servicios;

/// <summary>
/// Enseña a la introspección a reconocer los tokens de larga duración, que no emite OpenIddict. Este sigue autenticando
/// a la API que pregunta; que el token vaya dirigido a ella se comprueba aquí. En los demás endpoints no se aceptan.
/// </summary>
public sealed class IntrospeccionTokenLargo(TokensLargaDuracion tokens, IRolRepository roles) : IOpenIddictServerHandler<ValidateTokenContext>, IOpenIddictServerHandler<ValidateIntrospectionRequestContext>
{
    public const string Claim = "token_larga_duracion";

    public static void Registrar(OpenIddictServerBuilder servidor)
    {
        servidor.AddEventHandler<ValidateTokenContext>(h => h.UseScopedHandler<IntrospeccionTokenLargo>()
            .SetOrder(OpenIddictServerHandlers.Protection.ResolveTokenValidationParameters.Descriptor.Order - 500));
        servidor.AddEventHandler<ValidateIntrospectionRequestContext>(h => h.UseScopedHandler<IntrospeccionTokenLargo>()
            .SetOrder(OpenIddictServerHandlers.Introspection.ValidateAuthorizedParty.Descriptor.Order + 600));
    }

    /// <summary>Sin esto, cualquier API con permiso de introspección daría por bueno un token dirigido a otra.</summary>
    public ValueTask HandleAsync(ValidateIntrospectionRequestContext contexto)
    {
        var token = contexto.GenericTokenPrincipal!;
        if (token.HasClaim(Claim) && (string.IsNullOrEmpty(contexto.ClientId) || !token.HasAudience(contexto.ClientId)))
            contexto.Reject(Errors.InvalidToken, "The token is not intended for this client."); // OpenIddict responde active: false.
        return ValueTask.CompletedTask;
    }

    public async ValueTask HandleAsync(ValidateTokenContext contexto)
    {
        if (contexto.EndpointType != OpenIddictServerEndpointType.Introspection || !TokenLargaDuracion.TieneFormato(contexto.Token)) return;
        if (await tokens.ValidarAsync(contexto.Token, contexto.CancellationToken) is not { } valido)
        {
            contexto.Reject(Errors.InvalidToken, "The token is no longer valid."); // OpenIddict responde active: false.
            return;
        }
        var (usuario, token, empresa) = valido;
        var identidad = new ClaimsIdentity("sso-token", Claims.Name, Claims.Role);
        identidad.SetClaim(Claims.Subject, usuario.Guid.ToString())
            .SetClaim(Claims.Name, usuario.NombreUsuario.Valor)
            .SetClaim(Claims.Role, usuario.Rol.Codigo.ToString())
            .SetClaims(ConnectEndpoints.ClaimRolesAplicacion, [.. (await roles.DeUsuarioAsync(usuario.Guid, token.Api, contexto.CancellationToken)).Select(r => r.Nombre)])
            .SetClaim(EmisorTokens.ClaimEmpresa, empresa.RazonSocial)
            .SetClaim(EmisorTokens.ClaimEmpresaId, empresa.Guid.ToString())
            .SetClaim(Claim, true) // Una API puede negar con él sus operaciones más delicadas.
            .SetAudiences(token.Api)
            .SetCreationDate(token.FechaCreado)
            .SetExpirationDate(token.Expira)
            .SetTokenType(TokenTypeIdentifiers.AccessToken);
        contexto.Principal = new ClaimsPrincipal(identidad);
    }
}
