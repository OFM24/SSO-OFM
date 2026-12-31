using System.Security.Claims;
using OpenIddict.Abstractions;
using OpenIddict.Server.AspNetCore;
using Sso.Api.Endpoints;
using Sso.Application;
using Sso.Application.Puertos;
using Sso.Domain;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Sso.Api.Servicios;

/// <summary>Decide qué claims lleva cada token. OpenIddict los firma y los registra.</summary>
public class EmisorTokens(IRegistroAplicaciones aplicaciones, CierreEnAplicaciones cierre)
{
    public const string ClaimEmpresa = "empresa";

    /// <summary>Lo que pide en acr_values una aplicación que exige dos factores, y lo que se le contesta en acr y amr.</summary>
    public const string NivelMfa = "mfa";

    /// <summary>GUID de la empresa: la razón social puede cambiar o repetirse.</summary>
    public const string ClaimEmpresaId = "empresa_id";

    /// <param name="acceso">El que tiene a esa aplicación: se obtiene de <see cref="AccesoAplicaciones.ConsultarAsync"/>.</param>
    /// <param name="autorizacion">Consentimiento al que quedan ligados los tokens, si la aplicación lo exige.</param>
    public async Task<ClaimsPrincipal> CrearAsync(
        SesionUsuario sesion,
        AccesoConcedido acceso,
        string clientId,
        IEnumerable<string> scopes,
        string? autorizacion,
        CancellationToken ct
    )
    {
        var usuario = acceso.Usuario;
        var aplicacion = await aplicaciones.ObtenerAsync(clientId, ct);
        if (aplicacion is not null)
            await cierre.ApuntarAsync(sesion.Guid, aplicacion, ct);

        var identidad = NuevaIdentidad();
        Describir(identidad, acceso)
            .SetClaim(Claims.Email, usuario.Email.Valor)
            .SetClaim(Sesion.ClaimSello, usuario.SecurityStamp.ToString())
            .SetClaim(Sesion.ClaimSesion, sesion.Guid.ToString())
            .SetClaim(Sesion.ClaimHuella, Usuario.Huella(usuario.SecurityStamp));
        // Cuándo y cómo se identificó: con ello cada aplicación decide si le basta para lo más delicado.
        identidad.SetClaim(Claims.AuthenticationTime, new DateTimeOffset(sesion.FechaCreado, TimeSpan.Zero).ToUnixTimeSeconds());
        identidad.SetClaims(Claims.AuthenticationMethodReference, [sesion.Mfa ? NivelMfa : "pwd"]);
        if (sesion.Mfa)
            identidad.SetClaim(Claims.AuthenticationContextReference, NivelMfa);
        identidad.SetScopes(scopes).SetResources(aplicacion?.Audiencias ?? []);
        if (autorizacion is not null)
            identidad.SetAuthorizationId(autorizacion);
        identidad.SetDestinations(claim =>
            claim.Type switch
            {
                Claims.Name or ClaimEmpresa or ClaimEmpresaId when identidad.HasScope(Scopes.Profile) =>
                [
                    Destinations.AccessToken,
                    Destinations.IdentityToken,
                ],
                Claims.Email when identidad.HasScope(Scopes.Email) => [Destinations.AccessToken, Destinations.IdentityToken],
                Claims.Role or ConnectEndpoints.ClaimRolesAplicacion when identidad.HasScope(Scopes.Roles) =>
                [
                    Destinations.AccessToken,
                    Destinations.IdentityToken,
                ],
                Sesion.ClaimSesion => [Destinations.AccessToken, Destinations.IdentityToken],
                Claims.AuthenticationTime or Claims.AuthenticationMethodReference or Claims.AuthenticationContextReference =>
                [
                    Destinations.IdentityToken,
                ],
                Sesion.ClaimHuella => [Destinations.AccessToken],
                // Sin destino, el claim solo viaja cifrado en el código y el refresh token (caso del sello).
                _ => [],
            }
        );
        return new ClaimsPrincipal(identidad);
    }

    /// <summary>Client credentials: la aplicación actúa en su propio nombre.</summary>
    public async Task<ClaimsPrincipal> CrearParaAplicacionAsync(string clientId, IEnumerable<string> scopes, CancellationToken ct)
    {
        var identidad = NuevaIdentidad();
        identidad.SetClaim(Claims.Subject, clientId).SetClaim(Claims.Name, clientId);
        identidad
            .SetScopes(scopes)
            .SetResources((await aplicaciones.ObtenerAsync(clientId, ct))?.Audiencias ?? [])
            .SetDestinations(static _ => [Destinations.AccessToken]);
        return new ClaimsPrincipal(identidad);
    }

    /// <summary>Lo que cualquier token, sea del tipo que sea, dice del usuario a la aplicación.</summary>
    public static ClaimsIdentity Describir(ClaimsIdentity identidad, AccesoConcedido acceso) =>
        identidad
            .SetClaim(Claims.Subject, acceso.Usuario.Guid.ToString())
            .SetClaim(Claims.Name, acceso.Usuario.NombreUsuario.Valor)
            .SetClaim(Claims.Role, acceso.Usuario.Rol.Codigo.ToString())
            .SetClaims(ConnectEndpoints.ClaimRolesAplicacion, [.. acceso.Roles])
            .SetClaim(ClaimEmpresa, acceso.Empresa.RazonSocial)
            .SetClaim(ClaimEmpresaId, acceso.Empresa.Guid.ToString());

    private static ClaimsIdentity NuevaIdentidad() =>
        new(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme, Claims.Name, Claims.Role);
}
