using System.Security.Claims;
using Artifact.Sso.MySql.Entities;
using Microsoft.AspNetCore;
using Microsoft.AspNetCore.Authentication;
using OpenIddict.Abstractions;
using OpenIddict.Server.AspNetCore;
using Sso.Api.Servicios;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Sso.Api.Endpoints;

/// <summary>Endpoints de OpenID Connect. OpenIddict valida antes cliente, redirect URI, PKCE y tokens.</summary>
public static class ConnectEndpoints
{
    private const string Servidor = OpenIddictServerAspNetCoreDefaults.AuthenticationScheme;

    public static void MapConnect(this IEndpointRouteBuilder app)
    {
        app.MapMethods("/connect/authorize", ["GET", "POST"], AutorizarAsync).DisableAntiforgery();
        app.MapPost("/connect/token", TokenAsync).DisableAntiforgery();
        app.MapMethods("/connect/userinfo", ["GET", "POST"], (Delegate)UserInfoAsync).DisableAntiforgery();
        app.MapMethods("/connect/logout", ["GET", "POST"], async (HttpContext http) =>
        {
            await http.SignOutAsync(Sesion.Esquema);
            return Results.SignOut(new AuthenticationProperties { RedirectUri = "/" }, [Servidor]);
        }).DisableAntiforgery();
    }

    private static async Task<IResult> AutorizarAsync(HttpContext http, CuentaService cuentas)
    {
        var peticion = http.GetOpenIddictServerRequest()!;
        var sesion = await http.AuthenticateAsync(Sesion.Esquema);
        var usuario = sesion.Succeeded ? await cuentas.ObtenerUsuarioAsync(sesion.Principal, http.RequestAborted) : null;
        var caducada = peticion.MaxAge is { } maximo && sesion.Properties?.IssuedUtc is { } emitida
            && DateTimeOffset.UtcNow - emitida > TimeSpan.FromSeconds(maximo);

        if (usuario is null || caducada || peticion.HasPromptValue(PromptValues.Login))
        {
            if (peticion.HasPromptValue(PromptValues.None)) return Rechazar(Errors.LoginRequired, "Se requiere iniciar sesión.");
            // Se quita 'prompt' para no volver a pedir el login al regresar.
            var parametros = (http.Request.HasFormContentType ? http.Request.Form.ToList() : http.Request.Query.ToList())
                .Where(p => p.Key != Parameters.Prompt);
            return Results.Challenge(new AuthenticationProperties
            {
                RedirectUri = http.Request.PathBase + http.Request.Path + QueryString.Create(parametros)
            }, [Sesion.Esquema]);
        }
        return Results.SignIn(CrearPrincipal(usuario, peticion.GetScopes()), authenticationScheme: Servidor);
    }

    private static async Task<IResult> TokenAsync(HttpContext http, CuentaService cuentas)
    {
        var peticion = http.GetOpenIddictServerRequest()!;
        if (peticion.IsClientCredentialsGrantType())
        {
            var identidad = NuevaIdentidad();
            identidad.SetClaim(Claims.Subject, peticion.ClientId).SetClaim(Claims.Name, peticion.ClientId);
            identidad.SetScopes(peticion.GetScopes()).SetDestinations(static _ => [Destinations.AccessToken]);
            return Results.SignIn(new ClaimsPrincipal(identidad), authenticationScheme: Servidor);
        }

        // Authorization code o refresh token: se relee el usuario para aplicar bloqueos y cambios recientes.
        var previo = (await http.AuthenticateAsync(Servidor)).Principal;
        var usuario = await cuentas.ValidarSesionAsync(previo?.GetClaim(Claims.Subject), previo?.GetClaim(Sesion.ClaimSello), http.RequestAborted);
        return usuario is null
            ? Rechazar(Errors.InvalidGrant, "La sesión ya no es válida.")
            : Results.SignIn(CrearPrincipal(usuario, previo!.GetScopes()), authenticationScheme: Servidor);
    }

    private static async Task<IResult> UserInfoAsync(HttpContext http)
    {
        var principal = (await http.AuthenticateAsync(Servidor)).Principal;
        if (principal is null) return Results.Challenge(authenticationSchemes: [Servidor]);
        var datos = new Dictionary<string, object?> { [Claims.Subject] = principal.GetClaim(Claims.Subject) };
        if (principal.HasScope(Scopes.Profile)) datos[Claims.Name] = principal.GetClaim(Claims.Name);
        if (principal.HasScope(Scopes.Email)) datos[Claims.Email] = principal.GetClaim(Claims.Email);
        if (principal.HasScope(Scopes.Roles)) datos[Claims.Role] = principal.GetClaims(Claims.Role);
        return Results.Json(datos);
    }

    private static ClaimsPrincipal CrearPrincipal(Usuario usuario, IEnumerable<string> scopes)
    {
        var identidad = NuevaIdentidad();
        identidad.SetClaim(Claims.Subject, usuario.Guid.ToString())
            .SetClaim(Claims.Name, usuario.NombreUsuario)
            .SetClaim(Claims.Email, usuario.Email)
            .SetClaim(Claims.Role, usuario.Rol.Nombre)
            .SetClaim("empresa", usuario.Objeto.Empresa)
            .SetClaim(Sesion.ClaimSello, usuario.SecurityStamp.ToString());
        identidad.SetScopes(scopes);
        identidad.SetDestinations(claim => claim.Type switch
        {
            Claims.Name or "empresa" when identidad.HasScope(Scopes.Profile) => [Destinations.AccessToken, Destinations.IdentityToken],
            Claims.Email when identidad.HasScope(Scopes.Email) => [Destinations.AccessToken, Destinations.IdentityToken],
            Claims.Role when identidad.HasScope(Scopes.Roles) => [Destinations.AccessToken, Destinations.IdentityToken],
            // Sin destino, el claim solo viaja cifrado en el código y el refresh token (caso del sello).
            _ => []
        });
        return new ClaimsPrincipal(identidad);
    }

    private static ClaimsIdentity NuevaIdentidad() => new(Servidor, Claims.Name, Claims.Role);

    private static IResult Rechazar(string error, string descripcion) => Results.Forbid(new AuthenticationProperties(new Dictionary<string, string?>
    {
        [OpenIddictServerAspNetCoreConstants.Properties.Error] = error,
        [OpenIddictServerAspNetCoreConstants.Properties.ErrorDescription] = descripcion
    }), [Servidor]);
}
