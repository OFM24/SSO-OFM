using System.Security.Claims;
using Microsoft.AspNetCore;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Options;
using OpenIddict.Abstractions;
using OpenIddict.Server.AspNetCore;
using Sso.Api.Servicios;
using Sso.Application;
using Sso.Domain;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Sso.Api.Endpoints;

/// <summary>Endpoints de OpenID Connect. OpenIddict valida antes cliente, redirect URI, PKCE y tokens.</summary>
public static class ConnectEndpoints
{
    private const string Servidor = OpenIddictServerAspNetCoreDefaults.AuthenticationScheme;

    public static void MapConnect(this IEndpointRouteBuilder app)
    {
        app.MapMethods("/connect/authorize", ["GET", "POST"], AutorizarAsync).DisableAntiforgery();
        app.MapPost(AuthorizeChallenge.Ruta, AutorizarConPasswordAsync).DisableAntiforgery();
        app.MapPost("/connect/token", TokenAsync).DisableAntiforgery();
        app.MapMethods("/connect/userinfo", ["GET", "POST"], (Delegate)UserInfoAsync).DisableAntiforgery();
        app.MapMethods("/connect/logout", ["GET", "POST"], async (HttpContext http) =>
        {
            await http.CerrarAsync();
            return Results.SignOut(new AuthenticationProperties { RedirectUri = "/" }, [Servidor]);
        }).DisableAntiforgery();
    }

    private static async Task<IResult> AutorizarAsync(HttpContext http, Sesiones sesiones, IOptions<SsoOptions> opciones)
    {
        var peticion = http.GetOpenIddictServerRequest()!;
        var sesion = await http.AuthenticateAsync(Sesion.Esquema);
        var valida = sesion.Succeeded ? await sesiones.ObtenerSesionAsync(sesion.Principal, http.RequestAborted) : null;
        var caducada = peticion.MaxAge is { } maximo && valida is not null && DateTime.UtcNow - valida.Sesion.FechaCreado > TimeSpan.FromSeconds(maximo);

        if (valida is null || caducada || peticion.HasPromptValue(PromptValues.Login))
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
        return Results.SignIn(CrearPrincipal(valida, peticion.GetScopes(), Audiencias(peticion, opciones)), authenticationScheme: Servidor);
    }

    /// <summary>Cambia usuario y contraseña por un código de un solo uso, que se canjea en /connect/token con PKCE.</summary>
    private static async Task<IResult> AutorizarConPasswordAsync(HttpContext http, IniciarSesion login, IOpenIddictApplicationManager clientes, IOptions<SsoOptions> opciones)
    {
        var peticion = http.GetOpenIddictServerRequest()!;
        var cliente = (await clientes.FindByClientIdAsync(peticion.ClientId!, http.RequestAborted))!;
        if (!await clientes.HasPermissionAsync(cliente, AuthorizeChallenge.Permiso, http.RequestAborted))
            return Rechazar(Errors.UnauthorizedClient, "The client is not allowed to use this endpoint.");
        if (await clientes.HasClientTypeAsync(cliente, ClientTypes.Confidential, http.RequestAborted)
            && (string.IsNullOrEmpty(peticion.ClientSecret) || !await clientes.ValidateClientSecretAsync(cliente, peticion.ClientSecret, http.RequestAborted)))
            return Rechazar(Errors.InvalidClient, "The client credentials are invalid.");
        if (string.IsNullOrEmpty(peticion.Username) || string.IsNullOrEmpty(peticion.Password))
            return Rechazar(Errors.InvalidRequest, "The username and password parameters are required.");

        var (estado, usuario, sesion) = await login.ConPasswordAsync(peticion.Username, peticion.Password,
            ContextoHttp.Aplicacion(http, peticion.ClientId!), AuthorizeChallenge.CodigoMfa(http), http.RequestAborted);
        // OAuth exige ASCII en error_description. El estado de la cuenta solo llega aquí si la contraseña era correcta.
        return estado switch
        {
            ResultadoAcceso.Permitido => Results.SignIn(CrearPrincipal(new SesionValida(usuario!, sesion!), peticion.GetScopes(), Audiencias(peticion, opciones)), authenticationScheme: Servidor),
            ResultadoAcceso.PasswordNoVigente => Rechazar(AuthorizeChallenge.RedirectToWeb, "The password must be changed on the web."),
            ResultadoAcceso.MfaRequerido => Rechazar(AuthorizeChallenge.FaltaAutorizacion, "Repeat the request with the otp parameter."),
            ResultadoAcceso.MfaPorActivar => Rechazar(AuthorizeChallenge.RedirectToWeb, "A second factor must be set up on the web."),
            ResultadoAcceso.Bloqueado or ResultadoAcceso.ObjetoDeshabilitado => Rechazar(Errors.AccessDenied, "The account is blocked."),
            ResultadoAcceso.NoVerificado => Rechazar(Errors.AccessDenied, "The account is not verified."),
            _ => Rechazar(Errors.AccessDenied, "Invalid credentials or temporarily locked account.")
        };
    }

    private static async Task<IResult> TokenAsync(HttpContext http, Sesiones sesiones, IOptions<SsoOptions> opciones)
    {
        var peticion = http.GetOpenIddictServerRequest()!;
        if (peticion.IsClientCredentialsGrantType())
        {
            var identidad = NuevaIdentidad();
            identidad.SetClaim(Claims.Subject, peticion.ClientId).SetClaim(Claims.Name, peticion.ClientId);
            identidad.SetScopes(peticion.GetScopes()).SetResources(Audiencias(peticion, opciones)).SetDestinations(static _ => [Destinations.AccessToken]);
            return Results.SignIn(new ClaimsPrincipal(identidad), authenticationScheme: Servidor);
        }

        // Authorization code o refresh token: se relee el usuario para aplicar bloqueos y cambios recientes.
        var previo = (await http.AuthenticateAsync(Servidor)).Principal;
        var valida = await sesiones.ValidarAsync(previo?.GetClaim(Claims.Subject), previo?.GetClaim(Sesion.ClaimSello), previo?.GetClaim(Sesion.ClaimSesion),
            previo?.HasScope(Scopes.OfflineAccess) == true ? SesionUsuario.VigenciaTokens : null, http.RequestAborted);
        return valida is null
            ? Rechazar(Errors.InvalidGrant, "La sesión ya no es válida.")
            : Results.SignIn(CrearPrincipal(valida, previo!.GetScopes(), Audiencias(peticion, opciones)), authenticationScheme: Servidor);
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

    private static ClaimsPrincipal CrearPrincipal(SesionValida valida, IEnumerable<string> scopes, IEnumerable<string> audiencias)
    {
        var usuario = valida.Usuario;
        var identidad = NuevaIdentidad();
        identidad.SetClaim(Claims.Subject, usuario.Guid.ToString())
            .SetClaim(Claims.Name, usuario.NombreUsuario.Valor)
            .SetClaim(Claims.Email, usuario.Email.Valor)
            .SetClaim(Claims.Role, usuario.Rol.Nombre)
            .SetClaim("empresa", usuario.Objeto.Empresa)
            .SetClaim(Sesion.ClaimSello, usuario.SecurityStamp.ToString())
            .SetClaim(Sesion.ClaimSesion, valida.Sesion.Guid.ToString())
            .SetClaim(Sesion.ClaimHuella, Usuario.Huella(usuario.SecurityStamp));
        identidad.SetScopes(scopes).SetResources(audiencias);
        identidad.SetDestinations(claim => claim.Type switch
        {
            Claims.Name or "empresa" when identidad.HasScope(Scopes.Profile) => [Destinations.AccessToken, Destinations.IdentityToken],
            Claims.Email when identidad.HasScope(Scopes.Email) => [Destinations.AccessToken, Destinations.IdentityToken],
            Claims.Role when identidad.HasScope(Scopes.Roles) => [Destinations.AccessToken, Destinations.IdentityToken],
            Sesion.ClaimSesion => [Destinations.AccessToken, Destinations.IdentityToken],
            Sesion.ClaimHuella => [Destinations.AccessToken],
            // Sin destino, el claim solo viaja cifrado en el código y el refresh token (caso del sello).
            _ => []
        });
        return new ClaimsPrincipal(identidad);
    }

    private static IEnumerable<string> Audiencias(OpenIddictRequest peticion, IOptions<SsoOptions> opciones) =>
        opciones.Value.Clientes.FirstOrDefault(c => c.ClientId == peticion.ClientId)?.Audiencias ?? [];

    private static ClaimsIdentity NuevaIdentidad() => new(Servidor, Claims.Name, Claims.Role);

    private static IResult Rechazar(string error, string descripcion) => Results.Forbid(new AuthenticationProperties(new Dictionary<string, string?>
    {
        [OpenIddictServerAspNetCoreConstants.Properties.Error] = error,
        [OpenIddictServerAspNetCoreConstants.Properties.ErrorDescription] = descripcion
    }), [Servidor]);
}
