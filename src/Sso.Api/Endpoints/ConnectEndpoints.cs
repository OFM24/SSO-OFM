using Microsoft.AspNetCore;
using Microsoft.AspNetCore.Authentication;
using OpenIddict.Abstractions;
using OpenIddict.Server.AspNetCore;
using Sso.Api.Servicios;
using Sso.Application;
using Sso.Application.Puertos;
using Sso.Domain;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Sso.Api.Endpoints;

/// <summary>Endpoints de OpenID Connect. OpenIddict valida antes cliente, redirect URI, PKCE y tokens.</summary>
public static class ConnectEndpoints
{
    /// <summary>Roles del usuario en la aplicación que pide el token.</summary>
    public const string ClaimRolesAplicacion = "roles_aplicacion";

    /// <summary>Lo añade la pantalla de consentimiento cuando el usuario dice que no.</summary>
    public const string ConsentimientoDenegado = "sso_denegado";
    private const string SinAcceso = "The company of the user has no access to this application.";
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
            })
            .DisableAntiforgery();
    }

    private static async Task<IResult> AutorizarAsync(
        HttpContext http,
        Sesiones sesiones,
        IRegistroAplicaciones aplicaciones,
        AccesoAplicaciones acceso,
        IConsentimientos consentimientos,
        EmisorTokens emisor,
        Auditoria auditoria,
        TimeProvider reloj
    )
    {
        var peticion = http.GetOpenIddictServerRequest()!;
        var sesion = await http.AuthenticateAsync(Sesion.Esquema);
        var valida = sesion.Succeeded ? await sesiones.ObtenerSesionAsync(sesion.Principal, http.RequestAborted) : null;
        var caducada =
            peticion.MaxAge is { } maximo
            && valida is not null
            && reloj.GetUtcNow().UtcDateTime - valida.Sesion.FechaCreado > TimeSpan.FromSeconds(maximo);

        if (valida is null || caducada || peticion.HasPromptValue(PromptValues.Login))
        {
            if (peticion.HasPromptValue(PromptValues.None))
                return Rechazar(Errors.LoginRequired, "Se requiere iniciar sesión.");
            return Results.Challenge(new AuthenticationProperties { RedirectUri = Repetir(http, PromptValues.Login) }, [Sesion.Esquema]);
        }

        // La aplicación exige dos factores y esta sesión se abrió con uno.
        if (peticion.GetAcrValues().Contains(EmisorTokens.NivelMfa) && !valida.Sesion.Mfa)
        {
            if (peticion.HasPromptValue(PromptValues.None))
                return Rechazar("unmet_authentication_requirements", "A second factor is required.");
            return valida.Usuario.MfaActivo
                ? Results.Challenge(new AuthenticationProperties { RedirectUri = Repetir(http, PromptValues.Login) }, [Sesion.Esquema])
                : Results.Redirect("/Cuenta/ActivarMfa" + QueryString.Create("ReturnUrl", Repetir(http, PromptValues.Login)));
        }

        var aplicacion = (await aplicaciones.ObtenerAsync(peticion.ClientId!, http.RequestAborted))!;
        var contexto = ContextoHttp.Aplicacion(http, aplicacion.ClientId);
        if (await acceso.ConsultarAsync(valida.Usuario, aplicacion.ClientId, http.RequestAborted) is not { } concedido)
        {
            await auditoria.RegistrarAplicacionAsync(
                valida.Usuario.Guid,
                contexto,
                ResultadoAcceso.AplicacionNoAsignada,
                http.RequestAborted
            );
            return Rechazar(Errors.AccessDenied, SinAcceso);
        }
        string? autorizacion = null;
        if (aplicacion.Consentimiento)
        {
            if (http.Request.Query.ContainsKey(ConsentimientoDenegado))
                return Rechazar(Errors.AccessDenied, "The user denied the request.");
            autorizacion = await consentimientos.BuscarAsync(
                valida.Usuario.Guid,
                aplicacion.ClientId,
                peticion.GetScopes(),
                http.RequestAborted
            );
            if (autorizacion is null || peticion.HasPromptValue(PromptValues.Consent))
                return peticion.HasPromptValue(PromptValues.None)
                    ? Rechazar(Errors.ConsentRequired, "Se requiere el consentimiento del usuario.")
                    : Results.Redirect("/Cuenta/Consentimiento" + QueryString.Create("returnUrl", Repetir(http, PromptValues.Consent)));
        }
        await auditoria.RegistrarAplicacionAsync(valida.Usuario.Guid, contexto, ResultadoAcceso.Permitido, http.RequestAborted);
        return Results.SignIn(
            await emisor.CrearAsync(valida.Sesion, concedido, aplicacion.ClientId, peticion.GetScopes(), autorizacion, http.RequestAborted),
            authenticationScheme: Servidor
        );
    }

    /// <summary>La misma petición como URL, sin el valor de 'prompt' ya atendido para no volver a pedirlo al regresar.</summary>
    private static string Repetir(HttpContext http, string atendido)
    {
        var parametros = (http.Request.HasFormContentType ? http.Request.Form.ToList() : http.Request.Query.ToList())
            .SelectMany(p =>
                p.Value.Select(v =>
                    KeyValuePair.Create(
                        p.Key,
                        p.Key == Parameters.Prompt ? string.Join(' ', (v ?? "").Split(' ').Where(x => x != atendido)) : v
                    )
                )
            )
            .Where(p => !string.IsNullOrEmpty(p.Value));
        return http.Request.PathBase + http.Request.Path + QueryString.Create(parametros);
    }

    /// <summary>Cambia usuario y contraseña por un código de un solo uso, que se canjea en /connect/token con PKCE.</summary>
    private static async Task<IResult> AutorizarConPasswordAsync(
        HttpContext http,
        IniciarSesion login,
        AccesoAplicaciones acceso,
        IOpenIddictApplicationManager clientes,
        EmisorTokens emisor
    )
    {
        var peticion = http.GetOpenIddictServerRequest()!;
        var cliente = (await clientes.FindByClientIdAsync(peticion.ClientId!, http.RequestAborted))!;
        if (!await clientes.HasPermissionAsync(cliente, AuthorizeChallenge.Permiso, http.RequestAborted))
            return Rechazar(Errors.UnauthorizedClient, "The client is not allowed to use this endpoint.");
        if (
            await clientes.HasClientTypeAsync(cliente, ClientTypes.Confidential, http.RequestAborted)
            && (
                string.IsNullOrEmpty(peticion.ClientSecret)
                || !await clientes.ValidateClientSecretAsync(cliente, peticion.ClientSecret, http.RequestAborted)
            )
        )
            return Rechazar(Errors.InvalidClient, "The client credentials are invalid.");
        if (string.IsNullOrEmpty(peticion.Username) || string.IsNullOrEmpty(peticion.Password))
            return Rechazar(Errors.InvalidRequest, "The username and password parameters are required.");

        var (estado, usuario, sesion) = await login.ConPasswordAsync(
            peticion.Username,
            peticion.Password,
            ContextoHttp.Aplicacion(http, peticion.ClientId!),
            AuthorizeChallenge.CodigoMfa(http),
            http.RequestAborted
        );
        // OAuth exige ASCII en error_description. El estado de la cuenta solo llega aquí si la contraseña era correcta.
        return estado switch
        {
            ResultadoAcceso.Permitido
                when await acceso.ConsultarAsync(usuario!, peticion.ClientId!, http.RequestAborted) is { } concedido => Results.SignIn(
                await emisor.CrearAsync(sesion!, concedido, peticion.ClientId!, peticion.GetScopes(), null, http.RequestAborted),
                authenticationScheme: Servidor
            ),
            ResultadoAcceso.Permitido or ResultadoAcceso.AplicacionNoAsignada => Rechazar(Errors.AccessDenied, SinAcceso),
            ResultadoAcceso.PasswordNoVigente => Rechazar(AuthorizeChallenge.RedirectToWeb, "The password must be changed on the web."),
            ResultadoAcceso.MfaRequerido => Rechazar(AuthorizeChallenge.FaltaAutorizacion, "Repeat the request with the otp parameter."),
            ResultadoAcceso.MfaPorActivar => Rechazar(AuthorizeChallenge.RedirectToWeb, "A second factor must be set up on the web."),
            ResultadoAcceso.Bloqueado or ResultadoAcceso.ObjetoDeshabilitado => Rechazar(Errors.AccessDenied, "The account is blocked."),
            ResultadoAcceso.NoVerificado => Rechazar(Errors.AccessDenied, "The account is not verified."),
            _ => Rechazar(Errors.AccessDenied, "Invalid credentials or temporarily locked account."),
        };
    }

    private static async Task<IResult> TokenAsync(HttpContext http, Sesiones sesiones, AccesoAplicaciones acceso, EmisorTokens emisor)
    {
        var peticion = http.GetOpenIddictServerRequest()!;
        if (peticion.IsClientCredentialsGrantType())
        {
            return Results.SignIn(
                await emisor.CrearParaAplicacionAsync(peticion.ClientId!, peticion.GetScopes(), http.RequestAborted),
                authenticationScheme: Servidor
            );
        }

        // Authorization code o refresh token: se relee el usuario para aplicar bloqueos y cambios recientes.
        var previo = (await http.AuthenticateAsync(Servidor)).Principal;
        var valida = await sesiones.ValidarAsync(
            previo?.GetClaim(Claims.Subject),
            previo?.GetClaim(Sesion.ClaimSello),
            previo?.GetClaim(Sesion.ClaimSesion),
            previo?.HasScope(Scopes.OfflineAccess) == true ? SesionUsuario.VigenciaTokens : null,
            http.RequestAborted
        );
        if (valida is null)
            return Rechazar(Errors.InvalidGrant, "La sesión ya no es válida.");
        return await acceso.ConsultarAsync(valida.Usuario, peticion.ClientId!, http.RequestAborted) is not { } concedido
            ? Rechazar(Errors.InvalidGrant, SinAcceso)
            : Results.SignIn(
                await emisor.CrearAsync(valida.Sesion, concedido, peticion.ClientId!, previo!.GetScopes(), null, http.RequestAborted),
                authenticationScheme: Servidor
            );
    }

    private static async Task<IResult> UserInfoAsync(HttpContext http)
    {
        var principal = (await http.AuthenticateAsync(Servidor)).Principal;
        if (principal is null)
            return Results.Challenge(authenticationSchemes: [Servidor]);
        var datos = new Dictionary<string, object?> { [Claims.Subject] = principal.GetClaim(Claims.Subject) };
        if (principal.HasScope(Scopes.Profile))
            datos[Claims.Name] = principal.GetClaim(Claims.Name);
        if (principal.HasScope(Scopes.Email))
            datos[Claims.Email] = principal.GetClaim(Claims.Email);
        if (principal.HasScope(Scopes.Roles))
            (datos[Claims.Role], datos[ClaimRolesAplicacion]) = (
                principal.GetClaims(Claims.Role),
                principal.GetClaims(ClaimRolesAplicacion)
            );
        return Results.Json(datos);
    }

    private static IResult Rechazar(string error, string descripcion) =>
        Results.Forbid(
            new AuthenticationProperties(
                new Dictionary<string, string?>
                {
                    [OpenIddictServerAspNetCoreConstants.Properties.Error] = error,
                    [OpenIddictServerAspNetCoreConstants.Properties.ErrorDescription] = descripcion,
                }
            ),
            [Servidor]
        );
}
