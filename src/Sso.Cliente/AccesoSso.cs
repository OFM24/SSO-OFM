using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;

namespace Sso.Cliente;

/// <summary>Entrada a una aplicación con SSO-OFM: OpenID Connect, con el <c>sub</c> como GUID del usuario en CORE.</summary>
public static class AccesoSso
{
    public const string Esquema = "Sso",
        ClaimRoles = "roles_aplicacion";

    /// <summary>A dónde se lleva a quien no ha podido entrar. Son rutas del panel.</summary>
    public const string RutaError = "/#/acceso/error",
        RutaSinPermiso = "/#/acceso/sin-permiso";

    /// <summary>Lo que solo necesite una aplicación se añade con <c>services.Configure&lt;OpenIdConnectOptions&gt;(AccesoSso.Esquema, …)</c>.</summary>
    public static AuthenticationBuilder AddAccesoSso(this AuthenticationBuilder autenticacion, AjustesSso ajustes) =>
        autenticacion.AddOpenIdConnect(Esquema, o => Configurar(o, ajustes));

    /// <summary>Empieza el acceso y, al terminar, vuelve al inicio de la aplicación.</summary>
    public static IEndpointConventionBuilder MapEntradaSso(this IEndpointRouteBuilder app) =>
        app.MapGet("/api/sso/entrar", (HttpContext http) => IrAsync(http, new AuthenticationProperties { RedirectUri = "/" }));

    /// <summary>Al cerrar la sesión en el SSO se cierra también aquí (OpenID Connect Back-Channel Logout).</summary>
    public static IEndpointConventionBuilder MapCierreSso(this IEndpointRouteBuilder app, Func<HttpContext, CierreSso, Task> alCerrar) =>
        app.MapPost("/api/sso/cierre", async (HttpContext http, IOptionsMonitor<OpenIdConnectOptions> opciones) =>
            {
                if (
                    !http.Request.HasFormContentType
                    || (await http.Request.ReadFormAsync(http.RequestAborted))["logout_token"].ToString() is not { Length: > 0 } token
                    || await TokensSso.LeerCierreAsync(token, opciones.Get(Esquema), http.RequestAborted) is not { } cierre
                )
                    return Results.BadRequest();
                await alCerrar(http, cierre);
                return Results.Ok();
            })
            .DisableAntiforgery();

    /// <summary>Lleva al SSO o, si no responde, a la página de error.</summary>
    public static async Task IrAsync(HttpContext http, AuthenticationProperties propiedades)
    {
        try
        {
            await http.ChallengeAsync(Esquema, propiedades);
        }
        catch (Exception ex) when (ex is InvalidOperationException or HttpRequestException or IOException && !http.Response.HasStarted)
        {
            Log(http).LogWarning(ex, "El SSO no responde.");
            http.Response.Redirect(RutaError);
        }
    }

    /// <summary>Solo acepta certificados firmados por esa autoridad, y sigue comprobando el nombre del servidor y la caducidad.</summary>
    public static SocketsHttpHandler ConfiandoEn(string certificado)
    {
        X509Certificate2 autoridad;
        try
        {
            autoridad = X509CertificateLoader.LoadCertificate(
                Convert.FromBase64String(Regex.Replace(certificado, "-----[A-Z ]+-----|\\s", ""))
            );
        }
        catch (Exception ex) when (ex is FormatException or CryptographicException)
        {
            throw new InvalidOperationException("El certificado de la autoridad del SSO (Sso:CaCertificate) no es válido.", ex);
        }
        // Una autoridad propia no suele publicar revocaciones.
        var politica = new X509ChainPolicy { TrustMode = X509ChainTrustMode.CustomRootTrust, RevocationMode = X509RevocationMode.NoCheck };
        politica.CustomTrustStore.Add(autoridad);
        return new SocketsHttpHandler { SslOptions = { CertificateChainPolicy = politica } };
    }

    private static void Configurar(OpenIdConnectOptions o, AjustesSso ajustes)
    {
        o.Authority = ajustes.Authority;
        o.ClientId = ajustes.ClientId;
        o.ClientSecret = ajustes.ClientSecret;
        o.RequireHttpsMetadata = !ajustes.Desarrollo;
        o.CallbackPath = "/api/sso/vuelta";
        o.SignInScheme = ajustes.EsquemaSesion; // No llega a usarse: la sesión se abre en OnTicketReceived.
        o.ResponseType = OpenIdConnectResponseType.Code;
        o.ResponseMode = OpenIdConnectResponseMode.Query; // Así bastan cookies SameSite=Lax.
        o.UsePkce = true;
        o.SaveTokens = false; // Los del SSO se usan una vez y se olvidan.
        o.MapInboundClaims = false;
        o.TokenValidationParameters.NameClaimType = "name";
        o.TokenValidationParameters.ValidAlgorithms = TokensSso.Algoritmos;
        o.TokenValidationParameters.ClockSkew = TokensSso.Margen;
        o.Scope.Clear();
        foreach (var ambito in new[] { "openid", "profile", "roles" })
            o.Scope.Add(ambito);
        if (ajustes.CertificadoAutoridad.Length > 0)
            o.BackchannelHttpHandler = ConfiandoEn(ajustes.CertificadoAutoridad);
        o.DataProtectionProvider = ajustes.Proteccion;
        foreach (var cookie in new[] { o.CorrelationCookie, o.NonceCookie })
        {
            cookie.SameSite = SameSiteMode.Lax;
            cookie.SecurePolicy = ajustes.Desarrollo ? CookieSecurePolicy.SameAsRequest : CookieSecurePolicy.Always;
        }
        // ASP.NET no exige firma en el token que llega directo del SSO: se fía del TLS. Aquí se comprueba siempre.
        o.Events.OnTokenResponseReceived = async contexto =>
        {
            var token = contexto.TokenEndpointResponse.IdToken;
            if (!(await TokensSso.ValidarAsync(token, contexto.Options, contexto.HttpContext.RequestAborted)).IsValid)
                contexto.Fail("El token de identidad no es válido.");
        };
        o.Events.OnTicketReceived = async contexto =>
        {
            contexto.HandleResponse();
            contexto.Response.Redirect(await ajustes.AlEntrar(contexto));
        };
        o.Events.OnRemoteFailure = contexto =>
        {
            Log(contexto.HttpContext)
                .LogWarning(
                    ajustes.AnotarDetalle ? contexto.Failure : null,
                    "Ha fallado el acceso con el SSO: {Tipo}",
                    contexto.Failure?.GetType().Name
                );
            // El SSO contesta access_denied a quien no tiene asignada la aplicación.
            var denegado =
                contexto.Failure?.Data["error"] as string == "access_denied" || contexto.Request.Query["error"] == "access_denied";
            contexto.Response.Redirect(denegado ? RutaSinPermiso : RutaError);
            contexto.HandleResponse();
            return Task.CompletedTask;
        };
    }

    private static ILogger Log(HttpContext http) =>
        http.RequestServices.GetRequiredService<ILoggerFactory>().CreateLogger(typeof(AccesoSso));
}
