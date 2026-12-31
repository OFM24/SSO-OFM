using Microsoft.AspNetCore;
using OpenIddict.Abstractions;
using OpenIddict.Server;
using OpenIddict.Server.AspNetCore;
using static OpenIddict.Abstractions.OpenIddictConstants;
using static OpenIddict.Server.OpenIddictServerEvents;
using Integrados = OpenIddict.Server.OpenIddictServerHandlers.Authentication;

namespace Sso.Api.Servicios;

/// <summary>
/// Adapta OpenIddict al "authorization challenge endpoint" del borrador OAuth 2.0 for First-Party Applications:
/// una petición de autorización sin navegador, y por tanto sin redirect_uri, que responde en JSON.
/// </summary>
public static class AuthorizeChallenge
{
    public const string Ruta = "/connect/authorize-challenge";

    /// <summary>Permiso que distingue a los clientes propios.</summary>
    public const string Permiso = "sso:primera_parte";

    /// <summary>Error del borrador para pedir otro paso; aquí, el segundo factor.</summary>
    public const string FaltaAutorizacion = "insufficient_authorization";
    private const string ParametroMfa = "otp";
    public const string RedirectToWeb = "redirect_to_web";

    public static bool EsChallenge(HttpRequest? peticion) => peticion?.Path.StartsWithSegments(Ruta) == true;

    public static string? CodigoMfa(HttpContext http) => http.Items[ParametroMfa] as string;

    private static bool EsChallenge(BaseContext contexto) => EsChallenge(contexto.Transaction.GetHttpRequest());

    public static OpenIddictServerBuilder AddAuthorizeChallenge(this OpenIddictServerBuilder servidor)
    {
        servidor.AddEventHandler<ExtractAuthorizationRequestContext>(h => h.UseInlineHandler(Preparar).SetOrder(int.MaxValue - 100_000));
        servidor.AddEventHandler<ApplyAuthorizationResponseContext>(h =>
            h.UseInlineHandler(ResponderAsync)
                .SetOrder(
                    OpenIddictServerAspNetCoreHandlers.AttachCacheControlHeader<ApplyAuthorizationResponseContext>.Descriptor.Order + 500
                )
        );

        // Las dos validaciones de redirect_uri se conservan intactas para todo lo que no sea este endpoint.
        servidor.RemoveEventHandler(Integrados.ValidateRedirectUriParameter.Descriptor);
        // RemoveEventHandler actúa al final y por tipo: volver a añadir el mismo tipo lo borraría también. Por eso van envueltas.
        servidor.AddEventHandler<ValidateAuthorizationRequestContext>(h =>
            h.UseSingletonHandler<ValidarParametroRedirectUri>().SetOrder(Integrados.ValidateRedirectUriParameter.Descriptor.Order)
        );
        servidor.RemoveEventHandler(Integrados.ValidateClientRedirectUri.Descriptor);
        servidor.AddEventHandler<ValidateAuthorizationRequestContext>(h =>
            h.UseScopedHandler<ValidarRedirectUriDelCliente>().SetOrder(Integrados.ValidateClientRedirectUri.Descriptor.Order)
        );
        servidor.AddEventHandler<ValidateAuthorizationRequestContext>(h =>
            h.UseInlineHandler(contexto =>
                {
                    // OpenIddict exige un destino validado. Este no se usa nunca: ResponderAsync contesta antes en JSON.
                    if (EsChallenge(contexto))
                        contexto.SetRedirectUri("urn:sso:sin-redireccion");
                    return ValueTask.CompletedTask;
                })
                .SetOrder(Integrados.ValidateClientRedirectUri.Descriptor.Order + 1)
        );
        return servidor;
    }

    private static ValueTask Preparar(ExtractAuthorizationRequestContext contexto)
    {
        if (!EsChallenge(contexto) || contexto.Request is not { } peticion)
            return ValueTask.CompletedTask;
        if (!HttpMethods.IsPost(contexto.Transaction.GetHttpRequest()!.Method))
        {
            // En una URL, la contraseña acabaría en logs e historiales.
            contexto.Reject(Errors.InvalidRequest, "This endpoint only accepts POST requests.");
            return ValueTask.CompletedTask;
        }
        // Se aparta de la petición porque OpenIddict la escribe en el log y no sabe que este parámetro es secreto.
        contexto.Transaction.GetHttpRequest()!.HttpContext.Items[ParametroMfa] = (string?)peticion.GetParameter(ParametroMfa);
        peticion.RemoveParameter(ParametroMfa);
        peticion.ResponseType = ResponseTypes.Code;
        peticion.RedirectUri = null;
        peticion.ResponseMode = null;
        peticion.Prompt = null;
        return ValueTask.CompletedTask;
    }

    private static async ValueTask ResponderAsync(ApplyAuthorizationResponseContext contexto)
    {
        if (!EsChallenge(contexto))
            return;
        var http = contexto.Transaction.GetHttpRequest()!.HttpContext;
        var respuesta = contexto.Response;
        http.Response.Headers.CacheControl = "no-store";
        http.Response.StatusCode = respuesta.Error switch
        {
            null or "" => StatusCodes.Status200OK,
            Errors.InvalidClient => StatusCodes.Status401Unauthorized,
            _ => StatusCodes.Status400BadRequest,
        };
        await http.Response.WriteAsJsonAsync(
            string.IsNullOrEmpty(respuesta.Error)
                ? new Dictionary<string, string?> { ["authorization_code"] = respuesta.Code }
                : new Dictionary<string, string?> { ["error"] = respuesta.Error, ["error_description"] = respuesta.ErrorDescription },
            contexto.CancellationToken
        );
        contexto.HandleRequest();
    }

    public sealed class ValidarParametroRedirectUri : IOpenIddictServerHandler<ValidateAuthorizationRequestContext>
    {
        private readonly Integrados.ValidateRedirectUriParameter _integrado = new();

        public ValueTask HandleAsync(ValidateAuthorizationRequestContext contexto) =>
            EsChallenge(contexto) ? default : _integrado.HandleAsync(contexto);
    }

    /// <summary>Impide que el código de autorización acabe en una URL que el cliente no ha registrado.</summary>
    public sealed class ValidarRedirectUriDelCliente(IOpenIddictApplicationManager clientes)
        : IOpenIddictServerHandler<ValidateAuthorizationRequestContext>
    {
        private readonly Integrados.ValidateClientRedirectUri _integrado = new(clientes);

        public ValueTask HandleAsync(ValidateAuthorizationRequestContext contexto) =>
            EsChallenge(contexto) ? default : _integrado.HandleAsync(contexto);
    }
}
