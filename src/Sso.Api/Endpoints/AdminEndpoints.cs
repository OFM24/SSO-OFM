using System.Security.Claims;
using Sso.Api.Servicios;
using Sso.Application;
using Sso.Domain;

namespace Sso.Api.Endpoints;

/// <summary>Operaciones de administración para scripts. Las páginas de /Admin usan los mismos casos de uso.</summary>
public static class AdminEndpoints
{
    public const string Politica = "Admin";

    public static void MapAdmin(this IEndpointRouteBuilder app)
    {
        var grupo = app.MapGroup("/admin/usuarios/{guid:guid}").RequireAuthorization(Politica);
        // Un formulario de otro sitio no puede enviar cabeceras propias: evita CSRF con la cookie de sesión.
        grupo.AddEndpointFilter(async (contexto, siguiente) =>
            contexto.HttpContext.Request.Headers.ContainsKey("X-Requested-With")
                ? await siguiente(contexto)
                : Results.BadRequest("Falta la cabecera X-Requested-With."));

        Mapear(grupo, "verificar", (casos, guid, admin, desde, ct) => casos.VerificarAsync(guid, admin, desde, ct));
        Mapear(grupo, "bloquear", (casos, guid, admin, desde, ct) => casos.BloquearAsync(guid, admin, desde, ct));
        Mapear(grupo, "desbloquear", (casos, guid, admin, desde, ct) => casos.DesbloquearAsync(guid, admin, desde, ct));
        Mapear(grupo, "revocar-tokens", (casos, guid, admin, desde, ct) => casos.RevocarTokensAsync(guid, admin, desde, ct));
        Mapear(grupo, "restablecer-mfa", (casos, guid, admin, desde, ct) => casos.RestablecerMfaAsync(guid, admin, desde, ct));
    }

    private static void Mapear(RouteGroupBuilder grupo, string accion, Func<AdministrarUsuarios, Guid, string?, ContextoAcceso, CancellationToken, Task<bool>> caso) =>
        grupo.MapPost("/" + accion, async (Guid guid, HttpContext http, AdministrarUsuarios casos) =>
            await caso(casos, guid, http.User.FindFirstValue(ClaimTypes.NameIdentifier), ContextoHttp.Web(http), http.RequestAborted) ? Results.NoContent() : Results.NotFound());
}
