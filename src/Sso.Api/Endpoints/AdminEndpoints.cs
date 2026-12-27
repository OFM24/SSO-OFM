using System.Security.Claims;
using Sso.Application;

namespace Sso.Api.Endpoints;

/// <summary>Operaciones mínimas de administración; sin ellas nadie podría verificar un registro.</summary>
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

        Mapear(grupo, "verificar", (casos, guid, admin, ct) => casos.VerificarAsync(guid, admin, ct));
        Mapear(grupo, "bloquear", (casos, guid, admin, ct) => casos.BloquearAsync(guid, admin, ct));
        Mapear(grupo, "desbloquear", (casos, guid, admin, ct) => casos.DesbloquearAsync(guid, admin, ct));
        Mapear(grupo, "revocar-tokens", (casos, guid, admin, ct) => casos.RevocarTokensAsync(guid, admin, ct));
        Mapear(grupo, "restablecer-mfa", (casos, guid, admin, ct) => casos.RestablecerMfaAsync(guid, admin, ct));
    }

    private static void Mapear(RouteGroupBuilder grupo, string accion, Func<AdministrarUsuarios, Guid, string?, CancellationToken, Task<bool>> caso) =>
        grupo.MapPost("/" + accion, async (Guid guid, HttpContext http, AdministrarUsuarios casos) =>
            await caso(casos, guid, http.User.FindFirstValue(ClaimTypes.NameIdentifier), http.RequestAborted) ? Results.NoContent() : Results.NotFound());
}
