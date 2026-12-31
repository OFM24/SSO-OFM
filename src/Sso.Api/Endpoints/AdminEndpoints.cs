using Sso.Api.Servicios;
using Sso.Application;
using Sso.Domain;

namespace Sso.Api.Endpoints;

/// <summary>Operaciones de administración para scripts. Las páginas de /Admin usan los mismos casos de uso.</summary>
public static class AdminEndpoints
{
    public static void MapAdmin(this IEndpointRouteBuilder app)
    {
        var grupo = app.MapGroup("/admin/usuarios/{guid:guid}").RequireAuthorization(nameof(Permiso.GestionarUsuarios));
        // Un formulario de otro sitio no puede enviar cabeceras propias: evita CSRF con la cookie de sesión.
        grupo.AddEndpointFilter(
            async (contexto, siguiente) =>
                contexto.HttpContext.Request.Headers.ContainsKey("X-Requested-With")
                    ? await siguiente(contexto)
                    : Results.BadRequest("Falta la cabecera X-Requested-With.")
        );

        Mapear(grupo, "verificar", (casos, guid, actor, ct) => casos.VerificarAsync(guid, actor, ct));
        Mapear(grupo, "bloquear", (casos, guid, actor, ct) => casos.BloquearAsync(guid, actor, ct));
        Mapear(grupo, "desbloquear", (casos, guid, actor, ct) => casos.DesbloquearAsync(guid, actor, ct));
        Mapear(grupo, "revocar-tokens", (casos, guid, actor, ct) => casos.RevocarTokensAsync(guid, actor, ct));
        Mapear(grupo, "restablecer-mfa", (casos, guid, actor, ct) => casos.RestablecerMfaAsync(guid, actor, ct));
    }

    private static void Mapear(
        RouteGroupBuilder grupo,
        string accion,
        Func<AdministrarUsuarios, Guid, Actor, CancellationToken, Task<bool>> caso
    ) =>
        grupo.MapPost("/" + accion, async (Guid guid, HttpContext http, AdministrarUsuarios casos) =>
            await caso(casos, guid, ContextoHttp.Actor(http), http.RequestAborted) ? Results.NoContent() : Results.NotFound()
        );
}
