using Artifact.Sso.MySql.Entities;
using Artifact.Sso.MySql.Repositories;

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

        grupo.MapPost("/verificar", (Guid guid, IUsuarioRepository repo, CancellationToken ct) => CambiarAsync(guid, repo, u =>
        {
            u.Verificado = true;
            u.Objeto.Validated = true;
        }, ct));
        grupo.MapPost("/bloquear", (Guid guid, IUsuarioRepository repo, CancellationToken ct) => CambiarAsync(guid, repo, u =>
        {
            u.Blocked = true;
            u.InvalidarSesiones();
        }, ct));
        grupo.MapPost("/desbloquear", (Guid guid, IUsuarioRepository repo, CancellationToken ct) => CambiarAsync(guid, repo, u =>
        {
            u.Blocked = false;
            u.BloqueadoHasta = null;
            u.IntentosFallidos = 0;
        }, ct));
    }

    private static async Task<IResult> CambiarAsync(Guid guid, IUsuarioRepository repo, Action<Usuario> cambio, CancellationToken ct)
    {
        if (await repo.ObtenerAsync(guid, ct) is not { } usuario) return Results.NotFound();
        cambio(usuario);
        await repo.GuardarAsync(ct);
        return Results.NoContent();
    }
}
