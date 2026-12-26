using System.Security.Claims;
using Artifact.Sso.MySql.Entities;
using Artifact.Sso.MySql.Repositories;
using Sso.Api.Servicios;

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

        Mapear(grupo, "verificar", (u, _) =>
        {
            u.Verificado = true;
            u.Objeto.Validated = true;
            return Task.CompletedTask;
        });
        Mapear(grupo, "bloquear", (u, s) =>
        {
            u.Blocked = true;
            u.InvalidarSesiones();
            return s.GetRequiredService<ISeguridadRepository>().CerrarSesionesAsync(u.Guid);
        });
        Mapear(grupo, "desbloquear", (u, _) =>
        {
            u.Blocked = false;
            u.BloqueadoHasta = null;
            u.IntentosFallidos = 0;
            return Task.CompletedTask;
        });
        // Para quien pierde el móvil y los códigos de recuperación.
        Mapear(grupo, "restablecer-mfa", async (u, s) =>
        {
            u.InvalidarSesiones();
            await s.GetRequiredService<MfaService>().DesactivarAsync(u);
            await s.GetRequiredService<ISeguridadRepository>().CerrarSesionesAsync(u.Guid);
            await s.GetRequiredService<AlertasService>().CrearAsync(TipoAlerta.MfaModificado, u, null, "Un administrador ha restablecido el segundo factor de la cuenta.");
        });
    }

    private static void Mapear(RouteGroupBuilder grupo, string accion, Func<Usuario, IServiceProvider, Task> cambio) =>
        grupo.MapPost("/" + accion, async (Guid guid, HttpContext http, IUsuarioRepository repo, ILoggerFactory logs) =>
        {
            if (await repo.ObtenerAsync(guid, http.RequestAborted) is not { } usuario) return Results.NotFound();
            await cambio(usuario, http.RequestServices);
            await repo.GuardarAsync(http.RequestAborted);
            logs.CreateLogger("Sso.Admin").LogWarning("Administración: {Accion} sobre {UsuarioGuid} por {AdminGuid}",
                accion, guid, http.User.FindFirstValue(ClaimTypes.NameIdentifier));
            return Results.NoContent();
        });
}
