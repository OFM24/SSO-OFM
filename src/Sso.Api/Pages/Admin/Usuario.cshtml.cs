using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Sso.Api.Endpoints;
using Sso.Api.Servicios;
using Sso.Application;
using Sso.Domain;

namespace Sso.Api.Pages.Admin;

[Authorize(AdminEndpoints.Politica)]
public class UsuarioModel(AdministrarUsuarios casos, AdministrarAplicaciones aplicaciones) : PageModel
{
    [BindProperty(SupportsGet = true)] public Guid Guid { get; set; }
    [BindProperty] public int RolGlobal { get; set; }
    [BindProperty] public List<Guid> RolesAplicacion { get; set; } = [];
    public Usuario Datos { get; private set; } = null!;
    public string? Error { get; private set; }
    public IReadOnlyList<Rol> Globales { get; private set; } = [];
    public IReadOnlyList<RolAplicacion> DeAplicaciones { get; private set; } = [];
    public HashSet<Guid> Asignados { get; private set; } = [];
    private string? Admin => User.FindFirstValue(ClaimTypes.NameIdentifier);

    public async Task<IActionResult> OnGetAsync(CancellationToken ct)
    {
        if (await casos.ObtenerAsync(Guid, ct) is not { } usuario) return NotFound();
        Datos = usuario;
        (Globales, DeAplicaciones) = (await casos.RolesGlobalesAsync(ct), await aplicaciones.RolesAsync(ct: ct));
        Asignados = [.. (await casos.RolesDeAsync(Guid, ct)).Select(r => r.Guid)];
        return Page();
    }

    public async Task<IActionResult> OnPostAccionAsync(string accion, CancellationToken ct)
    {
        var desde = ContextoHttp.Web(HttpContext);
        var hecho = accion switch
        {
            "verificar" => await casos.VerificarAsync(Guid, Admin, desde, ct),
            "bloquear" => await casos.BloquearAsync(Guid, Admin, desde, ct),
            "desbloquear" => await casos.DesbloquearAsync(Guid, Admin, desde, ct),
            "restablecer-mfa" => await casos.RestablecerMfaAsync(Guid, Admin, desde, ct),
            "revocar-tokens" => await casos.RevocarTokensAsync(Guid, Admin, desde, ct),
            _ => false
        };
        return hecho ? RedirectToPage(new { Guid }) : NotFound();
    }

    public async Task<IActionResult> OnPostRolesAsync(CancellationToken ct)
    {
        Error = await casos.AsignarRolesAsync(Guid, RolGlobal, RolesAplicacion, Admin, ContextoHttp.Web(HttpContext), ct);
        return Error is null ? RedirectToPage(new { Guid }) : await OnGetAsync(ct);
    }
}
