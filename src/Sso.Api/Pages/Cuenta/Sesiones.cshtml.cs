using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Sso.Api.Servicios;
using Sso.Domain;

namespace Sso.Api.Pages.Cuenta;

[Authorize]
public class SesionesModel(Sso.Application.Sesiones sesiones) : PageModel
{
    public IReadOnlyList<SesionUsuario> Sesiones { get; private set; } = [];
    public Guid Actual => Guid.Parse(User.FindFirstValue(Sesion.ClaimSesion)!);
    private Guid Usuario => Guid.Parse(User.FindFirstValue(ClaimTypes.NameIdentifier)!);

    public async Task OnGetAsync(CancellationToken ct) => Sesiones = await sesiones.ActivasAsync(Usuario, ct);

    public async Task<IActionResult> OnPostCerrarAsync(Guid id, CancellationToken ct)
    {
        await sesiones.CerrarAsync(id, Usuario, ContextoHttp.Web(HttpContext), ct);
        return RedirectToPage(); // Si era la actual, la cookie ya no vale y se pedirá el login.
    }

    public async Task<IActionResult> OnPostCerrarDemasAsync(CancellationToken ct)
    {
        await sesiones.CerrarDemasAsync(Actual, Usuario, ContextoHttp.Web(HttpContext), ct);
        return RedirectToPage();
    }
}
