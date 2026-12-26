using System.Security.Claims;
using Artifact.Sso.MySql.Entities;
using Artifact.Sso.MySql.Repositories;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Sso.Api.Servicios;

namespace Sso.Api.Pages.Cuenta;

[Authorize]
public class SesionesModel(ISeguridadRepository seguridad, ILogger<SesionesModel> log) : PageModel
{
    public IReadOnlyList<SesionUsuario> Sesiones { get; private set; } = [];
    public Guid Actual => Guid.Parse(User.FindFirstValue(Sesion.ClaimSesion)!);
    private Guid Usuario => Guid.Parse(User.FindFirstValue(ClaimTypes.NameIdentifier)!);

    public async Task OnGetAsync(CancellationToken ct) => Sesiones = await seguridad.SesionesActivasAsync(Usuario, ct);

    public async Task<IActionResult> OnPostCerrarAsync(Guid id, CancellationToken ct)
    {
        if (await seguridad.CerrarSesionAsync(id, Usuario, ct)) log.LogInformation("Sesión {Sesion} cerrada por el usuario {UsuarioGuid}", id, Usuario);
        return RedirectToPage(); // Si era la actual, la cookie ya no vale y se pedirá el login.
    }

    public async Task<IActionResult> OnPostCerrarDemasAsync(CancellationToken ct)
    {
        var cerradas = await seguridad.CerrarSesionesAsync(Usuario, Actual, ct);
        log.LogInformation("{Cerradas} sesiones cerradas por el usuario {UsuarioGuid}", cerradas, Usuario);
        return RedirectToPage();
    }
}
