using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Sso.Application;
using Sso.Domain;

namespace Sso.Api.Pages.Admin;

[Authorize(nameof(Permiso.VerUsuarios))]
public class UsuariosModel(AdministrarUsuarios casos) : PageModel
{
    [BindProperty(SupportsGet = true)] public string? Texto { get; set; }
    public IReadOnlyList<Usuario> Lista { get; private set; } = [];
    public async Task OnGetAsync(CancellationToken ct) => Lista = await casos.BuscarAsync(Texto, User.FindFirstValue(ClaimTypes.NameIdentifier), ct);
}
