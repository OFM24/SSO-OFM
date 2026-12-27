using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Sso.Api.Endpoints;
using Sso.Application;
using Sso.Domain;

namespace Sso.Api.Pages.Admin;

[Authorize(AdminEndpoints.Politica)]
public class UsuariosModel(AdministrarUsuarios casos) : PageModel
{
    [BindProperty(SupportsGet = true)] public string? Texto { get; set; }
    public IReadOnlyList<Usuario> Lista { get; private set; } = [];
    public async Task OnGetAsync(CancellationToken ct) => Lista = await casos.BuscarAsync(Texto, ct);
}
