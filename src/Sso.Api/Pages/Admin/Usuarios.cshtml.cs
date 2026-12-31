using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Sso.Application;
using Sso.Domain;

namespace Sso.Api.Pages.Admin;

[Authorize(nameof(Permiso.VerUsuarios))]
public class UsuariosModel(ConsultarUsuarios casos) : PaginaAdmin
{
    [BindProperty(SupportsGet = true)]
    public string? Texto { get; set; }
    public IReadOnlyList<Usuario> Lista { get; private set; } = [];

    public async Task OnGetAsync(CancellationToken ct) => Lista = await casos.BuscarAsync(Texto, Admin, ct);
}
