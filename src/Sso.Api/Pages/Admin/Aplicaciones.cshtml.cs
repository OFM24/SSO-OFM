using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Sso.Api.Endpoints;
using Sso.Application;

namespace Sso.Api.Pages.Admin;

[Authorize(AdminEndpoints.Politica)]
public class AplicacionesModel(AdministrarAplicaciones casos) : PageModel
{
    public IReadOnlyList<Aplicacion> Lista { get; private set; } = [];
    public bool EsDeConfiguracion(string clientId) => casos.EsDeConfiguracion(clientId);
    public async Task OnGetAsync(CancellationToken ct) => Lista = await casos.ListarAsync(ct);
}
