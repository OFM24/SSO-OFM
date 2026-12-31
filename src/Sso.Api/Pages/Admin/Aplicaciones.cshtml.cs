using Microsoft.AspNetCore.Authorization;
using Sso.Application;
using Sso.Domain;

namespace Sso.Api.Pages.Admin;

[Authorize(nameof(Permiso.GestionarAplicaciones))]
public class AplicacionesModel(AdministrarAplicaciones casos) : PaginaAdmin
{
    public IReadOnlyList<ClienteOidc> Lista { get; private set; } = [];

    public bool EsDeConfiguracion(string clientId) => casos.EsDeConfiguracion(clientId);

    public async Task OnGetAsync(CancellationToken ct) => Lista = await casos.ListarAsync(Admin, ct);
}
