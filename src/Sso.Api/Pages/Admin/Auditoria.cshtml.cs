using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Sso.Api.Endpoints;
using Sso.Application;
using Sso.Domain;

namespace Sso.Api.Pages.Admin;

[Authorize(AdminEndpoints.Politica)]
public class AuditoriaModel(Auditoria auditoria) : PageModel
{
    public const int PorPagina = 50;
    [BindProperty(SupportsGet = true)] public Guid? Usuario { get; set; }
    [BindProperty(SupportsGet = true)] public long? AntesDe { get; set; }
    public IReadOnlyList<EventoAuditoria> Eventos { get; private set; } = [];
    public bool Comprobada { get; private set; }
    public long? Alterado { get; private set; }

    public async Task OnGetAsync(CancellationToken ct) => Eventos = await auditoria.UltimosAsync(Usuario, PorPagina, AntesDe, ct);

    public async Task OnPostAsync(CancellationToken ct)
    {
        (Comprobada, Alterado) = (true, await auditoria.BuscarAlteracionAsync(ct));
        await OnGetAsync(ct);
    }
}
