using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Sso.Application;
using Sso.Domain;

namespace Sso.Api.Pages.Admin;

[Authorize(nameof(Permiso.VerAuditoria))]
public class AuditoriaModel(ConsultarAuditoria auditoria) : PaginaAdmin
{
    public const int PorPagina = 50;

    [BindProperty(SupportsGet = true)]
    public Guid? Usuario { get; set; }

    [BindProperty(SupportsGet = true)]
    public long? AntesDe { get; set; }
    public IReadOnlyList<EventoAuditoria> Eventos { get; private set; } = [];
    public bool Comprobada { get; private set; }
    public long? Alterado { get; private set; }

    public async Task OnGetAsync(CancellationToken ct) => Eventos = await auditoria.UltimosAsync(Admin, Usuario, PorPagina, AntesDe, ct);

    public async Task OnPostAsync(CancellationToken ct)
    {
        (Comprobada, Alterado) = await auditoria.ComprobarAsync(Admin, ct);
        await OnGetAsync(ct);
    }
}
