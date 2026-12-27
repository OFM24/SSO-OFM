using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Sso.Api.Servicios;
using Sso.Application;

namespace Sso.Api.Pages.Cuenta;

[Authorize]
public class AplicacionesModel(Consentimientos consentimientos, Auditoria auditoria) : PageModel
{
    public IReadOnlyList<Consentimiento> Lista { get; private set; } = [];
    private Guid Usuario => Guid.Parse(User.FindFirstValue(ClaimTypes.NameIdentifier)!);

    public async Task OnGetAsync(CancellationToken ct) => Lista = await consentimientos.ListarAsync(Usuario, ct);

    public async Task<IActionResult> OnPostAsync(string id, CancellationToken ct)
    {
        if (await consentimientos.RetirarAsync(Usuario, id, ct))
            await auditoria.RegistrarConsentimientoAsync(Usuario, id, null, ContextoHttp.Web(HttpContext), ct);
        return RedirectToPage();
    }
}
