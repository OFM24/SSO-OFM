using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Sso.Api.Servicios;
using Sso.Application;
using Sso.Application.Puertos;

namespace Sso.Api.Pages.Cuenta;

[Authorize]
public class AplicacionesModel(GestionConsentimientos consentimientos) : PageModel
{
    public IReadOnlyList<Consentimiento> Lista { get; private set; } = [];
    private Guid Usuario => User.UsuarioGuid();

    public async Task OnGetAsync(CancellationToken ct) => Lista = await consentimientos.ListarAsync(Usuario, ct);

    public async Task<IActionResult> OnPostAsync(string id, CancellationToken ct)
    {
        await consentimientos.RetirarAsync(Usuario, id, ContextoHttp.Web(HttpContext), ct);
        return RedirectToPage();
    }
}
