using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Sso.Api.Servicios;
using Sso.Application;

namespace Sso.Api.Pages.Cuenta;

public class MfaModel(IniciarSesion login) : PageModel
{
    [BindProperty(SupportsGet = true)]
    public string? ReturnUrl { get; set; }

    [BindProperty]
    public string? Codigo { get; set; }
    public string? Error { get; private set; }

    public async Task<IActionResult> OnGetAsync() =>
        await HttpContext.ObtenerPendienteAsync() is null ? RedirectToPage("Login", new { ReturnUrl }) : Page();

    public async Task<IActionResult> OnPostAsync(CancellationToken ct)
    {
        if (await HttpContext.ObtenerPendienteAsync() is not { MfaActivo: true } usuario)
            return RedirectToPage("Login", new { ReturnUrl });
        var (estado, _, sesion) = await login.ConSegundoFactorAsync(usuario, Codigo ?? "", ContextoHttp.Web(HttpContext), ct);
        if (sesion is null)
        {
            Error = Mensajes.De(estado);
            return Page();
        }
        await HttpContext.IniciarAsync(usuario, sesion);
        return Url.IsLocalUrl(ReturnUrl) ? LocalRedirect(ReturnUrl) : RedirectToPage("/Index");
    }
}
