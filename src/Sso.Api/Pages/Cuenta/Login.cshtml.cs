using Artifact.Sso.MySql.Entities;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Sso.Api.Servicios;

namespace Sso.Api.Pages.Cuenta;

public class LoginModel(CuentaService cuentas) : PageModel
{
    [BindProperty(SupportsGet = true)] public string? ReturnUrl { get; set; }
    [BindProperty] public string? Identificador { get; set; }
    [BindProperty] public string? Password { get; set; }
    public string? Error { get; private set; }

    public async Task<IActionResult> OnPostAsync(CancellationToken ct)
    {
        var (estado, usuario, sesion) = await cuentas.LoginAsync(Identificador ?? "", Password ?? "", ContextoAcceso.Web(HttpContext), ct: ct);
        switch (estado)
        {
            case ResultadoAcceso.Permitido:
                await HttpContext.IniciarAsync(usuario!, sesion!);
                // Solo rutas locales, para no actuar como redirector abierto.
                return Url.IsLocalUrl(ReturnUrl) ? LocalRedirect(ReturnUrl) : RedirectToPage("/Index");
            case ResultadoAcceso.MfaRequerido:
            case ResultadoAcceso.MfaPorActivar:
                await HttpContext.IniciarPendienteAsync(usuario!);
                return RedirectToPage(estado == ResultadoAcceso.MfaRequerido ? "Mfa" : "ActivarMfa", new { ReturnUrl });
            default:
                Error = CuentaService.MensajeDe(estado);
                return Page();
        }
    }
}
