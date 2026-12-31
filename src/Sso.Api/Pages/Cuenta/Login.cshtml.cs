using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Sso.Api.Servicios;
using Sso.Application;
using Sso.Domain;

namespace Sso.Api.Pages.Cuenta;

public class LoginModel(IniciarSesion login, Sso.Api.Servicios.Passkeys passkeys) : PageModel
{
    [BindProperty(SupportsGet = true)]
    public string? ReturnUrl { get; set; }

    [BindProperty]
    public string? Identificador { get; set; }

    [BindProperty]
    public string? Password { get; set; }

    [BindProperty]
    public string? Respuesta { get; set; }
    public string? Error { get; private set; }

    public IActionResult OnPostPasskeyPreparar() => new JsonResult(new { opciones = passkeys.IniciarAcceso() });

    public async Task<IActionResult> OnPostPasskeyAsync(CancellationToken ct) =>
        await passkeys.CompletarAccesoAsync(Respuesta, ct) is { } error
            ? new JsonResult(new { error })
            : new JsonResult(new { destino = Url.IsLocalUrl(ReturnUrl) ? ReturnUrl : Url.Page("/Index") });

    public async Task<IActionResult> OnPostAsync(CancellationToken ct)
    {
        var (estado, usuario, sesion) = await login.ConPasswordAsync(
            Identificador ?? "",
            Password ?? "",
            ContextoHttp.Web(HttpContext),
            ct: ct
        );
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
                Error = Mensajes.De(estado);
                return Page();
        }
    }
}
