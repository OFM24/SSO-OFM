using Microsoft.AspNetCore.Authentication;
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
        var (estado, usuario) = await cuentas.LoginAsync(Identificador ?? "", Password ?? "", HttpContext.Connection.RemoteIpAddress?.ToString(), ct);
        if (usuario is null)
        {
            Error = CuentaService.Mensaje(estado);
            return Page();
        }
        await HttpContext.SignInAsync(Sesion.Esquema, Sesion.CrearPrincipal(usuario));
        // Solo rutas locales, para no actuar como redirector abierto.
        return Url.IsLocalUrl(ReturnUrl) ? LocalRedirect(ReturnUrl) : RedirectToPage("/Index");
    }
}
