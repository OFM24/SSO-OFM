using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.Extensions.Options;
using Sso.Api.Servicios;
using Sso.Application;

namespace Sso.Api.Pages.Cuenta;

public class RegistroModel(RegistrarUsuario registro, IOptions<SsoOptions> opciones) : PageModel
{
    [BindProperty]
    public string? NombreUsuario { get; set; }

    [BindProperty]
    public string? Email { get; set; }

    [BindProperty]
    public string? Empresa { get; set; }

    [BindProperty]
    public string? Password { get; set; }
    public string? Error { get; private set; }
    public bool Creado { get; private set; }

    public IActionResult OnGet() => opciones.Value.PermitirRegistro ? Page() : NotFound();

    public async Task<IActionResult> OnPostAsync(CancellationToken ct)
    {
        if (!opciones.Value.PermitirRegistro)
            return NotFound();
        Error = await registro.EjecutarAsync(
            NombreUsuario ?? "",
            Email ?? "",
            Password ?? "",
            Empresa ?? "",
            ContextoHttp.Web(HttpContext),
            ct
        );
        Creado = Error is null;
        return Page();
    }
}
