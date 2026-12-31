using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Sso.Api.Servicios;
using Sso.Application;

namespace Sso.Api.Pages.Cuenta;

/// <summary>No exige sesión: es la salida para quien tiene la contraseña caducada.</summary>
public class CambiarPasswordModel(CambiarPassword caso) : PageModel
{
    [BindProperty]
    public string? Identificador { get; set; }

    [BindProperty]
    public string? Actual { get; set; }

    [BindProperty]
    public string? Nueva { get; set; }

    [BindProperty]
    public string? Codigo { get; set; }
    public string? Error { get; private set; }
    public bool Cambiada { get; private set; }

    public async Task OnPostAsync(CancellationToken ct)
    {
        Error = await caso.EjecutarAsync(Identificador ?? "", Actual ?? "", Nueva ?? "", Codigo, ContextoHttp.Web(HttpContext), ct);
        Cambiada = Error is null;
    }
}
