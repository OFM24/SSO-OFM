using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Sso.Api.Servicios;

namespace Sso.Api.Pages.Cuenta;

[Authorize]
public class ApiSecretModel(CuentaService cuentas) : PageModel
{
    public string? Secreto { get; private set; }

    public async Task OnPostAsync(CancellationToken ct)
    {
        Response.Headers.CacheControl = "no-store";
        Secreto = await cuentas.RotarApiSecretAsync(Guid.Parse(User.FindFirstValue(ClaimTypes.NameIdentifier)!), ct);
    }
}
