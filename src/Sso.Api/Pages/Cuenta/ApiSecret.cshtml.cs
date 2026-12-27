using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Sso.Api.Servicios;
using Sso.Application;

namespace Sso.Api.Pages.Cuenta;

[Authorize]
public class ApiSecretModel(GestionApiSecret secretos) : PageModel
{
    public string? Secreto { get; private set; }

    public async Task OnPostAsync(CancellationToken ct)
    {
        Response.Headers.CacheControl = "no-store";
        Secreto = await secretos.RotarAsync(Guid.Parse(User.FindFirstValue(ClaimTypes.NameIdentifier)!), ContextoHttp.Web(HttpContext), ct);
    }
}
