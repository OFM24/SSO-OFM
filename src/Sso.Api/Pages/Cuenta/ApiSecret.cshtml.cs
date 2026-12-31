using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Sso.Api.Servicios;
using Sso.Application;

namespace Sso.Api.Pages.Cuenta;

/// <summary>Sin enlazar: todavía ningún endpoint acepta el secreto que genera.</summary>
[Authorize]
public class ApiSecretModel(GestionApiSecret secretos) : PageModel
{
    public string? Secreto { get; private set; }

    public async Task OnPostAsync(CancellationToken ct)
    {
        Response.Headers.CacheControl = "no-store";
        Secreto = await secretos.RotarAsync(User.UsuarioGuid(), ContextoHttp.Web(HttpContext), ct);
    }
}
