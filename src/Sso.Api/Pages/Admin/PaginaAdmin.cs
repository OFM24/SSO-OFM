using System.Security.Claims;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Sso.Api.Servicios;
using Sso.Domain;

namespace Sso.Api.Pages.Admin;

public abstract class PaginaAdmin : PageModel
{
    /// <summary>GUID de quien está usando el panel.</summary>
    protected string? Admin => User.FindFirstValue(ClaimTypes.NameIdentifier);
    protected ContextoAcceso Contexto => ContextoHttp.Web(HttpContext);
}
