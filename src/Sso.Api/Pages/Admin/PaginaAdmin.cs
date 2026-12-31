using Microsoft.AspNetCore.Mvc.RazorPages;
using Sso.Api.Servicios;
using Sso.Application;

namespace Sso.Api.Pages.Admin;

public abstract class PaginaAdmin : PageModel
{
    private Actor? _actor;

    /// <summary>GUID de quien está usando el panel.</summary>
    protected Guid Admin => User.UsuarioGuid();

    /// <summary>Quien hace el cambio, para los casos de uso que lo auditan.</summary>
    protected Actor Actor => _actor ??= ContextoHttp.Actor(HttpContext);
}
