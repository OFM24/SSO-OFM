using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Sso.Api.Servicios;
using Sso.Application;
using Sso.Domain;

namespace Sso.Api.Pages.Cuenta;

[Authorize]
public class PasskeysModel(Sesiones sesiones, GestionPasskeys gestion, Sso.Api.Servicios.Passkeys passkeys) : PageModel
{
    [BindProperty]
    public string? Nombre { get; set; }

    [BindProperty]
    public string? Password { get; set; }

    [BindProperty]
    public string? Codigo { get; set; }

    [BindProperty]
    public string? Respuesta { get; set; }
    public bool TieneMfa { get; private set; }
    public IReadOnlyList<Passkey> Lista { get; private set; } = [];

    public Task<IActionResult> OnGetAsync(CancellationToken ct) =>
        ConUsuarioAsync(
            async usuario =>
            {
                (TieneMfa, Lista) = (usuario.MfaActivo, await gestion.ListarAsync(usuario.Guid, ct));
                return Page();
            },
            ct
        );

    public Task<IActionResult> OnPostPrepararAsync(CancellationToken ct) =>
        ConUsuarioAsync(
            async usuario =>
                await gestion.AutorizarAltaAsync(usuario, Password ?? "", Codigo, ContextoHttp.Web(HttpContext), ct) is { } error
                    ? new JsonResult(new { error })
                    : new JsonResult(new { opciones = await passkeys.IniciarAltaAsync(usuario, ct) }),
            ct
        );

    public Task<IActionResult> OnPostRegistrarAsync(CancellationToken ct) =>
        ConUsuarioAsync(
            async usuario =>
                await passkeys.CompletarAltaAsync(usuario, Nombre ?? "", Respuesta, ct) is { } error
                    ? new JsonResult(new { error })
                    : new JsonResult(new { destino = Url.Page("Passkeys") }),
            ct
        );

    public Task<IActionResult> OnPostBorrarAsync(Guid id, CancellationToken ct) =>
        ConUsuarioAsync(
            async usuario =>
            {
                await gestion.BorrarAsync(usuario, id, ContextoHttp.Web(HttpContext), ct);
                return RedirectToPage();
            },
            ct
        );

    private async Task<IActionResult> ConUsuarioAsync(Func<Usuario, Task<IActionResult>> accion, CancellationToken ct) =>
        await sesiones.ObtenerSesionAsync(User, ct) is { } valida ? await accion(valida.Usuario) : RedirectToPage("Login");
}
