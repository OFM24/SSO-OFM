using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Sso.Api.Servicios;
using Sso.Application;
using Sso.Domain;

namespace Sso.Api.Pages.Cuenta;

[Authorize]
public class TokensModel(Sesiones sesiones, TokensLargaDuracion tokens) : PageModel
{
    [BindProperty]
    public string? Nombre { get; set; }

    [BindProperty]
    public string? Api { get; set; }

    [BindProperty]
    public int Meses { get; set; }

    [BindProperty]
    public string? Password { get; set; }

    [BindProperty]
    public string? Codigo { get; set; }
    public string? Error { get; private set; }
    public string? Valor { get; private set; }
    public bool TieneMfa { get; private set; }
    public IReadOnlyList<ClienteOidc> Apis { get; private set; } = [];
    public IReadOnlyList<TokenLargaDuracion> Tokens { get; private set; } = [];

    public Task<IActionResult> OnGetAsync(CancellationToken ct) => EjecutarAsync(null, ct);

    public Task<IActionResult> OnPostCrearAsync(CancellationToken ct) =>
        EjecutarAsync(
            async usuario =>
                (Error, Valor) = await tokens.CrearAsync(
                    usuario,
                    Nombre ?? "",
                    Api ?? "",
                    Meses,
                    Password ?? "",
                    Codigo,
                    ContextoHttp.Web(HttpContext),
                    ct
                ),
            ct
        );

    public Task<IActionResult> OnPostRevocarAsync(Guid id, CancellationToken ct) =>
        EjecutarAsync(usuario => tokens.RevocarAsync(id, usuario.Guid, ContextoHttp.Web(HttpContext), ct), ct);

    public Task<IActionResult> OnPostRevocarTodosAsync(CancellationToken ct) =>
        EjecutarAsync(usuario => tokens.RevocarTodosAsync(usuario.Guid, ContextoHttp.Web(HttpContext), ct), ct);

    private async Task<IActionResult> EjecutarAsync(Func<Usuario, Task>? accion, CancellationToken ct)
    {
        if (await sesiones.ObtenerSesionAsync(User, ct) is not { } valida)
            return RedirectToPage("Login");
        if (accion is not null)
            await accion(valida.Usuario);
        TieneMfa = valida.Usuario.MfaActivo;
        Apis = await tokens.ApisAsync(valida.Usuario, ct);
        Tokens = await tokens.VigentesAsync(valida.Usuario.Guid, ct);
        Response.Headers.CacheControl = "no-store";
        return Page();
    }
}
