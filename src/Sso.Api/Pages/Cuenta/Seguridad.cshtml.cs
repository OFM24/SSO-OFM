using Artifact.Sso.MySql.Entities;
using Artifact.Sso.MySql.Repositories;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.Extensions.Options;
using Sso.Api.Servicios;

namespace Sso.Api.Pages.Cuenta;

[Authorize]
public class SeguridadModel(CuentaService cuentas, MfaService mfa, AlertasService alertas, ISeguridadRepository seguridad, IOptions<SsoOptions> opciones) : PageModel
{
    [BindProperty] public string? Password { get; set; }
    [BindProperty] public string? Codigo { get; set; }
    public string? Error { get; private set; }
    public Usuario Usuario { get; private set; } = null!;
    public int CodigosDisponibles { get; private set; }
    public IReadOnlyList<string>? Codigos { get; private set; }
    public IReadOnlyList<Alerta> Alertas { get; private set; } = [];
    public bool PuedeDesactivar => !(opciones.Value.MfaObligatorioAdmin && Usuario.RolId == Rol.AdminId);

    public Task<IActionResult> OnGetAsync(CancellationToken ct) => EjecutarAsync(null, ct);

    public Task<IActionResult> OnPostRegenerarAsync(CancellationToken ct) => EjecutarAsync(async () =>
    {
        Codigos = await mfa.RegenerarCodigosAsync(Usuario, ct);
        return "Se han generado códigos de recuperación nuevos.";
    }, ct);

    public Task<IActionResult> OnPostDesactivarAsync(CancellationToken ct) => EjecutarAsync(async () =>
    {
        if (!PuedeDesactivar) return null;
        await mfa.DesactivarAsync(Usuario, ct);
        return "Se ha desactivado la verificación en dos pasos.";
    }, ct);

    private async Task<IActionResult> EjecutarAsync(Func<Task<string?>>? cambio, CancellationToken ct)
    {
        if (await cuentas.ObtenerSesionAsync(User, ct) is not { } valida) return RedirectToPage("Login");
        Usuario = valida.Usuario;
        if (cambio is not null && Usuario.MfaActivo)
        {
            var contexto = ContextoAcceso.Web(HttpContext);
            Error = await cuentas.ConfirmarIdentidadAsync(Usuario, Password ?? "", Codigo, contexto, ct);
            if (Error is null && await cambio() is { } detalle)
                await alertas.CrearAsync(TipoAlerta.MfaModificado, Usuario, contexto.Ip, detalle, ct);
        }
        CodigosDisponibles = await mfa.CodigosDisponiblesAsync(Usuario, ct);
        Alertas = await seguridad.UltimasAlertasAsync(Usuario.Guid, 20, ct);
        Response.Headers.CacheControl = "no-store";
        return Page();
    }
}
