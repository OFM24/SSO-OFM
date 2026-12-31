using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Sso.Api.Servicios;
using Sso.Application;
using Sso.Domain;

namespace Sso.Api.Pages.Cuenta;

[Authorize]
public class SeguridadModel(Sesiones sesiones, GestionMfa mfa, Alertas alertas, Auditoria auditoria) : PageModel
{
    [BindProperty]
    public string? Password { get; set; }

    [BindProperty]
    public string? Codigo { get; set; }
    public string? Error { get; private set; }
    public Usuario Usuario { get; private set; } = null!;
    public int CodigosDisponibles { get; private set; }
    public IReadOnlyList<string>? Codigos { get; private set; }
    public IReadOnlyList<Alerta> Alertas { get; private set; } = [];
    public IReadOnlyList<EventoAuditoria> Actividad { get; private set; } = [];
    public bool PuedeDesactivar { get; private set; }

    public Task<IActionResult> OnGetAsync(CancellationToken ct) => EjecutarAsync(null, ct);

    public Task<IActionResult> OnPostRegenerarAsync(CancellationToken ct) =>
        EjecutarAsync(
            async () =>
                (Error, Codigos) = await mfa.RegenerarCodigosAsync(Usuario, Password ?? "", Codigo, ContextoHttp.Web(HttpContext), ct),
            ct
        );

    public Task<IActionResult> OnPostDesactivarAsync(CancellationToken ct) =>
        EjecutarAsync(
            async () => Error = await mfa.DesactivarAsync(Usuario, Password ?? "", Codigo, ContextoHttp.Web(HttpContext), ct),
            ct
        );

    public static string Describir(EventoAuditoria evento) =>
        evento.Tipo switch
        {
            TipoEvento.Acceso => evento.Resultado switch
            {
                ResultadoAcceso.Permitido => "Acceso correcto",
                ResultadoAcceso.MfaRequerido or ResultadoAcceso.MfaPorActivar => "Contraseña correcta, a falta del segundo factor",
                _ => "Intento de acceso fallido",
            },
            TipoEvento.Registro => "Cuenta creada",
            TipoEvento.PasswordCambiada => "Contraseña cambiada",
            TipoEvento.MfaModificado => "Verificación en dos pasos modificada",
            TipoEvento.PasskeyModificada => "Passkeys modificadas",
            TipoEvento.SesionCerrada => "Sesión cerrada",
            TipoEvento.RefreshTokenReutilizado => "Sesión cerrada por posible robo de credenciales",
            TipoEvento.TokenCreado => "Token de larga duración creado",
            TipoEvento.TokenRevocado => "Token de larga duración revocado",
            TipoEvento.ApiSecretRenovado => "API secret renovado",
            TipoEvento.ConsentimientoConcedido => "Permiso concedido a una aplicación",
            TipoEvento.ConsentimientoRetirado => "Permiso retirado a una aplicación",
            TipoEvento.AdministracionUsuario => "Cambio hecho por un administrador",
            _ => evento.Tipo.ToString(),
        };

    private async Task<IActionResult> EjecutarAsync(Func<Task>? accion, CancellationToken ct)
    {
        if (await sesiones.ObtenerSesionAsync(User, ct) is not { } valida)
            return RedirectToPage("Login");
        Usuario = valida.Usuario;
        if (accion is not null)
            await accion();
        PuedeDesactivar = await mfa.PuedeDesactivarAsync(Usuario, ct);
        CodigosDisponibles = await mfa.CodigosDisponiblesAsync(Usuario, ct);
        Alertas = await alertas.UltimasAsync(Usuario.Guid, ct);
        Actividad = await auditoria.ActividadAsync(Usuario.Guid, 20, ct);
        Response.Headers.CacheControl = "no-store";
        return Page();
    }
}
