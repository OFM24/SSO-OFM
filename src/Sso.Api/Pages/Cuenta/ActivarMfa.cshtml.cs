using Artifact.Sso.MySql.Entities;
using Artifact.Sso.MySql.Repositories;
using Artifact.Sso.MySql.Security;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using QRCoder;
using Sso.Api.Servicios;

namespace Sso.Api.Pages.Cuenta;

/// <summary>Accesible con la sesión abierta, o a mitad de login si el rol obliga a tener segundo factor.</summary>
public class ActivarMfaModel(CuentaService cuentas, MfaService mfa, AlertasService alertas, ISeguridadRepository seguridad) : PageModel
{
    [BindProperty(SupportsGet = true)] public string? ReturnUrl { get; set; }
    [BindProperty] public string? Codigo { get; set; }
    [BindProperty] public string? Password { get; set; }
    public string? Error { get; private set; }
    public string Qr { get; private set; } = "";
    public string Clave { get; private set; } = "";
    public bool PedirPassword { get; private set; }
    public IReadOnlyList<string>? Codigos { get; private set; }
    public string Destino => Url.IsLocalUrl(ReturnUrl) ? ReturnUrl : "/";

    public async Task<IActionResult> OnGetAsync(CancellationToken ct)
    {
        var (usuario, sesion) = await ObtenerAsync(ct);
        return usuario is null ? RedirectToPage("Login", new { ReturnUrl })
            : usuario.MfaActivo ? RedirectToPage(sesion is null ? "Mfa" : "Seguridad", new { ReturnUrl })
            : await MostrarAsync(usuario, sesion, ct);
    }

    public async Task<IActionResult> OnPostAsync(CancellationToken ct)
    {
        var (usuario, sesion) = await ObtenerAsync(ct);
        if (usuario is null || usuario.MfaActivo) return RedirectToPage("Login", new { ReturnUrl });
        var contexto = ContextoAcceso.Web(HttpContext);

        // Con la sesión ya abierta se pide la contraseña: quien use un equipo ajeno no debe poder adueñarse de la cuenta.
        if (sesion is not null) Error = await cuentas.ConfirmarIdentidadAsync(usuario, Password ?? "", null, contexto, ct);
        else if (usuario.ComprobarAcceso(DateTime.UtcNow) is var estado and not ResultadoAcceso.Permitido) Error = CuentaService.MensajeDe(estado);
        if (Error is not null) return await MostrarAsync(usuario, sesion, ct);

        Codigos = await mfa.ActivarAsync(usuario, Codigo ?? "", ct);
        if (Codigos is null)
        {
            Error = CuentaService.MensajeDe(ResultadoAcceso.MfaInvalido);
            return await MostrarAsync(usuario, sesion, ct);
        }
        await alertas.CrearAsync(TipoAlerta.MfaModificado, usuario, contexto.Ip, "Se ha activado la verificación en dos pasos.", ct);
        if (sesion is not null) await seguridad.MarcarMfaAsync(sesion.Guid, ct);
        else await HttpContext.IniciarAsync(usuario, (await cuentas.CompletarAsync(usuario, contexto, conMfa: true, ct)).Sesion!);
        Response.Headers.CacheControl = "no-store";
        return Page();
    }

    private async Task<(Usuario?, SesionUsuario?)> ObtenerAsync(CancellationToken ct) =>
        await cuentas.ObtenerSesionAsync(User, ct) is { } valida ? (valida.Usuario, valida.Sesion) : (await HttpContext.ObtenerPendienteAsync(), null);

    private async Task<IActionResult> MostrarAsync(Usuario usuario, SesionUsuario? sesion, CancellationToken ct)
    {
        PedirPassword = sesion is not null;
        Clave = Totp.Base32(await mfa.ObtenerPendienteAsync(usuario, ct));
        var uri = $"otpauth://totp/SSO:{Uri.EscapeDataString(usuario.NombreUsuario)}?secret={Clave}&issuer=SSO&algorithm=SHA1&digits=6&period=30";
        using var datos = QRCodeGenerator.GenerateQrCode(uri, QRCodeGenerator.ECCLevel.M);
        Qr = new SvgQRCode(datos).GetGraphic(4);
        Response.Headers.CacheControl = "no-store";
        return Page();
    }
}
