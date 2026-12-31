using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using QRCoder;
using Sso.Api.Servicios;
using Sso.Application;
using Sso.Domain;

namespace Sso.Api.Pages.Cuenta;

/// <summary>Accesible con la sesión abierta, o a mitad de login si está obligado a tener segundo factor.</summary>
public class ActivarMfaModel(Sesiones sesiones, GestionMfa mfa) : PageModel
{
    [BindProperty(SupportsGet = true)]
    public string? ReturnUrl { get; set; }

    [BindProperty]
    public string? Codigo { get; set; }

    [BindProperty]
    public string? Password { get; set; }
    public string? Error { get; private set; }
    public string Qr { get; private set; } = "";
    public string Clave { get; private set; } = "";
    public bool PedirPassword { get; private set; }
    public IReadOnlyList<string>? Codigos { get; private set; }
    public string Destino => Url.IsLocalUrl(ReturnUrl) ? ReturnUrl : "/";

    public async Task<IActionResult> OnGetAsync(CancellationToken ct)
    {
        var (usuario, sesion) = await ObtenerAsync(ct);
        if (usuario is null)
            return RedirectToPage("Login", new { ReturnUrl });
        if (usuario.MfaActivo)
            return RedirectToPage(sesion is null ? "Mfa" : "Seguridad", new { ReturnUrl });
        return await MostrarAsync(usuario, sesion, ct);
    }

    public async Task<IActionResult> OnPostAsync(CancellationToken ct)
    {
        var (usuario, sesion) = await ObtenerAsync(ct);
        if (usuario is null || usuario.MfaActivo)
            return RedirectToPage("Login", new { ReturnUrl });
        var resultado = await mfa.ActivarAsync(usuario, sesion, Password ?? "", Codigo ?? "", ContextoHttp.Web(HttpContext), ct);
        if (resultado.Error is not null)
        {
            Error = resultado.Error;
            return await MostrarAsync(usuario, sesion, ct);
        }
        Codigos = resultado.Codigos;
        if (resultado.Sesion is { } nueva)
            await HttpContext.IniciarAsync(usuario, nueva);
        Response.Headers.CacheControl = "no-store";
        return Page();
    }

    private async Task<(Usuario?, SesionUsuario?)> ObtenerAsync(CancellationToken ct) =>
        await sesiones.ObtenerSesionAsync(User, ct) is { } valida
            ? (valida.Usuario, valida.Sesion)
            : (await HttpContext.ObtenerPendienteAsync(), null);

    private async Task<IActionResult> MostrarAsync(Usuario usuario, SesionUsuario? sesion, CancellationToken ct)
    {
        PedirPassword = sesion is not null;
        Clave = Totp.Base32(await mfa.ObtenerSecretoPendienteAsync(usuario, ct));
        var uri =
            $"otpauth://totp/SSO:{Uri.EscapeDataString(usuario.NombreUsuario.Valor)}?secret={Clave}&issuer=SSO&algorithm=SHA1&digits=6&period=30";
        using var datos = QRCodeGenerator.GenerateQrCode(uri, QRCodeGenerator.ECCLevel.M);
        Qr = new SvgQRCode(datos).GetGraphic(4);
        Response.Headers.CacheControl = "no-store";
        return Page();
    }
}
