using System.Security.Claims;
using System.Security.Cryptography;
using Artifact.Sso.MySql.Entities;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;

namespace Sso.Api.Servicios;

/// <summary>Sesión propia del SSO, guardada en una cookie.</summary>
public static class Sesion
{
    public const string Esquema = CookieAuthenticationDefaults.AuthenticationScheme;
    public const string ClaimSello = "sso_sello";

    /// <summary>Huella del sello: puede viajar en el access token, que no va cifrado, sin exponer el sello.</summary>
    public const string ClaimHuella = "sso_sesion";

    public static string Huella(Guid sello) =>
        Convert.ToHexStringLower(SHA256.HashData(sello.ToByteArray()))[..32];

    public static ClaimsPrincipal CrearPrincipal(Usuario usuario) => new(new ClaimsIdentity(
    [
        new(ClaimTypes.NameIdentifier, usuario.Guid.ToString()),
        new(ClaimTypes.Name, usuario.NombreUsuario),
        new(ClaimTypes.Role, usuario.Rol.Nombre),
        new(ClaimSello, usuario.SecurityStamp.ToString())
    ], Esquema));

    public static Task<Usuario?> ObtenerUsuarioAsync(this CuentaService cuentas, ClaimsPrincipal? principal, CancellationToken ct = default) =>
        cuentas.ValidarSesionAsync(principal?.FindFirstValue(ClaimTypes.NameIdentifier), principal?.FindFirstValue(ClaimSello), ct);

    /// <summary>Revalida la cookie en cada petición: bloqueos y cambios de contraseña surten efecto al momento.</summary>
    public static async Task ValidarCookieAsync(CookieValidatePrincipalContext contexto)
    {
        var cuentas = contexto.HttpContext.RequestServices.GetRequiredService<CuentaService>();
        if (await cuentas.ObtenerUsuarioAsync(contexto.Principal, contexto.HttpContext.RequestAborted) is { } usuario)
        {
            contexto.ReplacePrincipal(CrearPrincipal(usuario)); // Refleja el rol actual.
            return;
        }
        contexto.RejectPrincipal();
        await contexto.HttpContext.SignOutAsync(Esquema);
    }
}
