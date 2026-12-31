using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Sso.Application;
using Sso.Domain;

namespace Sso.Api.Servicios;

/// <summary>Sesión propia del SSO, guardada en una cookie y registrada en la base de datos.</summary>
public static class Sesion
{
    public const string Esquema = CookieAuthenticationDefaults.AuthenticationScheme;

    /// <summary>Cookie de pocos minutos: la contraseña es correcta, pero falta el segundo factor. No da acceso a nada.</summary>
    public const string EsquemaPendiente = "sso-mfa";
    public const string ClaimSello = "sso_sello";

    /// <summary>Huella del sello: puede viajar en el access token, que no va cifrado, sin exponer el sello.</summary>
    public const string ClaimHuella = "sso_sesion";
    public const string ClaimSesion = "sid";
    public const string ClaimMfa = "sso_mfa";

    public static ClaimsPrincipal CrearPrincipal(Usuario usuario, SesionUsuario sesion)
    {
        var identidad = new ClaimsIdentity(
            [
                new(ClaimTypes.NameIdentifier, usuario.Guid.ToString()),
                new(ClaimTypes.Name, usuario.NombreUsuario.Valor),
                new(ClaimTypes.Role, usuario.Rol.Codigo.ToString()),
                new(ClaimSello, usuario.SecurityStamp.ToString()),
                new(ClaimSesion, sesion.Guid.ToString()),
            ],
            Esquema
        );
        if (sesion.Mfa)
            identidad.AddClaim(new(ClaimMfa, "1"));
        return new ClaimsPrincipal(identidad);
    }

    /// <summary>GUID de quien tiene la sesión abierta. Solo para lo que la exige.</summary>
    public static Guid UsuarioGuid(this ClaimsPrincipal principal) => Guid.Parse(principal.FindFirstValue(ClaimTypes.NameIdentifier)!);

    public static async Task IniciarAsync(this HttpContext http, Usuario usuario, SesionUsuario sesion)
    {
        await http.SignOutAsync(EsquemaPendiente);
        await http.SignInAsync(Esquema, CrearPrincipal(usuario, sesion));
    }

    public static Task IniciarPendienteAsync(this HttpContext http, Usuario usuario) =>
        http.SignInAsync(
            EsquemaPendiente,
            new ClaimsPrincipal(
                new ClaimsIdentity(
                    [new(ClaimTypes.NameIdentifier, usuario.Guid.ToString()), new(ClaimSello, usuario.SecurityStamp.ToString())],
                    EsquemaPendiente
                )
            )
        );

    /// <summary>Usuario que ya acertó la contraseña y está en el segundo paso.</summary>
    public static async Task<Usuario?> ObtenerPendienteAsync(this HttpContext http)
    {
        var principal = (await http.AuthenticateAsync(EsquemaPendiente)).Principal;
        return await http
            .RequestServices.GetRequiredService<Sesiones>()
            .ObtenerPendienteAsync(
                principal?.FindFirstValue(ClaimTypes.NameIdentifier),
                principal?.FindFirstValue(ClaimSello),
                http.RequestAborted
            );
    }

    public static Task<SesionValida?> ObtenerSesionAsync(
        this Sesiones sesiones,
        ClaimsPrincipal? principal,
        CancellationToken ct = default
    ) =>
        sesiones.ValidarAsync(
            principal?.FindFirstValue(ClaimTypes.NameIdentifier),
            principal?.FindFirstValue(ClaimSello),
            principal?.FindFirstValue(ClaimSesion),
            SesionUsuario.VigenciaWeb,
            ct
        );

    /// <summary>Cierra la sesión actual y, con ella, los tokens que se emitieron a partir de ella.</summary>
    public static async Task CerrarAsync(this HttpContext http)
    {
        var principal = (await http.AuthenticateAsync(Esquema)).Principal;
        if (
            Guid.TryParse(principal?.FindFirstValue(ClaimSesion), out var sesion)
            && Guid.TryParse(principal.FindFirstValue(ClaimTypes.NameIdentifier), out var usuario)
        )
            await http
                .RequestServices.GetRequiredService<Sesiones>()
                .CerrarAsync(sesion, usuario, ContextoHttp.Web(http), http.RequestAborted);
        await http.SignOutAsync(Esquema);
    }

    /// <summary>Revalida la cookie en cada petición: bloqueos, cierres y cambios de contraseña surten efecto al momento.</summary>
    public static async Task ValidarCookieAsync(CookieValidatePrincipalContext contexto)
    {
        var sesiones = contexto.HttpContext.RequestServices.GetRequiredService<Sesiones>();
        if (await sesiones.ObtenerSesionAsync(contexto.Principal, contexto.HttpContext.RequestAborted) is { } valida)
        {
            contexto.ReplacePrincipal(CrearPrincipal(valida.Usuario, valida.Sesion)); // Refleja el rol actual.
            return;
        }
        contexto.RejectPrincipal();
        await contexto.HttpContext.SignOutAsync(Esquema);
    }
}
