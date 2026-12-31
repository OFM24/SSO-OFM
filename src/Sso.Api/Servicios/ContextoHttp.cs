using Sso.Api.Proteccion;
using Sso.Application;
using Sso.Domain;

namespace Sso.Api.Servicios;

/// <summary>Obtiene de la petición desde dónde se accede.</summary>
public static class ContextoHttp
{
    private const string Cookie = "__Host-sso-dispositivo";

    public static ContextoAcceso Aplicacion(HttpContext http, string cliente) => Crear(http, TipoSesion.Aplicacion, cliente, null);

    /// <summary>Acceso por navegador. Le asigna un identificador aleatorio si aún no lo tiene.</summary>
    public static ContextoAcceso Web(HttpContext http)
    {
        if (!Guid.TryParse(http.Request.Cookies[Cookie], out var dispositivo))
            dispositivo = Guid.NewGuid();
        http.Response.Cookies.Append(
            Cookie,
            dispositivo.ToString(),
            new CookieOptions
            {
                HttpOnly = true,
                Secure = true,
                SameSite = SameSiteMode.Lax,
                Path = "/",
                MaxAge = TimeSpan.FromDays(365),
                IsEssential = true,
            }
        );
        return Crear(http, TipoSesion.Web, null, dispositivo);
    }

    /// <summary>El administrador que hace la petición, con su sesión abierta.</summary>
    public static Actor Actor(HttpContext http) => new(http.User.UsuarioGuid(), Web(http));

    private static ContextoAcceso Crear(HttpContext http, TipoSesion tipo, string? cliente, Guid? dispositivo)
    {
        var agente = http.Request.Headers.UserAgent.ToString();
        var ip = http.Connection.RemoteIpAddress;
        return new(tipo, cliente, Redes.Texto(ip), Redes.Habitual(ip), agente.Length > 255 ? agente[..255] : agente, dispositivo);
    }
}
