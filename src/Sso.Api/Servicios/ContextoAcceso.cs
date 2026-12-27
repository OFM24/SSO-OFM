using Artifact.Sso.MySql.Entities;
using Sso.Api.Proteccion;

namespace Sso.Api.Servicios;

/// <summary>Desde dónde se accede.</summary>
public record ContextoAcceso(TipoSesion Tipo, string? Cliente, string? Ip, string? Red, string? UserAgent, Guid? DispositivoId)
{
    private const string Cookie = "__Host-sso-dispositivo";

    public static ContextoAcceso Aplicacion(HttpContext http, string cliente) => Crear(http, TipoSesion.Aplicacion, cliente, null);

    /// <summary>Acceso por navegador. Le asigna un identificador aleatorio si aún no lo tiene.</summary>
    public static ContextoAcceso Web(HttpContext http)
    {
        if (!Guid.TryParse(http.Request.Cookies[Cookie], out var dispositivo)) dispositivo = Guid.NewGuid();
        http.Response.Cookies.Append(Cookie, dispositivo.ToString(), new CookieOptions
        {
            HttpOnly = true, Secure = true, SameSite = SameSiteMode.Lax, Path = "/", MaxAge = TimeSpan.FromDays(365), IsEssential = true
        });
        return Crear(http, TipoSesion.Web, null, dispositivo);
    }

    private static ContextoAcceso Crear(HttpContext http, TipoSesion tipo, string? cliente, Guid? dispositivo)
    {
        var agente = http.Request.Headers.UserAgent.ToString();
        var ip = http.Connection.RemoteIpAddress;
        return new(tipo, cliente, Redes.Texto(ip), Redes.Habitual(ip), agente.Length > 255 ? agente[..255] : agente, dispositivo);
    }

    public static string DescribirDispositivo(string? agente)
    {
        if (string.IsNullOrEmpty(agente)) return "Dispositivo desconocido";
        string? Primero(params (string Marca, string Nombre)[] opciones) => opciones.FirstOrDefault(o => agente.Contains(o.Marca, StringComparison.OrdinalIgnoreCase)).Nombre;
        var navegador = Primero(("Edg", "Edge"), ("OPR", "Opera"), ("Firefox", "Firefox"), ("Chrome", "Chrome"), ("Safari", "Safari")) ?? "Aplicación";
        var sistema = Primero(("Android", "Android"), ("iPhone", "iPhone"), ("iPad", "iPad"), ("Windows", "Windows"), ("Mac OS", "macOS"), ("Linux", "Linux"));
        return sistema is null ? navegador : $"{navegador} en {sistema}";
    }
}
