using System.Net;
using System.Net.Sockets;

namespace Sso.Api.Proteccion;

public static class Redes
{
    private static IPAddress Normalizar(IPAddress ip) => ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip;

    public static string? Texto(IPAddress? ip) => ip is null ? null : Normalizar(ip).ToString();

    /// <summary>Red habitual de un usuario: /24 en IPv4 y /48 en IPv6.</summary>
    public static string? Habitual(IPAddress? ip) => ip is null ? null : Prefijo(Normalizar(ip), 24, 48);

    /// <summary>Clave para limitar. En IPv6 se usa el /64: un solo equipo dispone de todas esas direcciones.</summary>
    public static string ClaveLimite(IPAddress? ip) => ip is null ? "desconocida" : Prefijo(Normalizar(ip), 32, 64);

    public static bool Contiene(IEnumerable<IPNetwork> redes, IPAddress? ip) =>
        ip is not null && redes.Any(r => r.Contains(Normalizar(ip)));

    /// <summary>Admite direcciones sueltas ("10.0.0.5") y redes ("10.0.0.0/8").</summary>
    public static IPNetwork Leer(string texto)
    {
        if (texto.Contains('/'))
            return IPNetwork.Parse(texto);
        var ip = IPAddress.Parse(texto);
        return new IPNetwork(ip, ip.AddressFamily == AddressFamily.InterNetwork ? 32 : 128);
    }

    private static string Prefijo(IPAddress ip, int bitsV4, int bitsV6)
    {
        var bits = ip.AddressFamily == AddressFamily.InterNetwork ? bitsV4 : bitsV6;
        var bytes = ip.GetAddressBytes();
        Array.Clear(bytes, bits / 8, bytes.Length - bits / 8); // Los prefijos usados son múltiplos de 8.
        return $"{new IPAddress(bytes)}/{bits}";
    }
}
