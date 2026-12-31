using MySqlConnector;

namespace Sso.Api.Servicios;

public static class ConexionSegura
{
    /// <summary>Exige TLS en las cadenas de MySQL, digan lo que digan. Con una autoridad, comprueba además quién contesta.</summary>
    public static void Endurecer(ConfigurationManager configuracion, string? autoridad)
    {
        var seguras = new Dictionary<string, string?>();
        foreach (var nombre in new[] { "SsoConnection", "SsoMigraciones" })
            if (configuracion.GetConnectionString(nombre) is { Length: > 0 } cadena)
                seguras["ConnectionStrings:" + nombre] = Endurecer(cadena, autoridad);
        configuracion.AddInMemoryCollection(seguras); // El último origen gana.
    }

    public static string Endurecer(string cadena, string? autoridad)
    {
        var c = new MySqlConnectionStringBuilder(cadena)
        {
            AllowLoadLocalInfile = false,
            PersistSecurityInfo = false,
            TlsVersion = "TLS 1.2, TLS 1.3",
        };
        if (!string.IsNullOrEmpty(autoridad))
        {
            if (c.SslMode != MySqlSslMode.VerifyFull)
                c.SslMode = MySqlSslMode.VerifyCA;
            c.SslCa = autoridad;
        }
        else if (c.SslMode < MySqlSslMode.Required)
            c.SslMode = MySqlSslMode.Required;
        return c.ConnectionString;
    }
}
