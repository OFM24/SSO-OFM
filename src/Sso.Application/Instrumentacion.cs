using System.Diagnostics;
using System.Diagnostics.Metrics;

namespace Sso.Application;

/// <summary>Trazas y métricas de los casos de uso. Nunca deben incluir contraseñas, códigos ni tokens.</summary>
public static class Instrumentacion
{
    public const string Nombre = "Sso";
    internal static readonly ActivitySource Trazas = new(Nombre);
    private static readonly Meter Metricas = new(Nombre);
    internal static readonly Counter<long> Logins = Metricas.CreateCounter<long>(
        "sso.logins",
        description: "Intentos de acceso por resultado"
    );
    internal static readonly Counter<long> Alertas = Metricas.CreateCounter<long>(
        "sso.alertas",
        description: "Alertas de seguridad por tipo"
    );
}
