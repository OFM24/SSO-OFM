using System.Diagnostics;
using System.Diagnostics.Metrics;
using OpenTelemetry;
using OpenTelemetry.Logs;
using OpenTelemetry.Metrics;
using OpenTelemetry.Resources;
using OpenTelemetry.Trace;

namespace Sso.Api.Servicios;

/// <summary>Trazas, métricas y logs con OpenTelemetry. Nunca deben incluir contraseñas, códigos ni tokens.</summary>
public static class Telemetria
{
    public const string Nombre = "Sso";
    public static readonly ActivitySource Trazas = new(Nombre);
    private static readonly Meter Metricas = new(Nombre);
    public static readonly Counter<long> Logins = Metricas.CreateCounter<long>("sso.logins", description: "Intentos de acceso por resultado");
    public static readonly Counter<long> Limitadas = Metricas.CreateCounter<long>("sso.peticiones_limitadas", description: "Peticiones rechazadas por límite");
    public static readonly Counter<long> Alertas = Metricas.CreateCounter<long>("sso.alertas", description: "Alertas de seguridad por tipo");

    public static void AddTelemetria(this WebApplicationBuilder builder)
    {
        // Cada línea de log lleva TraceId y SpanId para unirla con su traza.
        if (!builder.Environment.IsDevelopment()) builder.Logging.AddJsonConsole(o => o.IncludeScopes = true);

        var otel = builder.Services.AddOpenTelemetry()
            .ConfigureResource(r => r.AddService("sso", serviceInstanceId: Environment.MachineName + "-" + Environment.ProcessId))
            .WithTracing(t => t
                .AddSource(Nombre, "MySqlConnector")
                .AddAspNetCoreInstrumentation(o => o.Filter = http => !http.Request.Path.StartsWithSegments("/health"))
                // La URL de esta consulta contiene parte del hash de una contraseña.
                .AddHttpClientInstrumentation(o => o.FilterHttpRequestMessage = p => p.RequestUri?.Host != PasswordsFiltradas.Servidor))
            .WithMetrics(m => m
                .AddMeter(Nombre, "MySqlConnector")
                .AddAspNetCoreInstrumentation().AddHttpClientInstrumentation().AddRuntimeInstrumentation())
            .WithLogging(null, o =>
            {
                o.IncludeScopes = true;
                o.IncludeFormattedMessage = true;
            });
        // El destino se elige con las variables estándar OTEL_EXPORTER_OTLP_*.
        if (!string.IsNullOrEmpty(builder.Configuration["OTEL_EXPORTER_OTLP_ENDPOINT"])) otel.UseOtlpExporter();
    }
}
