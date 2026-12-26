using Artifact.Sso.MySql.Repositories;
using OpenIddict.Abstractions;

namespace Sso.Api.Servicios;

/// <summary>Borra cada hora los tokens, autorizaciones y sesiones antiguos.</summary>
public class LimpiezaTokens(IServiceScopeFactory ambitos, ILogger<LimpiezaTokens> log) : BackgroundService
{
    /// <summary>Se conservan 14 días, lo que dura un refresh token, para detectar su reutilización.</summary>
    public static readonly TimeSpan Retencion = TimeSpan.FromDays(14);

    /// <summary>Las sesiones terminadas sirven para reconocer dispositivos y redes habituales.</summary>
    public static readonly TimeSpan RetencionSesiones = TimeSpan.FromDays(180);

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        using var reloj = new PeriodicTimer(TimeSpan.FromHours(1));
        try
        {
            do
            {
                try
                {
                    await using var ambito = ambitos.CreateAsyncScope();
                    var borrados = await LimpiarAsync(ambito.ServiceProvider, ct);
                    if (borrados > 0) log.LogInformation("Limpieza: {Borrados} registros borrados.", borrados);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    log.LogError(ex, "Falló la limpieza de tokens; se reintentará en una hora.");
                }
            } while (await reloj.WaitForNextTickAsync(ct));
        }
        catch (OperationCanceledException) { }
    }

    public static async Task<long> LimpiarAsync(IServiceProvider servicios, CancellationToken ct = default)
    {
        var limite = DateTimeOffset.UtcNow - Retencion;
        return await servicios.GetRequiredService<IOpenIddictTokenManager>().PruneAsync(limite, ct)
            + await servicios.GetRequiredService<IOpenIddictAuthorizationManager>().PruneAsync(limite, ct)
            + await servicios.GetRequiredService<ISeguridadRepository>().BorrarSesionesAnterioresAsync(DateTime.UtcNow - RetencionSesiones, ct);
    }
}
