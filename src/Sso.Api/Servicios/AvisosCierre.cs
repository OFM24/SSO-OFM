using Sso.Application;

namespace Sso.Api.Servicios;

/// <summary>Mira cada dos segundos si hay sesiones cerradas de las que avisar: <see cref="CierreEnAplicaciones"/> decide a quién y cuándo.</summary>
public class AvisosCierre(IServiceScopeFactory ambitos, ILogger<AvisosCierre> log) : BackgroundService
{
    private static readonly TimeSpan Espera = TimeSpan.FromSeconds(2);

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        try
        {
            while (true)
            {
                await Task.Delay(Espera, ct);
                try
                {
                    await using var ambito = ambitos.CreateAsyncScope();
                    await ambito.ServiceProvider.GetRequiredService<CierreEnAplicaciones>().EnviarPendientesAsync(ct);
                }
                catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
                {
                    log.LogWarning("No se pudieron leer los avisos de cierre de sesión: {Motivo}", ex.Message);
                    await Task.Delay(TimeSpan.FromSeconds(15), ct);
                }
            }
        }
        catch (OperationCanceledException) { }
    }
}
