using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Sso.Api.Servicios;
using Sso.Application;

namespace Sso.Api.Tests;

public class ServiciosDeFondoTests
{
    /// <summary>Una espera agotada llega como cancelación, igual que la parada del SSO, pero nadie ha pedido parar.</summary>
    private static async Task SigueTrasUnaEsperaAgotadaAsync<T>(Func<IServiceScopeFactory, BackgroundService> crear)
        where T : class
    {
        var llamado = new TaskCompletionSource();
        await using var servicios = new ServiceCollection()
            .AddScoped<T>(_ =>
            {
                llamado.TrySetResult();
                throw new TaskCanceledException("Se ha agotado la espera.");
            })
            .BuildServiceProvider();
        using var servicio = crear(servicios.GetRequiredService<IServiceScopeFactory>());
        await servicio.StartAsync(CancellationToken.None);
        await llamado.Task.WaitAsync(TimeSpan.FromSeconds(20));
        await Task.WhenAny(servicio.ExecuteTask!, Task.Delay(500));
        Assert.False(servicio.ExecuteTask!.IsCompleted);

        await servicio.StopAsync(CancellationToken.None);
        Assert.True(servicio.ExecuteTask.IsCompletedSuccessfully); // Cuando sí se pide, para sin error.
    }

    [Fact]
    public Task Los_avisos_de_cierre_siguen_tras_una_espera_agotada() =>
        SigueTrasUnaEsperaAgotadaAsync<CierreEnAplicaciones>(s => new AvisosCierre(s, NullLogger<AvisosCierre>.Instance));

    [Fact]
    public Task La_limpieza_sigue_tras_una_espera_agotada() =>
        SigueTrasUnaEsperaAgotadaAsync<TimeProvider>(s => new LimpiezaTokens(s, NullLogger<LimpiezaTokens>.Instance));
}
