using Sso.Api.Adaptadores;

namespace Sso.Api.Tests;

public class ContadoresTests
{
    [Fact]
    public async Task Las_peticiones_simultaneas_que_estrenan_la_ventana_cuentan_todas()
    {
        using var contadores = new ContadoresLocales();
        for (var i = 0; i < 200; i++)
        {
            var clave = "k" + i;
            using var salida = new Barrier(8);
            var valores = await Task.WhenAll(
                Enumerable
                    .Range(0, 8)
                    .Select(_ =>
                        Task.Factory.StartNew(
                            () =>
                            {
                                salida.SignalAndWait();
                                return contadores.IncrementarAsync(clave, TimeSpan.FromHours(1)).Result;
                            },
                            TaskCreationOptions.LongRunning
                        )
                    )
            );
            Assert.Equal([1, 2, 3, 4, 5, 6, 7, 8], valores.Order());
        }
    }
}
