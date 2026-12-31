using Sso.Application.Puertos;
using Sso.Domain;
using Sso.Domain.Puertos;

namespace Sso.Application;

/// <summary>
/// Single Logout: avisa a cada aplicación con LogoutUri cuando se cierra una sesión en la que participó, sea cual sea el motivo.
/// Varias instancias se reparten los avisos.
/// </summary>
public class CierreEnAplicaciones(
    IAvisoCierreRepository avisos,
    IRegistroAplicaciones aplicaciones,
    INotificadorCierre notificador,
    TimeProvider reloj
)
{
    private const int MaximoIntentos = 6;
    private const int PorVuelta = 50;

    /// <exception cref="DominioException">Pide que se la avise y no hay con qué firmar los avisos.</exception>
    public void Comprobar(ClienteOidc aplicacion)
    {
        if (aplicacion.LogoutUri is not null && !notificador.Disponible)
            throw new DominioException("Para avisar del cierre de sesión hay que definir Sso:Issuer.");
    }

    /// <summary>La aplicación recibe tokens de la sesión: si lo ha pedido, habrá que avisarla cuando se cierre.</summary>
    public Task ApuntarAsync(Guid sesion, ClienteOidc aplicacion, CancellationToken ct = default) =>
        aplicacion.LogoutUri is null ? Task.CompletedTask : avisos.RegistrarParticipanteAsync(sesion, aplicacion.ClientId, ct);

    /// <summary>Un intento de cada aviso al que le toque. Los que fallen quedan para una llamada posterior.</summary>
    public async Task EnviarPendientesAsync(CancellationToken ct = default)
    {
        var envios = new List<(AvisoCierre Aviso, Task<bool> Entregado)>();
        foreach (var aviso in await avisos.PendientesAsync(MaximoIntentos, PorVuelta, reloj.Ahora(), ct))
        {
            if (!await avisos.ReservarAsync(aviso, reloj.Ahora() + Espera(aviso.Intentos), ct))
                continue;
            var destino = (await aplicaciones.ObtenerAsync(aviso.ClienteId, ct))?.LogoutUri;
            // Sin esperar a que contesten: una aplicación caída no retrasa a las demás.
            envios.Add((aviso, destino is null ? Task.FromResult(true) : notificador.NotificarAsync(aviso, destino, ct)));
        }
        foreach (var (aviso, entregado) in envios)
            if (await entregado)
                await avisos.CompletarAsync(aviso, reloj.Ahora(), ct);
    }

    /// <summary>Reintentos a los 30 s, 1, 2, 4 y 8 minutos.</summary>
    private static TimeSpan Espera(int intentos) => TimeSpan.FromSeconds(30) * Math.Pow(2, intentos);
}
