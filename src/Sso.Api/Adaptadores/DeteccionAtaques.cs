using Microsoft.Extensions.Options;
using Sso.Application;
using Sso.Application.Puertos;

namespace Sso.Api.Adaptadores;

/// <summary>Detecta ataques distribuidos por el total de credenciales erróneas, vengan de las IP que vengan.</summary>
public sealed class DeteccionAtaques(IContadores contadores, IOptions<OpcionesCuentas> opciones) : IDeteccionAtaques
{
    private static readonly TimeSpan Ventana = TimeSpan.FromMinutes(1),
        Dia = TimeSpan.FromDays(1);

    public async Task<bool> EnCursoAsync() => await contadores.LeerAsync("fallos", Ventana) >= opciones.Value.UmbralAtaquePorMinuto;

    public async Task<int> BloqueosRecientesAsync(Guid usuario) =>
        (int)Math.Min(1000, await contadores.LeerAsync("bloqueos:" + usuario, Dia));

    public Task RegistrarBloqueoAsync(Guid usuario) => contadores.IncrementarAsync("bloqueos:" + usuario, Dia);

    /// <summary>Devuelve true una vez por hora mientras se supere el umbral.</summary>
    public async Task<bool> RegistrarFalloAsync() =>
        await contadores.IncrementarAsync("fallos", Ventana) >= opciones.Value.UmbralAtaquePorMinuto
        && await contadores.IncrementarAsync("aviso-ataque", TimeSpan.FromHours(1)) == 1;
}
