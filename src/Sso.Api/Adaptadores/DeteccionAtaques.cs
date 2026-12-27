using Microsoft.Extensions.Options;
using Sso.Application;
using Sso.Application.Puertos;

namespace Sso.Api.Adaptadores;

/// <summary>Detecta ataques distribuidos por el total de credenciales erróneas, vengan de las IP que vengan.</summary>
public sealed class DeteccionAtaques(IContadores contadores, IOptions<OpcionesCuentas> opciones) : IDeteccionAtaques
{
    private static readonly TimeSpan Ventana = TimeSpan.FromMinutes(1);

    public async Task<bool> EnCursoAsync() => await contadores.LeerAsync("fallos", Ventana) >= opciones.Value.UmbralAtaquePorMinuto;

    /// <summary>Devuelve true una vez por hora mientras se supere el umbral.</summary>
    public async Task<bool> RegistrarFalloAsync() =>
        await contadores.IncrementarAsync("fallos", Ventana) >= opciones.Value.UmbralAtaquePorMinuto
        && await contadores.IncrementarAsync("aviso-ataque", TimeSpan.FromHours(1)) == 1;
}
