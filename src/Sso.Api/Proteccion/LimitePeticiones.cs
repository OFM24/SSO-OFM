using System.Net;
using System.Threading.RateLimiting;
using Microsoft.Extensions.Options;
using Sso.Api.Servicios;

namespace Sso.Api.Proteccion;

/// <summary>
/// Primera barrera de cada petición: límite general por IP, límite estricto para las que llevan credenciales
/// (más estricto aún durante un ataque) y tope de comprobaciones de contraseña simultáneas para no agotar la CPU.
/// </summary>
public sealed class LimitePeticiones : IMiddleware, IDisposable
{
    private static readonly TimeSpan Minuto = TimeSpan.FromMinutes(1);
    private readonly IContadores _contadores;
    private readonly DeteccionAtaques _ataques;
    private readonly SsoOptions _opciones;
    private readonly IPNetwork[] _confianza;
    private readonly ConcurrencyLimiter _simultaneas;

    public LimitePeticiones(IContadores contadores, DeteccionAtaques ataques, IOptions<SsoOptions> opciones)
    {
        (_contadores, _ataques, _opciones) = (contadores, ataques, opciones.Value);
        _confianza = [.. _opciones.IpsConfianza.Select(Redes.Leer)];
        var permitidas = _opciones.CredencialesSimultaneas > 0 ? _opciones.CredencialesSimultaneas : Math.Max(4, Environment.ProcessorCount * 2);
        _simultaneas = new ConcurrencyLimiter(new() { PermitLimit = permitidas, QueueLimit = permitidas * 10 });
    }

    private static bool LlevaCredenciales(HttpRequest peticion) =>
        HttpMethods.IsPost(peticion.Method) && (peticion.Path.StartsWithSegments("/Cuenta") || AuthorizeChallenge.EsChallenge(peticion));

    public async Task InvokeAsync(HttpContext http, RequestDelegate siguiente)
    {
        var credenciales = LlevaCredenciales(http.Request);
        if (!Redes.Contiene(_confianza, http.Connection.RemoteIpAddress))
        {
            var ip = Redes.ClaveLimite(http.Connection.RemoteIpAddress);
            if (await _contadores.IncrementarAsync("general:" + ip, Minuto) > _opciones.PeticionesGeneralesPorMinuto)
            {
                await RechazarAsync(http, StatusCodes.Status429TooManyRequests, "general");
                return;
            }
            if (credenciales)
            {
                var limite = await _ataques.EnCursoAsync() ? Math.Max(1, _opciones.PeticionesPorMinuto / 4) : _opciones.PeticionesPorMinuto;
                if (await _contadores.IncrementarAsync("credenciales:" + ip, Minuto) > limite)
                {
                    await RechazarAsync(http, StatusCodes.Status429TooManyRequests, "credenciales");
                    return;
                }
            }
        }
        if (!credenciales)
        {
            await siguiente(http);
            return;
        }
        using var turno = await _simultaneas.AcquireAsync(1, http.RequestAborted);
        if (turno.IsAcquired) await siguiente(http);
        else await RechazarAsync(http, StatusCodes.Status503ServiceUnavailable, "simultaneas");
    }

    private static Task RechazarAsync(HttpContext http, int estado, string limite)
    {
        Telemetria.Limitadas.Add(1, new KeyValuePair<string, object?>("limite", limite));
        http.Response.StatusCode = estado;
        http.Response.Headers.RetryAfter = estado == StatusCodes.Status429TooManyRequests
            ? (60 - DateTimeOffset.UtcNow.ToUnixTimeSeconds() % 60).ToString() : "5";
        http.Response.Headers.CacheControl = "no-store";
        return http.Request.Path.StartsWithSegments("/connect")
            ? http.Response.WriteAsJsonAsync(new { error = "temporarily_unavailable", error_description = "Too many requests. Try again later." })
            : http.Response.WriteAsync("Demasiadas peticiones. Inténtalo de nuevo más tarde.");
    }

    public void Dispose() => _simultaneas.Dispose();
}

/// <summary>Detecta ataques distribuidos por el total de credenciales erróneas, vengan de las IP que vengan.</summary>
public sealed class DeteccionAtaques(IContadores contadores, IOptions<SsoOptions> opciones)
{
    private static readonly TimeSpan Ventana = TimeSpan.FromMinutes(1);

    public async Task<bool> EnCursoAsync() => await contadores.LeerAsync("fallos", Ventana) >= opciones.Value.UmbralAtaquePorMinuto;

    /// <summary>Devuelve true una vez por hora mientras se supere el umbral: es el momento de avisar.</summary>
    public async Task<bool> RegistrarFalloAsync() =>
        await contadores.IncrementarAsync("fallos", Ventana) >= opciones.Value.UmbralAtaquePorMinuto
        && await contadores.IncrementarAsync("aviso-ataque", TimeSpan.FromHours(1)) == 1;
}
