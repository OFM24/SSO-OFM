using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using OpenIddict.Server;
using Sso.Application.Puertos;
using Sso.Domain;
using Sso.Domain.Puertos;

namespace Sso.Api.Servicios;

/// <summary>
/// Single Logout: avisa a cada aplicación con LogoutUri cuando se cierra una sesión en la que participó, sea cual sea el motivo
/// (OpenID Connect Back-Channel Logout 1.0). Varias instancias se reparten los avisos.
/// </summary>
public class AvisosCierre(IServiceScopeFactory ambitos, IHttpClientFactory http, IOptionsMonitor<OpenIddictServerOptions> servidor, ILogger<AvisosCierre> log) : BackgroundService
{
    public const string Cliente = "avisos-cierre";
    private const int MaximoIntentos = 6;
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
                    await EnviarPendientesAsync(ct);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    log.LogWarning("No se pudieron leer los avisos de cierre de sesión: {Motivo}", ex.Message);
                    await Task.Delay(TimeSpan.FromSeconds(15), ct);
                }
            }
        }
        catch (OperationCanceledException) { }
    }

    private async Task EnviarPendientesAsync(CancellationToken ct)
    {
        await using var ambito = ambitos.CreateAsyncScope();
        var avisos = ambito.ServiceProvider.GetRequiredService<IAvisoCierreRepository>();
        var aplicaciones = ambito.ServiceProvider.GetRequiredService<IRegistroAplicaciones>();
        var envios = new List<(AvisoCierre Aviso, Task<bool> Entregado)>();
        foreach (var aviso in await avisos.PendientesAsync(MaximoIntentos, 50, DateTime.UtcNow, ct))
        {
            // Reintentos a los 30 s, 1, 2, 4 y 8 minutos.
            if (!await avisos.ReservarAsync(aviso, DateTime.UtcNow + TimeSpan.FromSeconds(30) * Math.Pow(2, aviso.Intentos), ct)) continue;
            var destino = (await aplicaciones.ObtenerAsync(aviso.ClienteId, ct))?.LogoutUri;
            envios.Add((aviso, destino is null ? Task.FromResult(true) : EnviarAsync(aviso, destino, ct)));
        }
        foreach (var (aviso, entregado) in envios)
            if (await entregado) await avisos.CompletarAsync(aviso, DateTime.UtcNow, ct);
    }

    private async Task<bool> EnviarAsync(AvisoCierre aviso, string destino, CancellationToken ct)
    {
        try
        {
            using var peticion = new HttpRequestMessage(HttpMethod.Post, destino)
            {
                Content = new FormUrlEncodedContent([new("logout_token", CrearToken(aviso))])
            };
            using var respuesta = await http.CreateClient(Cliente).SendAsync(peticion, HttpCompletionOption.ResponseHeadersRead, ct);
            if (respuesta.IsSuccessStatusCode) return true;
            log.LogWarning("{Cliente} respondió {Estado} al aviso de cierre de sesión (intento {Intento})", aviso.ClienteId, (int)respuesta.StatusCode, aviso.Intentos + 1);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException && !ct.IsCancellationRequested)
        {
            log.LogWarning("{Cliente} no responde al aviso de cierre de sesión (intento {Intento}): {Motivo}", aviso.ClienteId, aviso.Intentos + 1, ex.Message);
        }
        return false;
    }

    private string CrearToken(AvisoCierre aviso)
    {
        var opciones = servidor.CurrentValue;
        var ahora = DateTime.UtcNow;
        return new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            TokenType = "logout+jwt",
            Issuer = opciones.Issuer!.AbsoluteUri, // Lo exige Inicializador.
            Audience = aviso.ClienteId,
            IssuedAt = ahora,
            NotBefore = ahora,
            Expires = ahora.AddMinutes(2),
            SigningCredentials = opciones.SigningCredentials.First(c => c.Key is AsymmetricSecurityKey),
            Claims = new Dictionary<string, object>
            {
                ["sub"] = aviso.UsuarioGuid.ToString(),
                ["sid"] = aviso.SesionGuid.ToString(),
                ["jti"] = Guid.NewGuid().ToString(),
                ["events"] = new Dictionary<string, object> { ["http://schemas.openid.net/event/backchannel-logout"] = new Dictionary<string, object>() }
            }
        });
    }
}
