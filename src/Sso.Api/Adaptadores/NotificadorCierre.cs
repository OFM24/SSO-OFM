using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using OpenIddict.Server;
using Sso.Application.Puertos;
using Sso.Domain;

namespace Sso.Api.Adaptadores;

/// <summary>Envía un logout_token firmado (OpenID Connect Back-Channel Logout 1.0).</summary>
public class NotificadorCierre(
    IHttpClientFactory http,
    IOptionsMonitor<OpenIddictServerOptions> servidor,
    IOptions<SsoOptions> opciones,
    TimeProvider reloj,
    ILogger<NotificadorCierre> log
) : INotificadorCierre
{
    public const string Cliente = "avisos-cierre";

    public bool Disponible => opciones.Value.Issuer is not null;

    public async Task<bool> NotificarAsync(AvisoCierre aviso, string destino, CancellationToken ct = default)
    {
        try
        {
            using var peticion = new HttpRequestMessage(HttpMethod.Post, destino)
            {
                Content = new FormUrlEncodedContent([new("logout_token", CrearToken(aviso))]),
            };
            using var respuesta = await http.CreateClient(Cliente).SendAsync(peticion, HttpCompletionOption.ResponseHeadersRead, ct);
            if (respuesta.IsSuccessStatusCode)
                return true;
            log.LogWarning(
                "{Cliente} respondió {Estado} al aviso de cierre de sesión (intento {Intento})",
                aviso.ClienteId,
                (int)respuesta.StatusCode,
                aviso.Intentos + 1
            );
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException && !ct.IsCancellationRequested)
        {
            log.LogWarning(
                "{Cliente} no responde al aviso de cierre de sesión (intento {Intento}): {Motivo}",
                aviso.ClienteId,
                aviso.Intentos + 1,
                ex.Message
            );
        }
        return false;
    }

    private string CrearToken(AvisoCierre aviso)
    {
        var ahora = reloj.GetUtcNow().UtcDateTime;
        return new JsonWebTokenHandler().CreateToken(
            new SecurityTokenDescriptor
            {
                TokenType = "logout+jwt",
                Issuer = opciones.Value.Issuer!.AbsoluteUri,
                Audience = aviso.ClienteId,
                IssuedAt = ahora,
                NotBefore = ahora,
                Expires = ahora.AddMinutes(2),
                SigningCredentials = servidor.CurrentValue.SigningCredentials.First(c => c.Key is AsymmetricSecurityKey),
                Claims = new Dictionary<string, object>
                {
                    ["sub"] = aviso.UsuarioGuid.ToString(),
                    ["sid"] = aviso.SesionGuid.ToString(),
                    ["jti"] = Guid.NewGuid().ToString(),
                    ["events"] = new Dictionary<string, object>
                    {
                        ["http://schemas.openid.net/event/backchannel-logout"] = new Dictionary<string, object>(),
                    },
                },
            }
        );
    }
}
