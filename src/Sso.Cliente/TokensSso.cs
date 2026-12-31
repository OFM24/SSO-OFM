using System.Text.Json;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Sso.Cliente;

/// <summary>Comprueba lo que firma el SSO: el token de identidad y el aviso de cierre.</summary>
internal static class TokensSso
{
    private const string EventoCierre = "http://schemas.openid.net/event/backchannel-logout",
        TipoCierre = "logout+jwt";

    /// <summary>Solo firma asimétrica y conocida: ni «none» ni una clave compartida usada como si fuera pública.</summary>
    public static readonly string[] Algoritmos =
    [
        SecurityAlgorithms.RsaSha256,
        SecurityAlgorithms.RsaSsaPssSha256,
        SecurityAlgorithms.EcdsaSha256,
    ];
    public static readonly TimeSpan Margen = TimeSpan.FromSeconds(30);

    public static async Task<TokenValidationResult> ValidarAsync(string token, OpenIdConnectOptions sso, CancellationToken ct)
    {
        var resultado = await ValidarConLasClavesDeAhoraAsync(token, sso, ct);
        if (resultado.IsValid || resultado.Exception is not SecurityTokenSignatureKeyNotFoundException)
            return resultado;
        sso.ConfigurationManager!.RequestRefresh(); // El SSO puede haber cambiado de clave.
        return await ValidarConLasClavesDeAhoraAsync(token, sso, ct);
    }

    /// <returns>Null si no es un aviso de cierre válido para esta aplicación.</returns>
    public static async Task<CierreSso?> LeerCierreAsync(string token, OpenIdConnectOptions sso, CancellationToken ct)
    {
        var resultado = await ValidarAsync(token, sso, ct);
        if (!resultado.IsValid || resultado.SecurityToken is not JsonWebToken jwt || !EsCierre(jwt))
            return null;
        var sesion = jwt.TryGetPayloadValue<string>("sid", out var sid) ? sid : null;
        Guid? usuario = Guid.TryParse(jwt.Subject, out var id) ? id : null;
        return sesion is null && usuario is null ? null : new(sesion, usuario);
    }

    /// <summary>Lleva la misma firma que un token de identidad: lo distinguen el tipo, el evento y no tener nonce.</summary>
    private static bool EsCierre(JsonWebToken jwt) =>
        string.Equals(jwt.Typ, TipoCierre, StringComparison.OrdinalIgnoreCase)
        && !jwt.TryGetPayloadValue<string>("nonce", out _)
        && jwt.TryGetPayloadValue<JsonElement>("events", out var eventos)
        && eventos.ValueKind == JsonValueKind.Object
        && eventos.TryGetProperty(EventoCierre, out _);

    private static async Task<TokenValidationResult> ValidarConLasClavesDeAhoraAsync(
        string token,
        OpenIdConnectOptions sso,
        CancellationToken ct
    )
    {
        var configuracion = await sso.ConfigurationManager!.GetConfigurationAsync(ct);
        return await new JsonWebTokenHandler().ValidateTokenAsync(
            token,
            new TokenValidationParameters
            {
                ValidIssuer = configuracion.Issuer,
                ValidAudience = sso.ClientId,
                IssuerSigningKeys = configuracion.SigningKeys,
                ValidAlgorithms = Algoritmos,
                ClockSkew = Margen,
                RequireSignedTokens = true,
                RequireExpirationTime = true,
            }
        );
    }
}
