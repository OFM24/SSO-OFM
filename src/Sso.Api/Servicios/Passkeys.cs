using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Fido2NetLib;
using Fido2NetLib.Objects;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Options;
using Sso.Api.Adaptadores;
using Sso.Application;
using Sso.Domain;

namespace Sso.Api.Servicios;

/// <summary>Protocolo WebAuthn: genera los retos y comprueba las respuestas del navegador. Exige siempre PIN o biometría.</summary>
public class Passkeys(
    IHttpContextAccessor acceso,
    IDataProtectionProvider proteccion,
    IContadores contadores,
    GestionPasskeys gestion,
    IniciarSesion login,
    IOptions<SsoOptions> opciones,
    ILogger<Passkeys> log
)
{
    private const string Cookie = "__Host-sso-passkey";
    private const string NoValida = "No se ha podido comprobar la passkey. Inténtalo de nuevo.";
    private static readonly TimeSpan Vigencia = TimeSpan.FromMinutes(5);
    private HttpContext Http => acceso.HttpContext!;

    /// <summary>Opciones para navigator.credentials.create. Llamar solo tras confirmar la identidad del usuario.</summary>
    public async Task<string> IniciarAltaAsync(Usuario usuario, CancellationToken ct)
    {
        var existentes = await gestion.ListarAsync(usuario.Guid, ct);
        var reto = Crear()
            .RequestNewCredential(
                new RequestNewCredentialParams
                {
                    User = new Fido2User
                    {
                        Id = usuario.Guid.ToByteArray(),
                        Name = usuario.NombreUsuario.Valor,
                        DisplayName = usuario.NombreUsuario.Valor,
                    },
                    ExcludeCredentials = [.. existentes.Select(p => new PublicKeyCredentialDescriptor(p.CredencialId))],
                    AuthenticatorSelection = new AuthenticatorSelection
                    {
                        ResidentKey = ResidentKeyRequirement.Required,
                        UserVerification = UserVerificationRequirement.Required,
                    },
                    AttestationPreference = AttestationConveyancePreference.None,
                }
            )
            .ToJson();
        GuardarReto("alta:" + usuario.Guid, reto);
        return reto;
    }

    /// <summary>Devuelve un error, o null si se guardó.</summary>
    public async Task<string?> CompletarAltaAsync(Usuario usuario, string nombre, string? respuesta, CancellationToken ct)
    {
        try
        {
            if (await ConsumirRetoAsync("alta:" + usuario.Guid) is not { } reto)
                return NoValida;
            var credencial = await Crear()
                .MakeNewCredentialAsync(
                    new MakeNewCredentialParams
                    {
                        AttestationResponse = JsonSerializer.Deserialize<AuthenticatorAttestationRawResponse>(respuesta ?? "null")!,
                        OriginalOptions = CredentialCreateOptions.FromJson(reto),
                        IsCredentialIdUniqueToUserCallback = async (p, c) => await gestion.BuscarAsync(p.CredentialId, c) is null,
                    },
                    ct
                );
            return await gestion.AgregarAsync(
                usuario,
                nombre,
                credencial.Id,
                credencial.PublicKey,
                credencial.SignCount,
                ContextoHttp.Web(Http),
                ct
            );
        }
        catch (Exception ex) when (EsRespuestaInvalida(ex))
        {
            log.LogWarning("Passkey no válida al registrarla: {Motivo}", ex.Message);
            return NoValida;
        }
    }

    /// <summary>Opciones para navigator.credentials.get. No piden usuario: lo elige el navegador.</summary>
    public string IniciarAcceso()
    {
        var reto = Crear()
            .GetAssertionOptions(new GetAssertionOptionsParams { UserVerification = UserVerificationRequirement.Required })
            .ToJson();
        GuardarReto("acceso", reto);
        return reto;
    }

    /// <summary>Abre la sesión. Devuelve un error, o null.</summary>
    public async Task<string?> CompletarAccesoAsync(string? respuesta, CancellationToken ct)
    {
        ResultadoLogin resultado;
        try
        {
            if (await ConsumirRetoAsync("acceso") is not { } reto)
                return NoValida;
            var firma = JsonSerializer.Deserialize<AuthenticatorAssertionRawResponse>(respuesta ?? "null")!;
            if (await gestion.BuscarAsync(firma.RawId, ct) is not { } passkey)
                return NoValida;
            var comprobada = await Crear()
                .MakeAssertionAsync(
                    new MakeAssertionParams
                    {
                        AssertionResponse = firma,
                        OriginalOptions = AssertionOptions.FromJson(reto),
                        StoredPublicKey = passkey.ClavePublica,
                        StoredSignatureCounter = (uint)passkey.Contador,
                        IsUserHandleOwnerOfCredentialIdCallback = (p, _) =>
                            Task.FromResult(p.UserHandle.AsSpan().SequenceEqual(passkey.UsuarioGuid.ToByteArray())),
                    },
                    ct
                );
            resultado = await login.ConPasskeyAsync(passkey, comprobada.SignCount, ContextoHttp.Web(Http), ct);
        }
        catch (Exception ex) when (EsRespuestaInvalida(ex))
        {
            log.LogWarning("Passkey no válida al entrar: {Motivo}", ex.Message);
            return NoValida;
        }
        if (resultado.Sesion is null)
            return Mensajes.De(resultado.Estado);
        await Http.IniciarAsync(resultado.Usuario!, resultado.Sesion);
        return null;
    }

    private static bool EsRespuestaInvalida(Exception ex) =>
        ex is Fido2VerificationException or JsonException or NullReferenceException or ArgumentException;

    private Fido2 Crear()
    {
        var origen = opciones.Value.Issuer ?? new Uri($"{Http.Request.Scheme}://{Http.Request.Host}");
        return new Fido2(
            new Fido2Configuration
            {
                RPID = origen.Host,
                RPName = "SSO",
                Origins = new HashSet<string> { origen.GetLeftPart(UriPartial.Authority) },
            }
        );
    }

    // El reto va cifrado en una cookie, así sirve cualquier instancia.
    private ITimeLimitedDataProtector Protector(string uso) =>
        proteccion.CreateProtector("Sso.Passkey.v1", uso).ToTimeLimitedDataProtector();

    private void GuardarReto(string uso, string reto) =>
        Http.Response.Cookies.Append(
            Cookie,
            Protector(uso).Protect(reto, Vigencia),
            new CookieOptions
            {
                HttpOnly = true,
                Secure = true,
                SameSite = SameSiteMode.Strict,
                Path = "/",
                MaxAge = Vigencia,
                IsEssential = true,
            }
        );

    /// <summary>Cada reto sirve una sola vez.</summary>
    private async Task<string?> ConsumirRetoAsync(string uso)
    {
        if (Http.Request.Cookies[Cookie] is not { } cifrado)
            return null;
        Http.Response.Cookies.Delete(Cookie, new CookieOptions { Secure = true, Path = "/" });
        try
        {
            var reto = Protector(uso).Unprotect(cifrado);
            var huella = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(reto)));
            return await contadores.IncrementarAsync("passkey:" + huella, TimeSpan.FromHours(1)) == 1 ? reto : null;
        }
        catch (CryptographicException)
        {
            return null;
        }
    }
}
