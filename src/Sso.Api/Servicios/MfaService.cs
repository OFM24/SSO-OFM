using System.Security.Cryptography;
using Artifact.Sso.MySql.Entities;
using Artifact.Sso.MySql.Repositories;
using Artifact.Sso.MySql.Security;
using Microsoft.AspNetCore.DataProtection;

namespace Sso.Api.Servicios;

/// <summary>Segundo factor: códigos TOTP y códigos de recuperación de un solo uso.</summary>
public class MfaService(ISeguridadRepository seguridad, IDataProtectionProvider proteccion)
{
    private const int CodigosRecuperacion = 10;

    // El GUID forma parte del propósito: un secreto copiado a otro usuario no se puede descifrar.
    private IDataProtector Protector(Usuario usuario) => proteccion.CreateProtector("Sso.Totp.v1", usuario.Guid.ToString());

    /// <summary>Secreto pendiente de confirmar. Se conserva entre visitas para no invalidar un QR ya escaneado.</summary>
    public async Task<byte[]> ObtenerPendienteAsync(Usuario usuario, CancellationToken ct = default)
    {
        if (usuario.MfaActivo) throw new InvalidOperationException("El usuario ya tiene MFA activo.");
        if (Descifrar(usuario) is { } existente) return existente;
        var secreto = Totp.NuevoSecreto();
        usuario.TotpSecreto = Convert.ToBase64String(Protector(usuario).Protect(secreto));
        await seguridad.GuardarAsync(ct);
        return secreto;
    }

    /// <summary>Activa MFA si el código es correcto y devuelve los códigos de recuperación; si no, null.</summary>
    public async Task<IReadOnlyList<string>?> ActivarAsync(Usuario usuario, string codigo, CancellationToken ct = default)
    {
        if (usuario.MfaActivo || !await ValidarTotpAsync(usuario, Normalizar(codigo), ct)) return null;
        usuario.TotpActivadoEn = DateTime.UtcNow;
        return await RegenerarCodigosAsync(usuario, ct);
    }

    public async Task<IReadOnlyList<string>> RegenerarCodigosAsync(Usuario usuario, CancellationToken ct = default)
    {
        var codigos = Enumerable.Range(0, CodigosRecuperacion).Select(_ => Totp.Base32(RandomNumberGenerator.GetBytes(10))).ToList();
        await seguridad.ReemplazarCodigosAsync(usuario.Guid, codigos.Select(ApiSecretService.Hash), ct);
        await seguridad.GuardarAsync(ct);
        return codigos.Select(c => string.Join('-', c.Chunk(4).Select(p => new string(p)))).ToList();
    }

    public async Task DesactivarAsync(Usuario usuario, CancellationToken ct = default)
    {
        usuario.TotpSecreto = null;
        usuario.TotpActivadoEn = null;
        await seguridad.ReemplazarCodigosAsync(usuario.Guid, [], ct);
        await seguridad.GuardarAsync(ct);
    }

    /// <summary>Acepta un código TOTP o uno de recuperación. Ambos se consumen.</summary>
    public async Task<bool> ValidarAsync(Usuario usuario, string? codigo, CancellationToken ct = default)
    {
        if (!usuario.MfaActivo || codigo is null || codigo.Length > 40) return false;
        codigo = Normalizar(codigo);
        return codigo.Length == 16
            ? await seguridad.ConsumirCodigoRecuperacionAsync(usuario.Guid, ApiSecretService.Hash(codigo), ct)
            : await ValidarTotpAsync(usuario, codigo, ct);
    }

    public Task<int> CodigosDisponiblesAsync(Usuario usuario, CancellationToken ct = default) => seguridad.CodigosDisponiblesAsync(usuario.Guid, ct);

    private async Task<bool> ValidarTotpAsync(Usuario usuario, string codigo, CancellationToken ct) =>
        Descifrar(usuario) is { } secreto && Totp.Validar(secreto, codigo, DateTimeOffset.UtcNow) is { } paso
        && await seguridad.ConsumirPasoTotpAsync(usuario.Guid, paso, ct);

    private byte[]? Descifrar(Usuario usuario)
    {
        if (usuario.TotpSecreto is null) return null;
        try { return Protector(usuario).Unprotect(Convert.FromBase64String(usuario.TotpSecreto)); }
        catch (CryptographicException) { return null; } // Se perdieron las claves: quedan los códigos de recuperación.
    }

    private static string Normalizar(string codigo) => codigo.Replace(" ", "").Replace("-", "").ToUpperInvariant();
}
