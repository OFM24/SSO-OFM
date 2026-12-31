using System.Security.Cryptography;
using Sso.Application.Puertos;
using Sso.Domain;
using Sso.Domain.Puertos;

namespace Sso.Application;

/// <summary>Códigos TOTP y códigos de recuperación de un solo uso. No comprueba la identidad: eso lo hace el caso de uso.</summary>
public class SegundoFactor(ISeguridadRepository seguridad, ICifradorSecretos cifrador, TimeProvider reloj)
{
    private const int CodigosRecuperacion = 10;

    /// <summary>Secreto pendiente de confirmar. Se conserva entre visitas para no invalidar un QR ya escaneado.</summary>
    internal async Task<byte[]> ObtenerPendienteAsync(Usuario usuario, CancellationToken ct)
    {
        if (usuario.MfaActivo)
            throw new InvalidOperationException("El usuario ya tiene MFA activo.");
        if (Descifrar(usuario) is { } existente)
            return existente;
        var secreto = Totp.NuevoSecreto();
        usuario.PrepararMfa(cifrador.Cifrar(secreto, usuario.Guid));
        await seguridad.GuardarAsync(ct);
        return secreto;
    }

    /// <summary>Activa MFA si el código es correcto y devuelve los códigos de recuperación; si no, null.</summary>
    internal async Task<IReadOnlyList<string>?> ActivarAsync(Usuario usuario, string codigo, CancellationToken ct)
    {
        if (usuario.MfaActivo || !await ValidarTotpAsync(usuario, Normalizar(codigo), ct))
            return null;
        usuario.ActivarMfa(reloj.Ahora());
        return await RegenerarCodigosAsync(usuario, ct);
    }

    internal async Task<IReadOnlyList<string>> RegenerarCodigosAsync(Usuario usuario, CancellationToken ct)
    {
        var codigos = Enumerable.Range(0, CodigosRecuperacion).Select(_ => Totp.Base32(RandomNumberGenerator.GetBytes(10))).ToList();
        await seguridad.ReemplazarCodigosAsync(usuario.Guid, codigos.Select(Secretos.Hash), ct);
        await seguridad.GuardarAsync(ct);
        return codigos.Select(c => string.Join('-', c.Chunk(4).Select(p => new string(p)))).ToList();
    }

    internal async Task DesactivarAsync(Usuario usuario, CancellationToken ct)
    {
        usuario.DesactivarMfa();
        await seguridad.ReemplazarCodigosAsync(usuario.Guid, [], ct);
        await seguridad.GuardarAsync(ct);
    }

    /// <summary>Acepta un código TOTP o uno de recuperación. Ambos se consumen.</summary>
    internal async Task<bool> ValidarAsync(Usuario usuario, string? codigo, CancellationToken ct)
    {
        if (!usuario.MfaActivo || codigo is null || codigo.Length > 40)
            return false;
        codigo = Normalizar(codigo);
        return codigo.Length == 16
            ? await seguridad.ConsumirCodigoRecuperacionAsync(usuario.Guid, Secretos.Hash(codigo), reloj.Ahora(), ct)
            : await ValidarTotpAsync(usuario, codigo, ct);
    }

    private async Task<bool> ValidarTotpAsync(Usuario usuario, string codigo, CancellationToken ct) =>
        Descifrar(usuario) is { } secreto
        && Totp.Validar(secreto, codigo, reloj.GetUtcNow()) is { } paso
        && await seguridad.ConsumirPasoTotpAsync(usuario.Guid, paso, ct);

    // Si se perdieron las claves de cifrado, quedan los códigos de recuperación.
    private byte[]? Descifrar(Usuario usuario) => usuario.TotpSecreto is { } cifrado ? cifrador.Descifrar(cifrado, usuario.Guid) : null;

    private static string Normalizar(string codigo) => codigo.Replace(" ", "").Replace("-", "").ToUpperInvariant();
}
