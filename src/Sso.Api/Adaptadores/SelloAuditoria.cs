using System.Security.Cryptography;
using System.Text;
using Artifact.Sso.MySql.Migrations;
using Microsoft.AspNetCore.DataProtection;
using Sso.Domain.Puertos;

namespace Sso.Api.Adaptadores;

/// <summary>
/// HMAC-SHA256 con una clave que se guarda cifrada en MySQL. La descifra el certificado de cifrado, que no está en la base de datos:
/// quien solo acceda a ella no puede rehacer la cadena tras alterarla.
/// </summary>
public class SelloAuditoria(IDataProtectionProvider proteccion, ILogger<SelloAuditoria> log) : ISelloAuditoria
{
    private readonly IDataProtector _protector = proteccion.CreateProtector("Sso.Auditoria.v1");
    private byte[]? _clave;

    public string Sellar(string contenido) => Convert.ToHexStringLower(HMACSHA256.HashData(
        _clave ?? throw new InvalidOperationException("La clave de auditoría no se ha cargado."), Encoding.UTF8.GetBytes(contenido)));

    /// <summary>Lee la clave compartida por todas las instancias o crea la primera. Debe ejecutarse en exclusiva.</summary>
    public async Task CargarAsync(DataBaseInitializer bd)
    {
        if (await bd.LeerClaveAuditoriaAsync() is { } cifrada)
        {
            try
            {
                _clave = _protector.Unprotect(Convert.FromBase64String(cifrada));
                return;
            }
            catch (CryptographicException ex)
            {
                log.LogError(ex, "No se puede descifrar la clave de auditoría: se crea otra y los eventos anteriores constarán como alterados.");
            }
        }
        _clave = RandomNumberGenerator.GetBytes(32);
        await bd.GuardarClaveAuditoriaAsync(Convert.ToBase64String(_protector.Protect(_clave)));
    }
}
