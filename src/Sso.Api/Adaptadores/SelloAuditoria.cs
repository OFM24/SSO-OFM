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
public class SelloAuditoria(IDataProtectionProvider proteccion) : ISelloAuditoria
{
    private readonly IDataProtector _protector = proteccion.CreateProtector("Sso.Auditoria.v1");
    private byte[]? _clave;

    public string Sellar(string contenido) =>
        Convert.ToHexStringLower(
            HMACSHA256.HashData(
                _clave ?? throw new InvalidOperationException("La clave de auditoría no se ha cargado."),
                Encoding.UTF8.GetBytes(contenido)
            )
        );

    /// <summary>
    /// Lee la clave compartida por todas las instancias o crea la primera. Debe ejecutarse en exclusiva. Si hay una y no se puede leer, falla: poner otra
    /// en su lugar dejaría sin verificar para siempre lo ya registrado, cuando suele bastar con recuperar el certificado.
    /// </summary>
    public async Task CargarAsync(DataBaseInitializer bd)
    {
        if (await bd.LeerClaveAuditoriaAsync() is { } cifrada)
        {
            try
            {
                _clave = _protector.Unprotect(Convert.FromBase64String(cifrada));
                return;
            }
            catch (Exception ex) when (ex is CryptographicException or FormatException)
            {
                throw new InvalidOperationException(
                    "No se puede descifrar la clave de auditoría. ¿Es Sso:CertificadoCifrado el de siempre? Si lo has cambiado, añade el anterior a Sso:CertificadosCifradoAnteriores. Si se ha perdido, consulta «Auditoría» en el README.",
                    ex
                );
            }
        }
        _clave = RandomNumberGenerator.GetBytes(32);
        await bd.GuardarClaveAuditoriaAsync(Convert.ToBase64String(_protector.Protect(_clave)));
    }
}
