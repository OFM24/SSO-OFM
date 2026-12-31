using System.Security.Cryptography;
using Microsoft.AspNetCore.DataProtection;
using Sso.Application.Puertos;

namespace Sso.Api.Adaptadores;

public class CifradorSecretos(IDataProtectionProvider proteccion) : ICifradorSecretos
{
    // El GUID forma parte del propósito: un secreto copiado a otro usuario no se puede descifrar. Cambiarlo invalidaría los guardados.
    private IDataProtector Protector(Guid usuario) => proteccion.CreateProtector("Sso.Totp.v1", usuario.ToString());

    public string Cifrar(byte[] secreto, Guid usuario) => Convert.ToBase64String(Protector(usuario).Protect(secreto));

    public byte[]? Descifrar(string cifrado, Guid usuario)
    {
        try
        {
            return Protector(usuario).Unprotect(Convert.FromBase64String(cifrado));
        }
        catch (CryptographicException)
        {
            return null;
        }
    }
}
