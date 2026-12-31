using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Identity;
using NSec.Cryptography;
using Sso.Application.Puertos;
using Sso.Domain;

namespace Sso.Api.Adaptadores;

/// <summary>Hash de contraseñas con Argon2id y sal aleatoria, en el formato estándar PHC. Reconoce los PBKDF2 de versiones anteriores para poder renovarlos.</summary>
public class HasherPassword : IHasherPassword
{
    // Por encima del mínimo de OWASP (19 MiB y 2 pasadas). Cada comprobación simultánea ocupa esta memoria.
    private const int MemoriaKiB = 32 * 1024;
    private const int Pasadas = 3;
    private const int BytesSal = 16;
    private const int BytesHash = 32;
    private const string Algoritmo = "$argon2id$v=19$";
    private static readonly string Actual = $"{Algoritmo}m={MemoriaKiB},t={Pasadas},p=1$";
    private static readonly PasswordHasher<Usuario> Anterior = new();
    private readonly string _hashFicticio;

    public HasherPassword() => _hashFicticio = Hash(Guid.NewGuid().ToString());

    public string Hash(string password)
    {
        var sal = RandomNumberGenerator.GetBytes(BytesSal);
        return $"{Actual}{Codificar(sal)}${Codificar(Derivar(password, sal, MemoriaKiB, Pasadas, BytesHash))}";
    }

    public bool Verificar(string hash, string password)
    {
        if (!hash.StartsWith(Algoritmo, StringComparison.Ordinal))
            return Anterior.VerifyHashedPassword(null!, hash, password) != PasswordVerificationResult.Failed;
        // $argon2id$v=19$m=32768,t=3,p=1$sal$hash
        var partes = hash.Split('$');
        var ajustes = partes[3].Split(',').Select(a => int.Parse(a[2..])).ToArray();
        var esperado = Decodificar(partes[5]);
        return CryptographicOperations.FixedTimeEquals(
            esperado,
            Derivar(password, Decodificar(partes[4]), ajustes[0], ajustes[1], esperado.Length)
        );
    }

    public bool NecesitaRenovarse(string hash) => !hash.StartsWith(Actual, StringComparison.Ordinal);

    public void VerificarFicticio(string password) => Verificar(_hashFicticio, password);

    private static byte[] Derivar(string password, byte[] sal, int memoriaKiB, int pasadas, int bytes) =>
        PasswordBasedKeyDerivationAlgorithm
            .Argon2id(
                new Argon2Parameters
                {
                    DegreeOfParallelism = 1,
                    MemorySize = memoriaKiB,
                    NumberOfPasses = pasadas,
                }
            )
            .DeriveBytes(Encoding.UTF8.GetBytes(password), sal, bytes);

    // PHC usa Base64 sin relleno.
    private static string Codificar(byte[] datos) => Convert.ToBase64String(datos).TrimEnd('=');

    private static byte[] Decodificar(string texto) => Convert.FromBase64String(texto.PadRight((texto.Length + 3) / 4 * 4, '='));
}
