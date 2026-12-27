using Sso.Domain;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;

namespace Sso.Api.Adaptadores;

/// <summary>Hash y verificación de contraseñas con PBKDF2-HMAC-SHA512 y sal aleatoria.</summary>
public class HasherPassword
{
    private readonly PasswordHasher<Usuario> _hasher =
        new(Options.Create(new PasswordHasherOptions { IterationCount = 210_000 }));
    private readonly string _hashFicticio;

    public HasherPassword() => _hashFicticio = Hash(Guid.NewGuid().ToString());

    public string Hash(string password) => _hasher.HashPassword(null!, password);

    public bool Verificar(string hash, string password) =>
        _hasher.VerifyHashedPassword(null!, hash, password) != PasswordVerificationResult.Failed;

    /// <summary>Consume el mismo tiempo que una verificación real, para no revelar si el usuario existe.</summary>
    public void VerificarFicticio(string password) => Verificar(_hashFicticio, password);
}
