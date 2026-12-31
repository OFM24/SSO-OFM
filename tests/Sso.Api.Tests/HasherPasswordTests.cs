using Microsoft.AspNetCore.Identity;
using Sso.Api.Adaptadores;

namespace Sso.Api.Tests;

public class HasherPasswordTests
{
    private readonly HasherPassword _hasher = new();

    [Fact]
    public void Password_se_guarda_con_Argon2id_y_sal()
    {
        var (a, b) = (_hasher.Hash("una-clave-larga"), _hasher.Hash("una-clave-larga"));
        Assert.NotEqual(a, b);
        Assert.Matches(@"^\$argon2id\$v=19\$m=32768,t=3,p=1\$[A-Za-z0-9+/]{22}\$[A-Za-z0-9+/]{43}$", a);
        Assert.True(_hasher.Verificar(a, "una-clave-larga"));
        Assert.False(_hasher.Verificar(a, "otra-clave-larga"));
        Assert.False(_hasher.NecesitaRenovarse(a));
    }

    [Fact]
    public void Coincide_con_otra_implementacion_de_Argon2id()
    {
        // Generado con el Argon2 de OpenSSL.
        const string Hash = "$argon2id$v=19$m=65536,t=2,p=1$c2FsLWRlLTE2LWJ5dGVzIQ$S3omY83d8vylAh7VfQiCJZ8E6rgmS8dB4Z6B596kvfI";
        Assert.True(_hasher.Verificar(Hash, "contraseña"));
        Assert.True(_hasher.NecesitaRenovarse(Hash));
    }

    [Fact]
    public void Reconoce_los_PBKDF2_anteriores_para_renovarlos()
    {
        var anterior = new PasswordHasher<object>(
            Microsoft.Extensions.Options.Options.Create(new PasswordHasherOptions { IterationCount = 210_000 })
        ).HashPassword(null!, "una-clave-larga");
        Assert.True(_hasher.Verificar(anterior, "una-clave-larga"));
        Assert.False(_hasher.Verificar(anterior, "otra-clave-larga"));
        Assert.True(_hasher.NecesitaRenovarse(anterior));
    }
}
