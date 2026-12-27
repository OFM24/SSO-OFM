using Sso.Api.Adaptadores;

namespace Sso.Api.Tests;

public class HasherPasswordTests
{
    [Fact]
    public void Password_se_guarda_como_hash_con_sal()
    {
        var servicio = new HasherPassword();
        var (a, b) = (servicio.Hash("una-clave-larga"), servicio.Hash("una-clave-larga"));
        Assert.NotEqual(a, b);
        Assert.DoesNotContain("una-clave-larga", a);
        Assert.True(servicio.Verificar(a, "una-clave-larga"));
        Assert.False(servicio.Verificar(a, "otra-clave-larga"));
    }
}
