using Sso.Domain;

namespace Sso.Application.Tests;

public class ArquitecturaTests
{
    [Fact]
    public void Los_casos_de_uso_solo_dependen_del_dominio_y_de_abstracciones()
    {
        string[] permitidas =
        [
            "Sso.Domain",
            "Microsoft.Extensions.DependencyInjection.Abstractions",
            "Microsoft.Extensions.Logging.Abstractions",
            "Microsoft.Extensions.Options",
        ];
        var referencias = typeof(IniciarSesion).Assembly.GetReferencedAssemblies().Select(a => a.Name!).ToList();
        Assert.Contains("Sso.Domain", referencias);
        Assert.All(referencias.Where(r => !r.StartsWith("System.")), r => Assert.Contains(r, permitidas));
    }
}
