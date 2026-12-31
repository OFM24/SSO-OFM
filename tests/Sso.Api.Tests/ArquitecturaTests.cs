using System.Runtime.CompilerServices;
using System.Text.RegularExpressions;

namespace Sso.Api.Tests;

public class ArquitecturaTests
{
    /// <summary>Lo único de la web que puede tocar la persistencia.</summary>
    private static readonly Dictionary<string, string> Excepciones = new()
    {
        ["Program.cs"] = "Registra los servicios: da a OpenIddict y a Data Protection el contexto donde guardan lo suyo.",
        ["Adaptadores/"] = "Implementan los puertos de Sso.Application, y uno guarda en dos tablas.",
    };

    /// <summary>Se mira el texto, y no los tipos: así cuenta igual un constructor, un parámetro de endpoint, un @inject o un GetRequiredService.</summary>
    private static bool TocaLaPersistencia(string codigo) =>
        Regex.IsMatch(codigo, @"\b\w+Repository\b|\bSsoDbContext\b|\bIUnidadDeTrabajo\b");

    [Fact]
    public void Las_paginas_los_endpoints_y_los_servicios_pasan_por_los_casos_de_uso()
    {
        var raiz = Path.GetFullPath(Path.Combine(Path.GetDirectoryName(Ruta())!, "..", "..", "src", "Sso.Api"));
        var ficheros = Directory
            .EnumerateFiles(raiz, "*.cs*", SearchOption.AllDirectories)
            .Select(f => Path.GetRelativePath(raiz, f).Replace('\\', '/'))
            .Where(f => (f.EndsWith(".cs") || f.EndsWith(".cshtml")) && !f.StartsWith("bin/") && !f.StartsWith("obj/"))
            .ToList();
        foreach (var carpeta in new[] { "Pages/", "Endpoints/", "Servicios/" })
            Assert.Contains(ficheros, f => f.StartsWith(carpeta));

        var infractores = ficheros.Where(f => TocaLaPersistencia(File.ReadAllText(Path.Combine(raiz, f)))).ToList();
        Assert.DoesNotContain(infractores, f => !Excepciones.Keys.Any(f.StartsWith));
        Assert.All(Excepciones.Keys, e => Assert.Contains(infractores, f => f.StartsWith(e))); // Una excepción que ya no hace falta se quita.
    }

    [Theory]
    [InlineData("public class Pagina(IRolRepository roles) : PageModel", true)]
    [InlineData("servicios.GetRequiredService<IUsuarioRepository>()", true)]
    [InlineData("static async Task<IResult> TokenAsync(HttpContext http, ITokenRepository tokens)", true)]
    [InlineData("@inject Sso.Domain.Puertos.IAccesoRepository Accesos", true)]
    [InlineData("public class Pagina(AdministrarUsuarios casos, IRegistroAplicaciones aplicaciones) : PageModel", false)]
    public void Reconoce_cualquier_forma_de_pedir_un_repositorio(string codigo, bool esperado) =>
        Assert.Equal(esperado, TocaLaPersistencia(codigo));

    private static string Ruta([CallerFilePath] string ruta = "") => ruta;
}
