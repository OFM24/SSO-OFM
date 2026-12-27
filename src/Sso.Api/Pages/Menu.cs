using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Sso.Domain;

namespace Sso.Api.Pages;

public sealed record EntradaMenu(string Pagina, string Texto, string Detalle)
{
    /// <summary>También en sus fichas: /Admin/Empresa pertenece a /Admin/Empresas.</summary>
    public bool EsActual(string? pagina) => pagina is not null && (Pagina.StartsWith(pagina, StringComparison.Ordinal)
        || pagina == "/Cuenta/ActivarMfa" && Pagina == "/Cuenta/Seguridad");
}

/// <summary>Las páginas a las que se llega con la sesión abierta. Lo usan el menú y el inicio.</summary>
public static class Menu
{
    public static readonly IReadOnlyList<EntradaMenu> Cuenta =
    [
        new("/Cuenta/Seguridad", "Seguridad", "Verificación en dos pasos, alertas y actividad"),
        new("/Cuenta/Sesiones", "Sesiones abiertas", "Dónde has entrado y cómo cerrarlo"),
        new("/Cuenta/Passkeys", "Passkeys", "Entrar con la huella, la cara o el PIN"),
        new("/Cuenta/Aplicaciones", "Aplicaciones autorizadas", "Permisos que has dado a otras aplicaciones"),
        new("/Cuenta/Tokens", "Tokens de larga duración", "Acceso para scripts e integraciones"),
        new("/Cuenta/CambiarPassword", "Cambiar contraseña", "Cierra las sesiones que tengas abiertas"),
        new("/Cuenta/ApiSecret", "API secret", "Generar uno nuevo")
    ];

    private static readonly IReadOnlyList<(Permiso Permiso, EntradaMenu Entrada)> Administracion =
    [
        (Permiso.VerEmpresas, new("/Admin/Empresas", "Empresas", "Matrices, filiales y sus aplicaciones")),
        (Permiso.VerUsuarios, new("/Admin/Usuarios", "Usuarios y roles", "Verificar, bloquear y dar permisos")),
        (Permiso.GestionarAplicaciones, new("/Admin/Aplicaciones", "Aplicaciones", "Las que usan este SSO para entrar")),
        (Permiso.VerAuditoria, new("/Admin/Auditoria", "Auditoría", "Quién hizo qué, y si el registro está intacto"))
    ];

    /// <summary>Solo aquello para lo que el usuario tiene permiso.</summary>
    public static async Task<IReadOnlyList<EntradaMenu>> AdministracionAsync(IAuthorizationService autorizacion, ClaimsPrincipal usuario)
    {
        var entradas = new List<EntradaMenu>();
        foreach (var (permiso, entrada) in Administracion)
            if ((await autorizacion.AuthorizeAsync(usuario, permiso.ToString())).Succeeded) entradas.Add(entrada);
        return entradas;
    }
}
