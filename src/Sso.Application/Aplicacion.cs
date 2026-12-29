using Sso.Domain;

namespace Sso.Application;

/// <summary>Aplicación o API registrada en el SSO (cliente de OAuth).</summary>
public record Aplicacion
{
    public const string AccesoSinConexion = "offline_access";

    /// <summary>Scopes que se pueden autorizar. "openid" se permite siempre.</summary>
    public static readonly IReadOnlyList<string> ScopesDisponibles = ["profile", "email", "roles", AccesoSinConexion];

    public required string ClientId { get; init; }
    public required string Nombre { get; init; }

    /// <summary>Tiene secreto. Una SPA o una app móvil no puede guardarlo: son públicas.</summary>
    public bool Confidencial { get; init; }

    /// <summary>Propia: puede enviar usuario y contraseña a /connect/authorize-challenge.</summary>
    public bool PrimeraParte { get; init; }

    /// <summary>API que valida tokens en /connect/introspect.</summary>
    public bool Introspeccion { get; init; }

    /// <summary>Puede pedir tokens en su propio nombre.</summary>
    public bool ClientCredentials { get; init; }

    /// <summary>Pregunta al usuario antes de compartir sus datos.</summary>
    public bool Consentimiento { get; init; }
    public IReadOnlyList<string> Scopes { get; init; } = ScopesDisponibles;
    public IReadOnlyList<string> RedirectUris { get; init; } = [];
    public IReadOnlyList<string> PostLogoutRedirectUris { get; init; } = [];

    /// <summary>ClientId de las APIs a las que van dirigidos sus tokens (claim "aud").</summary>
    public IReadOnlyList<string> Audiencias { get; init; } = [];

    /// <summary>Recibe un aviso firmado cuando se cierra una sesión (OpenID Connect Back-Channel Logout).</summary>
    public string? LogoutUri { get; init; }

    /// <summary>A dónde ir para empezar a usarla. Con ella aparece en el inicio de quien puede entrar.</summary>
    public string? InicioUri { get; init; }

    /// <summary>Además de tenerla su empresa, el usuario necesita algún rol de esta aplicación: el acceso se da persona a persona.</summary>
    public bool ExigeRol { get; init; }

    /// <exception cref="DominioException">Algún dato no es seguro o no es coherente.</exception>
    public void Validar()
    {
        if (ClientId.Length is 0 or > 100 || !ClientId.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '_'))
            throw new DominioException("El client_id admite hasta 100 letras sin acentos, números y los signos . - _");
        if (Nombre.Trim().Length is 0 or > 100) throw new DominioException("El nombre es obligatorio (máximo 100 caracteres).");
        if (!Confidencial && (Introspeccion || ClientCredentials))
            throw new DominioException("Para validar tokens o pedirlos en su nombre, la aplicación necesita un secreto.");
        if (Scopes.Except(ScopesDisponibles).FirstOrDefault() is { } scope) throw new DominioException($"El scope '{scope}' no existe.");
        foreach (var uri in RedirectUris.Concat(PostLogoutRedirectUris)) ValidarUri(uri, permitirEsquemaPropio: !Confidencial);
        foreach (var uri in new[] { LogoutUri, InicioUri }.OfType<string>()) ValidarUri(uri, permitirEsquemaPropio: false);
    }

    /// <summary>OAuth 2.1 compara las URL de vuelta carácter a carácter: no se admiten comodines.</summary>
    private static void ValidarUri(string texto, bool permitirEsquemaPropio)
    {
        if (!Uri.TryCreate(texto, UriKind.Absolute, out var uri) || texto.Contains('*') || texto.Contains('#') || uri.UserInfo.Length > 0)
            throw new DominioException($"La URL '{texto}' debe ser absoluta y no puede llevar comodines, fragmento ni credenciales.");
        var valida = uri.Scheme == Uri.UriSchemeHttps
            || (uri.Scheme == Uri.UriSchemeHttp && uri.IsLoopback)
            || (permitirEsquemaPropio && uri.Scheme.Contains('.')); // App móvil, como com.empresa.app:/vuelta (RFC 8252).
        if (!valida) throw new DominioException($"La URL '{texto}' debe usar https. Solo se admite http en localhost.");
    }
}
