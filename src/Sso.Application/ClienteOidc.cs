using Sso.Domain;

namespace Sso.Application;

/// <summary>Aplicación o API registrada en el SSO como cliente de OpenID Connect. Solo existe con datos válidos: se crea con <see cref="Crear"/>.</summary>
/// <remarks>Qué empresas pueden usarla lo dice <see cref="Domain.Organizacion.Aplicacion"/>, con el mismo client_id.</remarks>
public sealed class ClienteOidc
{
    public const string AccesoSinConexion = "offline_access";

    /// <summary>Scopes que se pueden autorizar. "openid" se permite siempre.</summary>
    public static readonly IReadOnlyList<string> ScopesDisponibles = ["profile", "email", "roles", AccesoSinConexion];

    private readonly DatosCliente _datos;

    private ClienteOidc(DatosCliente datos) => _datos = datos with { Nombre = datos.Nombre.Trim() };

    /// <exception cref="DominioException">Algún dato no es seguro o no es coherente.</exception>
    public static ClienteOidc Crear(DatosCliente datos)
    {
        Validar(datos);
        return new(datos);
    }

    /// <summary>Recupera uno guardado sin validarlo: endurecer una regla no debe impedir leer los antiguos.</summary>
    public static ClienteOidc Restaurar(DatosCliente datos) => new(datos);

    public string ClientId => _datos.ClientId;
    public string Nombre => _datos.Nombre;

    /// <summary>Tiene secreto. Una SPA o una app móvil no puede guardarlo: son públicas.</summary>
    public bool Confidencial => _datos.Confidencial;

    /// <summary>Propia: puede enviar usuario y contraseña a /connect/authorize-challenge.</summary>
    public bool PrimeraParte => _datos.PrimeraParte;

    /// <summary>API que valida tokens en /connect/introspect.</summary>
    public bool Introspeccion => _datos.Introspeccion;

    /// <summary>Puede pedir tokens en su propio nombre.</summary>
    public bool ClientCredentials => _datos.ClientCredentials;

    /// <summary>Pregunta al usuario antes de compartir sus datos.</summary>
    public bool Consentimiento => _datos.Consentimiento;
    public IReadOnlyList<string> Scopes => _datos.Scopes;
    public IReadOnlyList<string> RedirectUris => _datos.RedirectUris;
    public IReadOnlyList<string> PostLogoutRedirectUris => _datos.PostLogoutRedirectUris;

    /// <summary>ClientId de las APIs a las que van dirigidos sus tokens (claim "aud").</summary>
    public IReadOnlyList<string> Audiencias => _datos.Audiencias;

    /// <summary>Recibe un aviso firmado cuando se cierra una sesión (OpenID Connect Back-Channel Logout).</summary>
    public string? LogoutUri => _datos.LogoutUri;

    /// <summary>A dónde ir para empezar a usarla. Con ella aparece en el inicio de quien puede entrar.</summary>
    public string? InicioUri => _datos.InicioUri;

    /// <summary>Además de tenerla su empresa, el usuario necesita algún rol de esta aplicación: el acceso se da persona a persona.</summary>
    public bool ExigeRol => _datos.ExigeRol;

    private static void Validar(DatosCliente datos)
    {
        if (datos.ClientId.Length is 0 or > 100 || !datos.ClientId.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '_'))
            throw new DominioException("El client_id admite hasta 100 letras sin acentos, números y los signos . - _");
        if (datos.Nombre.Trim().Length is 0 or > 100)
            throw new DominioException("El nombre es obligatorio (máximo 100 caracteres).");
        if (!datos.Confidencial && (datos.Introspeccion || datos.ClientCredentials))
            throw new DominioException("Para validar tokens o pedirlos en su nombre, la aplicación necesita un secreto.");
        if (datos.Scopes.Except(ScopesDisponibles).FirstOrDefault() is { } scope)
            throw new DominioException($"El scope '{scope}' no existe.");
        foreach (var uri in datos.RedirectUris.Concat(datos.PostLogoutRedirectUris))
            ValidarUri(uri, permitirEsquemaPropio: !datos.Confidencial);
        foreach (var uri in new[] { datos.LogoutUri, datos.InicioUri }.OfType<string>())
            ValidarUri(uri, permitirEsquemaPropio: false);
    }

    /// <summary>OAuth 2.1 compara las URL de vuelta carácter a carácter: no se admiten comodines.</summary>
    private static void ValidarUri(string texto, bool permitirEsquemaPropio)
    {
        if (!Uri.TryCreate(texto, UriKind.Absolute, out var uri) || texto.Contains('*') || texto.Contains('#') || uri.UserInfo.Length > 0)
            throw new DominioException($"La URL '{texto}' debe ser absoluta y no puede llevar comodines, fragmento ni credenciales.");
        var valida =
            uri.Scheme == Uri.UriSchemeHttps
            || (uri.Scheme == Uri.UriSchemeHttp && uri.IsLoopback)
            || (permitirEsquemaPropio && uri.Scheme.Contains('.')); // App móvil, como com.empresa.app:/vuelta (RFC 8252).
        if (!valida)
            throw new DominioException($"La URL '{texto}' debe usar https. Solo se admite http en localhost.");
    }
}

/// <summary>Lo que se pide para un <see cref="ClienteOidc"/>, donde se explica cada dato. Aún sin comprobar.</summary>
public record DatosCliente
{
    public required string ClientId { get; init; }
    public required string Nombre { get; init; }
    public bool Confidencial { get; init; }
    public bool PrimeraParte { get; init; }
    public bool Introspeccion { get; init; }
    public bool ClientCredentials { get; init; }
    public bool Consentimiento { get; init; }
    public IReadOnlyList<string> Scopes { get; init; } = ClienteOidc.ScopesDisponibles;
    public IReadOnlyList<string> RedirectUris { get; init; } = [];
    public IReadOnlyList<string> PostLogoutRedirectUris { get; init; } = [];
    public IReadOnlyList<string> Audiencias { get; init; } = [];
    public string? LogoutUri { get; init; }
    public string? InicioUri { get; init; }
    public bool ExigeRol { get; init; }
}
