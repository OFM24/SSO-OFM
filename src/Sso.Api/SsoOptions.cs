using System.ComponentModel.DataAnnotations;

namespace Sso.Api;

/// <summary>Opciones de la web. Las reglas de cuentas están en <see cref="Sso.Application.OpcionesCuentas"/>; ambas se leen de la sección "Sso".</summary>
public class SsoOptions
{
    /// <summary>URL pública del SSO (claim "iss"). Sin ella se usa la de cada petición, y un token pedido por una URL no vale en otra.</summary>
    public Uri? Issuer { get; set; }
    public bool AplicarMigraciones { get; set; }
    public bool PermitirRegistro { get; set; } = true;

    /// <summary>Por IP, para peticiones con credenciales. Durante un ataque se reduce a la cuarta parte.</summary>
    [Range(1, 1000000)]
    public int PeticionesPorMinuto { get; set; } = 20;

    /// <summary>Por IP, para cualquier petición.</summary>
    [Range(1, 10000000)]
    public int PeticionesGeneralesPorMinuto { get; set; } = 600;

    /// <summary>Comprobaciones de credenciales a la vez por instancia. 0: el doble de los núcleos.</summary>
    [Range(0, 10000)]
    public int CredencialesSimultaneas { get; set; }

    /// <summary>IP o redes de tus proxies. Solo de ellos se acepta X-Forwarded-For.</summary>
    public List<string> Proxies { get; set; } = [];

    /// <summary>IP o redes propias sin límite de peticiones, como los servidores que llaman a introspect.</summary>
    public List<string> IpsConfianza { get; set; } = [];

    public SmtpOptions? Smtp { get; set; }
    public CertificadoOptions? CertificadoFirma { get; set; }
    public CertificadoOptions? CertificadoCifrado { get; set; }

    /// <summary>
    /// Los que se han sustituido. Se siguen publicando o usando para leer lo antiguo, pero no para firmar ni cifrar nada nuevo: así se rotan sin echar a nadie.
    /// Deben caducar antes que el actual.
    /// </summary>
    public List<CertificadoOptions> CertificadosFirmaAnteriores { get; set; } = [];
    public List<CertificadoOptions> CertificadosCifradoAnteriores { get; set; } = [];

    /// <summary>Autoridad que firma el certificado de MySQL (fichero PEM). Con ella se comprueba quién contesta, además de cifrar.</summary>
    public string? MySqlCa { get; set; }
    public List<ClienteOptions> Clientes { get; set; } = [];
}

public class SmtpOptions
{
    public required string Host { get; set; }
    public int Port { get; set; } = 587;
    public required string Remitente { get; set; }
    public string? Usuario { get; set; }
    public string? Password { get; set; }

    /// <summary>Solo para servidores de prueba locales.</summary>
    public bool SinTls { get; set; }
}

public class CertificadoOptions
{
    /// <summary>Fichero PFX.</summary>
    public string? Path { get; set; }

    /// <summary>El PFX en base64, para guardarlo como secreto en AppConfig. Tiene preferencia sobre <see cref="Path"/>.</summary>
    public string? Pfx { get; set; }
    public string? Password { get; set; }
}

public class ClienteOptions
{
    public required string ClientId { get; set; }
    public string? Nombre { get; set; }

    /// <summary>Con secreto el cliente es confidencial y puede usar client credentials.</summary>
    public string? ClientSecret { get; set; }

    /// <summary>Aplicación propia: puede enviar usuario y contraseña a /connect/authorize-challenge.</summary>
    public bool PrimeraParte { get; set; }

    /// <summary>API que valida tokens en /connect/introspect. Requiere ClientSecret.</summary>
    public bool Introspeccion { get; set; }

    /// <summary>APIs a las que van dirigidos los tokens de este cliente (claim "aud"): el ClientId de cada una.</summary>
    public List<string> Audiencias { get; set; } = [];

    /// <summary>Scopes que puede pedir: profile, email, roles y offline_access. Vacío: todos.</summary>
    public List<string> Scopes { get; set; } = [];

    /// <summary>Pregunta al usuario antes de compartir sus datos. Actívalo en aplicaciones de terceros.</summary>
    public bool Consentimiento { get; set; }

    /// <summary>URL que recibe un aviso firmado al cerrarse una sesión (OpenID Connect Back-Channel Logout). Requiere Issuer.</summary>
    public string? LogoutUri { get; set; }

    /// <summary>Dirección con la que aparece en el inicio de quien puede entrar en ella.</summary>
    public string? InicioUri { get; set; }

    /// <summary>Solo entra quien tenga algún rol de esta aplicación, además de tenerla asignada su empresa.</summary>
    public bool ExigeRol { get; set; }

    /// <summary>Roles propios de la aplicación. Se crean al arrancar; quitarlos de aquí no los borra.</summary>
    public List<string> Roles { get; set; } = [];
    public List<string> RedirectUris { get; set; } = [];
    public List<string> PostLogoutRedirectUris { get; set; } = [];
}
