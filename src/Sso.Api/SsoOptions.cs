using System.ComponentModel.DataAnnotations;

namespace Sso.Api;

public class SsoOptions
{
    /// <summary>URL pública del SSO (claim "iss"). Sin ella se usa la de cada petición, y un token pedido por una URL no vale en otra.</summary>
    public Uri? Issuer { get; set; }
    public bool AplicarMigraciones { get; set; }
    public bool PermitirRegistro { get; set; } = true;
    [Range(8, 128)] public int PasswordLongitudMinima { get; set; } = 12;
    [Range(1, 3650)] public int PasswordVigenciaDias { get; set; } = 90;
    [Range(0, 50)] public int PasswordHistorico { get; set; } = 5;

    /// <summary>Consulta Have I Been Pwned al registrar o cambiar una contraseña.</summary>
    public bool ComprobarPasswordsFiltradas { get; set; } = true;
    [Range(1, 3650)] public int ApiSecretVigenciaDias { get; set; } = 365;
    [Range(1, 100)] public int MaximoIntentos { get; set; } = 5;
    [Range(1, 1440)] public int BloqueoMinutos { get; set; } = 15;

    /// <summary>Los administradores no pueden entrar sin segundo factor.</summary>
    public bool MfaObligatorioAdmin { get; set; } = true;

    /// <summary>Por IP, para peticiones con credenciales. Durante un ataque se reduce a la cuarta parte.</summary>
    [Range(1, 1000000)] public int PeticionesPorMinuto { get; set; } = 20;

    /// <summary>Por IP, para cualquier petición.</summary>
    [Range(1, 10000000)] public int PeticionesGeneralesPorMinuto { get; set; } = 600;

    /// <summary>Accesos fallidos por minuto, sumando todas las IP, a partir de los que se considera un ataque.</summary>
    [Range(1, 10000000)] public int UmbralAtaquePorMinuto { get; set; } = 200;

    /// <summary>Comprobaciones de credenciales a la vez por instancia. 0: el doble de los núcleos.</summary>
    [Range(0, 10000)] public int CredencialesSimultaneas { get; set; }

    /// <summary>IP o redes de tus proxies. Solo de ellos se acepta X-Forwarded-For.</summary>
    public List<string> Proxies { get; set; } = [];

    /// <summary>IP o redes propias sin límite de peticiones, como los servidores que llaman a introspect.</summary>
    public List<string> IpsConfianza { get; set; } = [];

    public SmtpOptions? Smtp { get; set; }

    /// <summary>Destino de las alertas que afectan a todo el sistema.</summary>
    public string? EmailAlertas { get; set; }
    public CertificadoOptions? CertificadoFirma { get; set; }
    public CertificadoOptions? CertificadoCifrado { get; set; }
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
    public required string Path { get; set; }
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
    public List<string> RedirectUris { get; set; } = [];
    public List<string> PostLogoutRedirectUris { get; set; } = [];
}
