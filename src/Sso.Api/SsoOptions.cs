using System.ComponentModel.DataAnnotations;

namespace Sso.Api;

public class SsoOptions
{
    public bool AplicarMigraciones { get; set; }
    public bool PermitirRegistro { get; set; } = true;
    [Range(8, 128)] public int PasswordLongitudMinima { get; set; } = 12;
    [Range(1, 3650)] public int PasswordVigenciaDias { get; set; } = 90;
    [Range(0, 50)] public int PasswordHistorico { get; set; } = 5;
    [Range(1, 3650)] public int ApiSecretVigenciaDias { get; set; } = 365;
    [Range(1, 100)] public int MaximoIntentos { get; set; } = 5;
    [Range(1, 1440)] public int BloqueoMinutos { get; set; } = 15;
    [Range(1, 100000)] public int PeticionesPorMinuto { get; set; } = 20;

    /// <summary>Carpeta donde persistir las claves de las cookies (necesaria en contenedores).</summary>
    public string? DataProtectionPath { get; set; }
    public CertificadoOptions? CertificadoFirma { get; set; }
    public CertificadoOptions? CertificadoCifrado { get; set; }
    public List<ClienteOptions> Clientes { get; set; } = [];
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
    public List<string> RedirectUris { get; set; } = [];
    public List<string> PostLogoutRedirectUris { get; set; } = [];
}
