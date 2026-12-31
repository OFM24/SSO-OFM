using System.ComponentModel.DataAnnotations;

namespace Sso.Application;

/// <summary>Reglas de cuentas y accesos. Se leen de la sección "Sso", igual que las opciones de la web.</summary>
public class OpcionesCuentas
{
    [Range(8, 128)]
    public int PasswordLongitudMinima { get; set; } = 12;

    [Range(1, 3650)]
    public int PasswordVigenciaDias { get; set; } = 90;

    [Range(0, 50)]
    public int PasswordHistorico { get; set; } = 5;

    /// <summary>Consulta Have I Been Pwned al registrar o cambiar una contraseña.</summary>
    public bool ComprobarPasswordsFiltradas { get; set; } = true;

    [Range(1, 3650)]
    public int ApiSecretVigenciaDias { get; set; } = 365;

    [Range(1, 100)]
    public int MaximoIntentos { get; set; } = 5;

    [Range(1, 1440)]
    public int BloqueoMinutos { get; set; } = 15;

    /// <summary>Quien administra algo, por su rol o por un acceso a otra empresa, no puede entrar sin segundo factor.</summary>
    public bool MfaObligatorioAdmin { get; set; } = true;

    /// <summary>Accesos fallidos por minuto, sumando todas las IP, a partir de los que se considera un ataque.</summary>
    [Range(1, 10000000)]
    public int UmbralAtaquePorMinuto { get; set; } = 200;

    /// <summary>Destino de las alertas que afectan a todo el sistema.</summary>
    public string? EmailAlertas { get; set; }
}
