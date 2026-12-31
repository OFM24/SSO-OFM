using Sso.Domain;

namespace Sso.Application;

public static class Mensajes
{
    public static string De(ResultadoAcceso estado) =>
        estado switch
        {
            ResultadoAcceso.Bloqueado or ResultadoAcceso.ObjetoDeshabilitado => "La cuenta está bloqueada. Contacta con un administrador.",
            ResultadoAcceso.NoVerificado => "La cuenta está pendiente de verificación.",
            ResultadoAcceso.PasswordNoVigente => "La contraseña está fuera de su periodo de vigencia. Cámbiala para continuar.",
            ResultadoAcceso.AplicacionNoAsignada => "Tu empresa no tiene acceso a esta aplicación.",
            ResultadoAcceso.MfaRequerido => "Introduce el código de tu aplicación de autenticación.",
            ResultadoAcceso.MfaInvalido => "El código no es válido o ya se ha usado.",
            _ => "Credenciales no válidas o cuenta bloqueada temporalmente.",
        };
}
