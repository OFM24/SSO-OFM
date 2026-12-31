using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.DataProtection;

namespace Sso.Cliente;

/// <summary>Lo que cada aplicación dice de sí misma. El resto es igual en todas.</summary>
public sealed record AjustesSso
{
    /// <summary>URL del SSO, la misma que anuncia como emisor.</summary>
    public required string Authority { get; init; }
    public required string ClientId { get; init; }
    public required string ClientSecret { get; init; }

    /// <summary>Autoridad que firma el certificado del SSO, si no es pública: en PEM o solo su base64. Sustituye a las del sistema para hablar con él.</summary>
    public string CertificadoAutoridad { get; init; } = "";

    /// <summary>Protege el estado que viaja por el navegador. Debe valer en todas las instancias y en las dos versiones durante un despliegue.</summary>
    public required IDataProtectionProvider Proteccion { get; init; }

    /// <summary>El esquema con el que la aplicación reconoce sus propias sesiones.</summary>
    public required string EsquemaSesion { get; init; }

    /// <summary>
    /// Ha entrado alguien: aquí la aplicación mira su rol y abre su sesión. Devuelve a dónde llevarlo. Lo que lance se convierte en un error 500: los
    /// fallos esperados deben acabar en una dirección.
    /// </summary>
    public required Func<TicketReceivedContext, Task<string>> AlEntrar { get; init; }

    /// <summary>Admite HTTP y cookies sin <c>Secure</c>.</summary>
    public bool Desarrollo { get; init; }

    /// <summary>Si no, de un acceso fallido solo se anota el tipo de error: el mensaje puede traer datos de la dirección con la que ha vuelto.</summary>
    public bool AnotarDetalle { get; init; } = true;
}

/// <summary>Aviso de que se ha cerrado una sesión en el SSO. Trae al menos uno de los dos.</summary>
/// <param name="Sesion">El <c>sid</c>. Si falta, se cierran todas las del usuario.</param>
/// <param name="Usuario">Su GUID en CORE.</param>
public sealed record CierreSso(string? Sesion, Guid? Usuario);
