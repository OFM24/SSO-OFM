using Artifact.Sso.MySql.Entities;
using Artifact.Sso.MySql.Repositories;
using Microsoft.Extensions.Options;
using Sso.Api.Proteccion;

namespace Sso.Api.Servicios;

/// <summary>Guarda cada alerta, la escribe en el log y las métricas y, si hay SMTP, avisa por correo.</summary>
public class AlertasService(ISeguridadRepository seguridad, DeteccionAtaques ataques, ColaCorreo correo, IOptions<SsoOptions> opciones, ILogger<AlertasService> log)
{
    public async Task CrearAsync(TipoAlerta tipo, Usuario? usuario, string? ip, string detalle, CancellationToken ct = default)
    {
        if (detalle.Length > 500) detalle = detalle[..500];
        seguridad.Agregar(new Alerta { Tipo = tipo, UsuarioGuid = usuario?.Guid, Ip = ip, Detalle = detalle, Fecha = DateTime.UtcNow });
        await seguridad.GuardarAsync(ct);
        Telemetria.Alertas.Add(1, new KeyValuePair<string, object?>("tipo", tipo.ToString()));
        log.LogWarning("Alerta de seguridad {Tipo}: usuario {UsuarioGuid}, IP {Ip}", tipo, usuario?.Guid, ip);

        if ((usuario?.Email ?? opciones.Value.EmailAlertas) is { Length: > 0 } destino)
            correo.Encolar(new Mensaje(destino, "Aviso de seguridad de tu cuenta", $"""
                {detalle}

                Fecha: {DateTime.UtcNow:yyyy-MM-dd HH:mm} UTC
                IP: {ip ?? "desconocida"}

                Si no reconoces esta actividad, cambia la contraseña y revisa tus sesiones abiertas en el SSO.
                """));
    }

    /// <summary>Cuenta un fallo de credenciales y avisa si el total indica un ataque distribuido.</summary>
    public async Task RegistrarFalloAsync(CancellationToken ct = default)
    {
        if (await ataques.RegistrarFalloAsync())
            await CrearAsync(TipoAlerta.AtaqueMasivo, null, null,
                $"Más de {opciones.Value.UmbralAtaquePorMinuto} accesos fallidos en un minuto. Se ha reducido el límite de intentos por IP.", ct);
    }
}
