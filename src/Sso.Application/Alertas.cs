using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Sso.Application.Puertos;
using Sso.Domain;
using Sso.Domain.Puertos;

namespace Sso.Application;

/// <summary>Guarda cada alerta, la escribe en el log y las métricas y avisa por correo.</summary>
public class Alertas(
    ISeguridadRepository seguridad,
    IDeteccionAtaques ataques,
    ICorreo correo,
    TimeProvider reloj,
    IOptions<OpcionesCuentas> opciones,
    ILogger<Alertas> log
)
{
    public async Task CrearAsync(TipoAlerta tipo, Usuario? usuario, string? ip, string detalle, CancellationToken ct = default)
    {
        var alerta = new Alerta(tipo, usuario?.Guid, ip, detalle, reloj.Ahora());
        seguridad.Agregar(alerta);
        await seguridad.GuardarAsync(ct);
        Instrumentacion.Alertas.Add(1, new KeyValuePair<string, object?>("tipo", tipo.ToString()));
        log.LogWarning("Alerta de seguridad {Tipo}: usuario {UsuarioGuid}, IP {Ip}", tipo, usuario?.Guid, ip);

        if ((usuario?.Email.Valor ?? opciones.Value.EmailAlertas) is { Length: > 0 } destino)
            correo.Encolar(
                new Mensaje(
                    destino,
                    "Aviso de seguridad de tu cuenta",
                    $"""
                    {alerta.Detalle}

                    Fecha: {alerta.Fecha:yyyy-MM-dd HH:mm} UTC
                    IP: {ip ?? "desconocida"}

                    Si no reconoces esta actividad, cambia la contraseña y revisa tus sesiones abiertas en el SSO.
                    """
                )
            );
    }

    public Task<IReadOnlyList<Alerta>> UltimasAsync(Guid usuario, CancellationToken ct = default) =>
        seguridad.UltimasAlertasAsync(usuario, 20, ct);

    /// <summary>Cuenta un fallo de credenciales y avisa si el total indica un ataque distribuido.</summary>
    internal async Task RegistrarFalloAsync(CancellationToken ct = default)
    {
        if (await ataques.RegistrarFalloAsync())
            await CrearAsync(
                TipoAlerta.AtaqueMasivo,
                null,
                null,
                $"Más de {opciones.Value.UmbralAtaquePorMinuto} accesos fallidos en un minuto. Se ha reducido el límite de intentos por IP.",
                ct
            );
    }
}
