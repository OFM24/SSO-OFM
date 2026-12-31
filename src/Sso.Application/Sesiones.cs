using Microsoft.Extensions.Logging;
using Sso.Domain;
using Sso.Domain.Puertos;

namespace Sso.Application;

public record SesionValida(Usuario Usuario, SesionUsuario Sesion);

/// <summary>Validación, consulta y cierre de las sesiones de los usuarios.</summary>
public class Sesiones(
    IUsuarioRepository usuarios,
    ISeguridadRepository seguridad,
    Alertas alertas,
    Auditoria auditoria,
    TimeProvider reloj,
    ILogger<Sesiones> log
)
{
    /// <summary>Las sesiones terminadas sirven para reconocer dispositivos y redes habituales.</summary>
    public static readonly TimeSpan Retencion = TimeSpan.FromDays(180);

    /// <summary>Sesión emitida antes, o null si ya no es válida.</summary>
    /// <param name="ampliar">Prolonga la sesión este tiempo desde ahora.</param>
    public Task<SesionValida?> ValidarAsync(
        string? guid,
        string? sello,
        string? sesion,
        TimeSpan? ampliar = null,
        CancellationToken ct = default
    ) => ValidarHuellaAsync(guid, Guid.TryParse(sello, out var valor) ? Usuario.Huella(valor) : null, sesion, ampliar, ct);

    /// <summary>Igual que <see cref="ValidarAsync"/>, a partir de la huella que lleva el access token.</summary>
    public async Task<SesionValida?> ValidarHuellaAsync(
        string? guid,
        string? huella,
        string? sesion,
        TimeSpan? ampliar = null,
        CancellationToken ct = default
    )
    {
        if (huella is null || !Guid.TryParse(guid, out var id) || !Guid.TryParse(sesion, out var idSesion))
            return null;
        var ahora = reloj.Ahora();
        var usuario = await usuarios.ObtenerAsync(id, ct);
        if (usuario is null || Usuario.Huella(usuario.SecurityStamp) != huella)
            return null;
        // El bloqueo temporal frena intentos de login; no debe permitir que un tercero cierre sesiones ajenas.
        if (usuario.ComprobarAcceso(ahora) is not (ResultadoAcceso.Permitido or ResultadoAcceso.BloqueoTemporal))
            return null;
        if (await seguridad.ObtenerSesionAsync(idSesion, id, ct) is not { } abierta)
            return null;

        var expira = ampliar is { } tiempo ? ahora + tiempo : abierta.Expira;
        // Se evita escribir en cada petición: basta con una precisión de minutos.
        if (ahora - abierta.UltimoUso > TimeSpan.FromMinutes(5) || expira - abierta.Expira > TimeSpan.FromHours(1))
            await seguridad.RegistrarUsoAsync(idSesion, ahora, expira, ct);
        return new SesionValida(usuario, abierta);
    }

    /// <summary>Usuario que ya acertó la contraseña y está en el segundo paso, o null si su sello ha cambiado.</summary>
    public async Task<Usuario?> ObtenerPendienteAsync(string? guid, string? sello, CancellationToken ct = default) =>
        Guid.TryParse(guid, out var id) && await usuarios.ObtenerAsync(id, ct) is { } usuario && usuario.SecurityStamp.ToString() == sello
            ? usuario
            : null;

    public Task<IReadOnlyList<SesionUsuario>> ActivasAsync(Guid usuario, CancellationToken ct = default) =>
        seguridad.SesionesActivasAsync(usuario, reloj.Ahora(), ct);

    /// <summary>Cierra una sesión del usuario y, con ella, los tokens emitidos a partir de ella.</summary>
    public async Task CerrarAsync(Guid sesion, Guid usuario, ContextoAcceso? contexto = null, CancellationToken ct = default)
    {
        if (!await seguridad.CerrarSesionAsync(sesion, usuario, reloj.Ahora(), ct))
            return;
        await auditoria.RegistrarAsync(TipoEvento.SesionCerrada, usuario, contexto, $"Sesión {sesion}.", ct: ct);
        log.LogInformation("Sesión {Sesion} cerrada por el usuario {UsuarioGuid}", sesion, usuario);
    }

    public async Task CerrarDemasAsync(Guid actual, Guid usuario, ContextoAcceso contexto, CancellationToken ct = default)
    {
        var cerradas = await seguridad.CerrarSesionesAsync(usuario, reloj.Ahora(), actual, ct);
        await auditoria.RegistrarAsync(TipoEvento.SesionCerrada, usuario, contexto, $"Todas menos la actual: {cerradas}.", ct: ct);
        log.LogInformation("{Cerradas} sesiones cerradas por el usuario {UsuarioGuid}", cerradas, usuario);
    }

    /// <summary>
    /// Alguien ha presentado un refresh token o un código ya consumido: o lo tiene un ladrón, o lo tiene el usuario y el ladrón se adelantó.
    /// No se puede saber cuál de los dos es, así que se cierra la sesión entera.
    /// </summary>
    public async Task CerrarPorReutilizacionAsync(string? usuario, string? sesion, ContextoAcceso contexto, CancellationToken ct = default)
    {
        if (
            !Guid.TryParse(usuario, out var id)
            || !Guid.TryParse(sesion, out var idSesion)
            || !await seguridad.CerrarSesionAsync(idSesion, id, reloj.Ahora(), ct)
        )
            return;
        const string Detalle =
            "Se ha usado dos veces la misma credencial de un solo uso, señal de un posible robo. Se ha cerrado la sesión en todas las aplicaciones.";
        await auditoria.RegistrarAsync(
            TipoEvento.RefreshTokenReutilizado,
            id,
            contexto,
            $"Aplicación {contexto.Cliente}. Sesión {idSesion}.",
            ct: ct
        );
        await alertas.CrearAsync(TipoAlerta.RefreshTokenReutilizado, await usuarios.ObtenerAsync(id, ct), contexto.Ip, Detalle, ct);
    }

    public Task<int> BorrarAntiguasAsync(CancellationToken ct = default) =>
        seguridad.BorrarSesionesAnterioresAsync(reloj.Ahora() - Retencion, ct);
}
