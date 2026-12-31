using System.Diagnostics;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Sso.Application.Puertos;
using Sso.Domain;
using Sso.Domain.Puertos;

namespace Sso.Application;

/// <summary>Comprueba contraseña y segundo factor, cuenta los fallos y audita. Lo comparten los demás casos de uso.</summary>
public class VerificadorCredenciales(
    IUsuarioRepository usuarios,
    IHasherPassword passwords,
    SegundoFactor mfa,
    Alertas alertas,
    Auditoria auditoria,
    IDeteccionAtaques ataques,
    TimeProvider reloj,
    IOptions<OpcionesCuentas> opciones,
    ILogger<VerificadorCredenciales> log
)
{
    private readonly OpcionesCuentas _opciones = opciones.Value;

    /// <summary>Solo la contraseña: no mira si la cuenta puede acceder, salvo el bloqueo temporal.</summary>
    internal async Task<(ResultadoAcceso, Usuario?)> VerificarPasswordAsync(
        string identificador,
        string password,
        string? ip,
        CancellationToken ct
    )
    {
        if (password.Length > PoliticaPassword.LongitudMaxima)
            return (ResultadoAcceso.CredencialesInvalidas, null);
        var usuario = await usuarios.BuscarPorLoginAsync(identificador, ct);
        if (usuario is null || usuario.BloqueadoHasta > reloj.Ahora())
        {
            passwords.VerificarFicticio(password);
            await alertas.RegistrarFalloAsync(ct);
            return (usuario is null ? ResultadoAcceso.CredencialesInvalidas : ResultadoAcceso.BloqueoTemporal, usuario);
        }
        if (passwords.Verificar(usuario.PasswordHash, password))
        {
            if (passwords.NecesitaRenovarse(usuario.PasswordHash))
            {
                // Solo ahora se conoce la contraseña: es la ocasión de pasarla al algoritmo actual.
                usuario.RenovarHash(passwords.Hash(password));
                await usuarios.GuardarAsync(ct);
            }
            return (ResultadoAcceso.Permitido, usuario);
        }
        await RegistrarFalloAsync(usuario, ip, ct);
        return (ResultadoAcceso.CredencialesInvalidas, usuario);
    }

    /// <summary>Valida y consume el código. Si falla, cuenta como un intento fallido.</summary>
    internal async Task<bool> VerificarMfaAsync(Usuario usuario, string codigo, string? ip, CancellationToken ct)
    {
        if (await mfa.ValidarAsync(usuario, codigo, ct))
            return true;
        await RegistrarFalloAsync(usuario, ip, ct);
        return false;
    }

    /// <summary>Pide de nuevo contraseña y segundo factor antes de una operación sensible. Devuelve un error, o null.</summary>
    internal async Task<string?> ConfirmarIdentidadAsync(
        Usuario usuario,
        string password,
        string? codigoMfa,
        ContextoAcceso contexto,
        CancellationToken ct
    )
    {
        var (estado, _) = await VerificarPasswordAsync(usuario.NombreUsuario.Valor, password, contexto.Ip, ct);
        if (estado == ResultadoAcceso.Permitido)
            return await ExigirMfaAsync(usuario, codigoMfa, contexto, ct);
        await AuditarAsync(estado, usuario, contexto, ct);
        return Mensajes.De(estado);
    }

    /// <summary>Devuelve un error, o null si el código es correcto o el usuario no tiene segundo factor.</summary>
    internal async Task<string?> ExigirMfaAsync(Usuario usuario, string? codigo, ContextoAcceso contexto, CancellationToken ct)
    {
        if (!usuario.MfaActivo)
            return null;
        if (string.IsNullOrEmpty(codigo))
            return Mensajes.De(ResultadoAcceso.MfaRequerido);
        if (await VerificarMfaAsync(usuario, codigo, contexto.Ip, ct))
            return null;
        await AuditarAsync(ResultadoAcceso.MfaInvalido, usuario, contexto, ct);
        return Mensajes.De(ResultadoAcceso.MfaInvalido);
    }

    /// <summary>Guarda los cambios pendientes junto con el registro de auditoría.</summary>
    internal async Task AuditarAsync(ResultadoAcceso estado, Usuario? usuario, ContextoAcceso contexto, CancellationToken ct)
    {
        await auditoria.RegistrarAsync(TipoEvento.Acceso, usuario?.Guid, contexto, contexto.Cliente, estado, ct: ct);
        Activity.Current?.SetTag("sso.resultado", estado.ToString());
        Instrumentacion.Logins.Add(1, new KeyValuePair<string, object?>("resultado", estado.ToString()));
        // No se registra el identificador escrito: a veces es la contraseña, tecleada en el campo equivocado.
        log.Log(
            estado is ResultadoAcceso.Permitido or ResultadoAcceso.MfaRequerido ? LogLevel.Information : LogLevel.Warning,
            "Acceso {Resultado}: usuario {UsuarioGuid}, IP {Ip}, tipo {Tipo}, cliente {Cliente}",
            estado,
            usuario?.Guid,
            contexto.Ip,
            contexto.Tipo,
            contexto.Cliente
        );
    }

    private async Task RegistrarFalloAsync(Usuario usuario, string? ip, CancellationToken ct)
    {
        // Cada bloqueo del mismo día dura el doble que el anterior, hasta ocho veces. Más daría a cualquiera la forma de dejar fuera a otro.
        var minutos = _opciones.BloqueoMinutos * (1 << Math.Min(3, await ataques.BloqueosRecientesAsync(usuario.Guid)));
        if (await usuarios.RegistrarFalloAsync(usuario.Guid, _opciones.MaximoIntentos, reloj.Ahora().AddMinutes(minutos), ct))
        {
            await ataques.RegistrarBloqueoAsync(usuario.Guid);
            await alertas.CrearAsync(
                TipoAlerta.CuentaBloqueadaPorFallos,
                usuario,
                ip,
                $"Cuenta bloqueada {minutos} minutos tras {_opciones.MaximoIntentos} intentos fallidos.",
                ct
            );
        }
        await alertas.RegistrarFalloAsync(ct);
    }
}
