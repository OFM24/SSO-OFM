using Microsoft.Extensions.Options;
using Sso.Application.Puertos;
using Sso.Domain;
using Sso.Domain.Puertos;

namespace Sso.Application;

public class CambiarPassword(
    VerificadorCredenciales credenciales,
    IUsuarioRepository usuarios,
    ISeguridadRepository seguridad,
    ITokenRepository tokens,
    IHasherPassword passwords,
    PoliticaPassword politica,
    Alertas alertas,
    Auditoria auditoria,
    TimeProvider reloj,
    IOptions<OpcionesCuentas> opciones
)
{
    /// <summary>Permite cambiar también una contraseña fuera de vigencia. Devuelve un error, o null si se cambió.</summary>
    public async Task<string?> EjecutarAsync(
        string identificador,
        string actual,
        string nueva,
        string? codigoMfa,
        ContextoAcceso contexto,
        CancellationToken ct = default
    )
    {
        var (estado, usuario) = await credenciales.VerificarPasswordAsync(identificador, actual, contexto.Ip, ct);
        if (estado == ResultadoAcceso.Permitido)
            estado = usuario!.ComprobarAcceso(reloj.Ahora());
        if (usuario is null || estado is not (ResultadoAcceso.Permitido or ResultadoAcceso.PasswordNoVigente))
        {
            await credenciales.AuditarAsync(estado, usuario, contexto, ct);
            return Mensajes.De(estado);
        }
        // Antes que el segundo factor, para no gastar un código si la contraseña nueva no sirve.
        if (await politica.ValidarAsync(nueva, usuario, ct) is { } error)
            return error;
        var anteriores = await usuarios.UltimosPasswordHashAsync(usuario.Guid, opciones.Value.PasswordHistorico, ct);
        if (anteriores.Prepend(usuario.PasswordHash).Any(h => passwords.Verificar(h, nueva)))
            return "La contraseña nueva no puede ser igual a una reciente.";
        if (await credenciales.ExigirMfaAsync(usuario, codigoMfa, contexto, ct) is { } errorMfa)
            return errorMfa;

        usuarios.AgregarHistorico(usuario, reloj.Ahora());
        usuario.EstablecerPassword(passwords.Hash(nueva), reloj.Ahora(), politica.Vigencia);
        await auditoria.RegistrarAsync(TipoEvento.PasswordCambiada, usuario.Guid, contexto, ct: ct); // Guarda también el cambio.
        await seguridad.CerrarSesionesAsync(usuario.Guid, reloj.Ahora(), ct: ct);
        var detalle = "Se ha cambiado la contraseña y se han cerrado todas las sesiones.";
        // No se revocan: con el cambio periódico de contraseña los tokens durarían como mucho lo que ella.
        if ((await tokens.VigentesAsync(usuario.Guid, reloj.Ahora(), ct)).Count is > 0 and var activos)
            detalle += $" Tokens de larga duración que siguen activos: {activos}. Revócalos si crees que alguien conocía la contraseña.";
        await alertas.CrearAsync(TipoAlerta.PasswordCambiada, usuario, contexto.Ip, detalle, ct);
        return null;
    }
}
