using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Sso.Domain;
using Sso.Domain.Puertos;

namespace Sso.Application;

public class GestionApiSecret(
    IUsuarioRepository usuarios,
    Auditoria auditoria,
    TimeProvider reloj,
    IOptions<OpcionesCuentas> opciones,
    ILogger<GestionApiSecret> log
)
{
    /// <summary>Sustituye el secreto y devuelve su valor, o null si el usuario no existe.</summary>
    public async Task<string?> RotarAsync(Guid guid, ContextoAcceso contexto, CancellationToken ct = default)
    {
        if (await usuarios.ObtenerAsync(guid, ct) is not { } usuario)
            return null;
        var secreto = usuario.RotarApiSecret(reloj.Ahora().AddDays(opciones.Value.ApiSecretVigenciaDias));
        await auditoria.RegistrarAsync(TipoEvento.ApiSecretRenovado, guid, contexto, ct: ct); // Guarda también el cambio.
        log.LogInformation("API secret renovado: usuario {UsuarioGuid}", guid);
        return secreto;
    }
}
