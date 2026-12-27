using Sso.Domain.Organizacion;
using Sso.Domain.Puertos;

namespace Sso.Application;

/// <summary>Averigua qué puede administrar un usuario en este momento.</summary>
public class Autorizador(IUsuarioRepository usuarios, IAccesoRepository accesos, TimeProvider reloj)
{
    public async Task<Autoridad?> DeAsync(string? usuario, CancellationToken ct = default) =>
        Guid.TryParse(usuario, out var guid) && await usuarios.ObtenerAsync(guid, ct) is { } encontrado
            ? new Autoridad(encontrado, await accesos.DeUsuarioAsync(guid, ct), reloj.Ahora())
            : null;
}
