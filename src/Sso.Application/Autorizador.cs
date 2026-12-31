using Microsoft.Extensions.Options;
using Sso.Domain;
using Sso.Domain.Organizacion;
using Sso.Domain.Puertos;

namespace Sso.Application;

/// <summary>Averigua qué puede administrar un usuario en este momento.</summary>
public class Autorizador(IUsuarioRepository usuarios, IAccesoRepository accesos, TimeProvider reloj, IOptions<OpcionesCuentas> opciones)
{
    public async Task<Autoridad?> DeAsync(string? usuario, CancellationToken ct = default) =>
        Guid.TryParse(usuario, out var guid) && await usuarios.ObtenerAsync(guid, ct) is { } encontrado
            ? await DeAsync(encontrado, ct)
            : null;

    /// <summary>No puede entrar sin segundo factor ni quitárselo.</summary>
    public async Task<bool> ExigeSegundoFactorAsync(Usuario usuario, CancellationToken ct = default) => ExigeSegundoFactor(await DeAsync(usuario, ct));

    public bool ExigeSegundoFactor(Autoridad autoridad) => opciones.Value.MfaObligatorioAdmin && autoridad.Administra;

    private async Task<Autoridad> DeAsync(Usuario usuario, CancellationToken ct) => new(usuario, await accesos.DeUsuarioAsync(usuario.Guid, ct), reloj.Ahora());
}
