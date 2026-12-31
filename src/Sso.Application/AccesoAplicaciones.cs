using Sso.Application.Puertos;
using Sso.Domain;
using Sso.Domain.Organizacion;
using Sso.Domain.Puertos;

namespace Sso.Application;

/// <summary>Un usuario solo entra en las aplicaciones que tiene asignadas su empresa y, si la aplicación lo exige, con algún rol en ella.</summary>
public class AccesoAplicaciones(IEmpresaRepository empresas, IAplicacionRepository aplicaciones, IRegistroAplicaciones registro, IRolRepository roles, TimeProvider reloj)
{
    /// <summary>Empresa del usuario si puede entrar en la aplicación; si no, null.</summary>
    public async Task<Empresa?> EmpresaConAccesoAsync(Usuario usuario, string clientId, CancellationToken ct = default) =>
        await EmpresaDeAsync(usuario, ct) is { } empresa && await aplicaciones.EstaDisponibleAsync(empresa.Guid, clientId, reloj.Ahora(), ct)
            && (await registro.ObtenerAsync(clientId, ct) is not { ExigeRol: true } || (await roles.DeUsuarioAsync(usuario.Guid, clientId, ct)).Count > 0) ? empresa : null;

    /// <summary>client_id de las aplicaciones en las que puede entrar.</summary>
    public async Task<IReadOnlySet<string>> DisponiblesAsync(Usuario usuario, CancellationToken ct = default) => (await PermitidasAsync(usuario, ct)).Select(a => a.ClientId).ToHashSet();

    /// <summary>Las que se le ofrecen en el inicio: puede entrar en ellas y tienen dirección.</summary>
    public async Task<IReadOnlyList<ClienteOidc>> LanzadorAsync(Usuario usuario, CancellationToken ct = default) => [.. (await PermitidasAsync(usuario, ct)).Where(a => a.InicioUri is not null)];

    private async Task<IReadOnlyList<ClienteOidc>> PermitidasAsync(Usuario usuario, CancellationToken ct)
    {
        if (await EmpresaDeAsync(usuario, ct) is not { } empresa) return [];
        var asignadas = (await aplicaciones.DisponiblesAsync(empresa.Guid, reloj.Ahora(), ct)).Select(a => a.ClientId).ToHashSet();
        if (asignadas.Count == 0) return [];
        var conRol = (await roles.DeUsuarioAsync(usuario.Guid, ct: ct)).Select(r => r.ClienteId).ToHashSet();
        return [.. (await registro.ListarAsync(ct)).Where(a => asignadas.Contains(a.ClientId) && (!a.ExigeRol || conRol.Contains(a.ClientId)))];
    }

    private async Task<Empresa?> EmpresaDeAsync(Usuario usuario, CancellationToken ct) =>
        usuario.Objeto.EmpresaMasCercana is { } objeto ? await empresas.DeObjetoAsync(objeto.Guid, ct) : null;
}
