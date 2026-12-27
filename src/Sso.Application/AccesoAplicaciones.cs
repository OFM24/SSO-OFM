using Sso.Domain;
using Sso.Domain.Organizacion;
using Sso.Domain.Puertos;

namespace Sso.Application;

/// <summary>Un usuario solo entra en las aplicaciones que tiene asignadas su empresa.</summary>
public class AccesoAplicaciones(IEmpresaRepository empresas, IAplicacionRepository aplicaciones, TimeProvider reloj)
{
    /// <summary>Empresa del usuario si puede entrar en la aplicación; si no, null.</summary>
    public async Task<Empresa?> EmpresaConAccesoAsync(Usuario usuario, string clientId, CancellationToken ct = default) =>
        await EmpresaDeAsync(usuario, ct) is { } empresa && await aplicaciones.EstaDisponibleAsync(empresa.Guid, clientId, reloj.Ahora(), ct) ? empresa : null;

    /// <summary>client_id de las aplicaciones en las que puede entrar.</summary>
    public async Task<IReadOnlySet<string>> DisponiblesAsync(Usuario usuario, CancellationToken ct = default) =>
        await EmpresaDeAsync(usuario, ct) is { } empresa
            ? (await aplicaciones.DisponiblesAsync(empresa.Guid, reloj.Ahora(), ct)).Select(a => a.ClientId).OfType<string>().ToHashSet()
            : new HashSet<string>();

    private async Task<Empresa?> EmpresaDeAsync(Usuario usuario, CancellationToken ct) =>
        usuario.Objeto.EmpresaMasCercana is { } objeto ? await empresas.DeObjetoAsync(objeto.Guid, ct) : null;
}
