using Sso.Application.Puertos;
using Sso.Domain;
using Sso.Domain.Organizacion;
using Sso.Domain.Puertos;

namespace Sso.Application;

/// <summary>Un usuario que puede entrar en una aplicación, con lo que se le cuenta a ella de él.</summary>
/// <param name="Empresa">La que le da el acceso.</param>
/// <param name="Roles">Los que tiene en esa aplicación.</param>
public record AccesoConcedido(Usuario Usuario, Empresa Empresa, IReadOnlyList<string> Roles);

/// <summary>Un usuario solo entra en las aplicaciones que tiene asignadas su empresa y, si la aplicación lo exige, con algún rol en ella.</summary>
public class AccesoAplicaciones(
    IEmpresaRepository empresas,
    IAplicacionRepository aplicaciones,
    IRegistroAplicaciones registro,
    IRolRepository roles,
    TimeProvider reloj
)
{
    /// <summary>Null si no puede entrar en la aplicación.</summary>
    public async Task<AccesoConcedido?> ConsultarAsync(Usuario usuario, string clientId, CancellationToken ct = default)
    {
        if (
            await EmpresaDeAsync(usuario, ct) is not { } empresa
            || !await aplicaciones.EstaDisponibleAsync(empresa.Guid, clientId, reloj.Ahora(), ct)
        )
            return null;
        var propios = await roles.DeUsuarioAsync(usuario.Guid, clientId, ct);
        if (propios.Count == 0 && await registro.ObtenerAsync(clientId, ct) is { ExigeRol: true })
            return null;
        return new(usuario, empresa, [.. propios.Select(r => r.Nombre)]);
    }

    /// <summary>Las que se le ofrecen en el inicio: puede entrar en ellas y tienen dirección.</summary>
    public async Task<IReadOnlyList<ClienteOidc>> LanzadorAsync(Usuario usuario, CancellationToken ct = default) =>
        [.. (await PermitidasAsync(usuario, ct)).Where(a => a.InicioUri is not null)];

    /// <summary>Todas en las que puede entrar.</summary>
    public async Task<IReadOnlyList<ClienteOidc>> PermitidasAsync(Usuario usuario, CancellationToken ct = default)
    {
        if (await EmpresaDeAsync(usuario, ct) is not { } empresa)
            return [];
        var asignadas = (await aplicaciones.DisponiblesAsync(empresa.Guid, reloj.Ahora(), ct)).Select(a => a.ClientId).ToHashSet();
        if (asignadas.Count == 0)
            return [];
        var conRol = (await roles.DeUsuarioAsync(usuario.Guid, ct: ct)).Select(r => r.ClienteId).ToHashSet();
        return
        [
            .. (await registro.ListarAsync(ct)).Where(a => asignadas.Contains(a.ClientId) && (!a.ExigeRol || conRol.Contains(a.ClientId))),
        ];
    }

    private async Task<Empresa?> EmpresaDeAsync(Usuario usuario, CancellationToken ct) =>
        usuario.Objeto.EmpresaMasCercana is { } objeto ? await empresas.DeObjetoAsync(objeto.Guid, ct) : null;
}
