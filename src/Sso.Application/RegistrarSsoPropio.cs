using Sso.Domain.Organizacion;
using Sso.Domain.Puertos;

namespace Sso.Application;

/// <summary>Da de alta este SSO entre los proveedores, para distinguirlo de los externos. Vale para todas las empresas.</summary>
public class RegistrarSsoPropio(IProveedorSsoRepository proveedores, IObjetoRepository objetos)
{
    public async Task EjecutarAsync(string issuer, CancellationToken ct = default)
    {
        if (await proveedores.BuscarAsync(issuer, ct) is not null)
            return;
        proveedores.Agregar(new ProveedorSso(await objetos.TipoAsync(TiposObjeto.ProveedorSso, ct), "SSO", issuer, clientId: null));
        await proveedores.GuardarAsync(ct);
    }
}
