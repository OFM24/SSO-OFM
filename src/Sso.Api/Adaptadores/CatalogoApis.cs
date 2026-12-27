using Microsoft.Extensions.Options;
using Sso.Application.Puertos;

namespace Sso.Api.Adaptadores;

/// <summary>Son las que pueden validar tokens en /connect/introspect.</summary>
public class CatalogoApis(IOptions<SsoOptions> opciones) : ICatalogoApis
{
    public IReadOnlyList<ApiDisponible> Listar() =>
        [.. opciones.Value.Clientes.Where(c => c.Introspeccion).Select(c => new ApiDisponible(c.ClientId, c.Nombre ?? c.ClientId))];
}
