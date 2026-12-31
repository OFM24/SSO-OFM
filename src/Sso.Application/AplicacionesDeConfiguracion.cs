using Sso.Application.Puertos;
using Sso.Domain;
using Sso.Domain.Puertos;

namespace Sso.Application;

/// <summary>Registra al arrancar las aplicaciones que define la configuración. No pide permisos ni lo audita: no lo hace ningún usuario.</summary>
public class AplicacionesDeConfiguracion(
    IRegistroAplicaciones registro,
    IRolRepository roles,
    CierreEnAplicaciones cierre,
    IUnidadDeTrabajo trabajo
)
{
    /// <summary>Crea la aplicación o la deja como se indica, y crea los roles que le falten.</summary>
    /// <exception cref="DominioException">Algún dato no es válido.</exception>
    public async Task GuardarAsync(DatosCliente datos, string? secreto, IEnumerable<string> nombresDeRoles, CancellationToken ct = default)
    {
        var aplicacion = ClienteOidc.Crear(datos);
        cierre.Comprobar(aplicacion);
        List<RolAplicacion> propios = [.. nombresDeRoles.Select(r => new RolAplicacion(aplicacion.ClientId, r))];
        await trabajo.EnTransaccionAsync(
            async () =>
            {
                await registro.GuardarAsync(aplicacion, secreto, ct);
                foreach (var rol in propios)
                    await roles.CrearAsync(rol, ct); // Si ya existe, no hace nada.
                return true;
            },
            ct
        );
    }
}
