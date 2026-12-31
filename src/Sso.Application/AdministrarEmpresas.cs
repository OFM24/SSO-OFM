using Microsoft.Extensions.Logging;
using Sso.Domain;
using Sso.Domain.Organizacion;
using Sso.Domain.Puertos;

namespace Sso.Application;

/// <param name="Aplicaciones">Vacío si quien pregunta no puede asignarlas.</param>
public record FichaEmpresa(
    Empresa Empresa,
    bool PuedeGestionar,
    bool PuedeMover,
    IReadOnlyList<Aplicacion> Aplicaciones,
    IReadOnlySet<Guid> Asignadas
);

/// <summary>Alta y cambios de empresas y filiales. Cada administrador ve y cambia solo las de sus ramas; lo demás, para él, no existe.</summary>
public class AdministrarEmpresas(
    IEmpresaRepository empresas,
    IObjetoRepository objetos,
    IAplicacionRepository aplicaciones,
    Autorizador autorizador,
    IUnidadDeTrabajo trabajo,
    Auditoria auditoria,
    TimeProvider reloj,
    ILogger<AdministrarEmpresas> log
)
{
    private const string NoExiste = "La empresa no existe.";

    public async Task<IReadOnlyList<Empresa>> ListarAsync(
        Guid admin,
        Permiso permiso = Permiso.VerEmpresas,
        CancellationToken ct = default
    ) => await autorizador.DeAsync(admin, ct) is { } autoridad ? await empresas.ListarAsync(autoridad.Ramas(permiso), ct) : [];

    public async Task<FichaEmpresa?> FichaAsync(Guid guid, Guid admin, CancellationToken ct = default)
    {
        if (await BuscarAsync(guid, admin, Permiso.VerEmpresas, ct) is not var (autoridad, empresa))
            return null;
        var asigna = autoridad.Puede(Permiso.GestionarAplicaciones, empresa.Objeto);
        var ahora = reloj.Ahora();
        return new FichaEmpresa(
            empresa,
            autoridad.Puede(Permiso.GestionarEmpresas, empresa.Objeto),
            autoridad.Puede(Permiso.GestionarEmpresas, empresa.Objeto.Padre),
            asigna ? await aplicaciones.ListarAsync(ct) : [],
            asigna
                ? (await aplicaciones.AsignacionesAsync(guid, ct))
                    .Where(a => a.EstaVigente(ahora))
                    .Select(a => a.AplicacionGuid)
                    .ToHashSet()
                : new HashSet<Guid>()
        );
    }

    /// <param name="matriz">Nulo para crear una raíz, que exige un rol global.</param>
    public Task<(string? Error, Guid Empresa)> CrearAsync(
        string razonSocial,
        string? identificador,
        Guid? matriz,
        Actor actor,
        CancellationToken ct = default
    ) =>
        IntentarAsync(
            async () =>
            {
                var superior = await MatrizAsync(matriz, actor.Guid, ct);
                var empresa = new Empresa(await objetos.TipoAsync(TiposObjeto.Empresa, ct), razonSocial, Leer(identificador), superior);
                empresas.Agregar(empresa);
                await GuardarAsync("crear", empresa, actor, ct);
                return empresa.Guid;
            },
            ct
        );

    public Task<(string? Error, Guid Empresa)> CambiarAsync(
        Guid guid,
        string razonSocial,
        string? identificador,
        Actor actor,
        CancellationToken ct = default
    ) =>
        IntentarAsync(
            async () =>
            {
                var (_, empresa) = await GestionableAsync(guid, actor.Guid, ct);
                empresa.Cambiar(razonSocial, Leer(identificador));
                await GuardarAsync("cambiar", empresa, actor, ct);
                return guid;
            },
            ct
        );

    /// <summary>Se lleva toda su rama. Hay que administrar tanto el lugar del que sale como el de destino.</summary>
    public Task<(string? Error, Guid Empresa)> MoverAsync(Guid guid, Guid? matriz, Actor actor, CancellationToken ct = default) =>
        BloqueandoElArbolAsync(
            () =>
                IntentarAsync(
                    async () =>
                    {
                        var (autoridad, empresa) = await GestionableAsync(guid, actor.Guid, ct);
                        if (!autoridad.Puede(Permiso.GestionarEmpresas, empresa.Objeto.Padre))
                            throw new DominioException("No puedes mover esta empresa: no administras su matriz.");
                        var destino = await MatrizAsync(matriz, actor.Guid, ct);
                        empresa.CambiarMatriz(destino);
                        await GuardarAsync($"mover a {destino?.RazonSocial ?? "la raíz"}", empresa, actor, ct);
                        return guid;
                    },
                    ct
                ),
            ct
        );

    /// <summary>Al deshabilitarla, nadie de su rama puede entrar; al habilitarla, todo vuelve a como estaba.</summary>
    public Task<(string? Error, Guid Empresa)> HabilitarAsync(Guid guid, bool habilitar, Actor actor, CancellationToken ct = default) =>
        IntentarAsync(
            async () =>
            {
                var (autoridad, empresa) = await GestionableAsync(guid, actor.Guid, ct);
                // Así siempre queda alguien que pueda volver a habilitarla.
                if (!habilitar && autoridad.Usuario.Objeto.EstaEn(empresa.ObjetoGuid))
                    throw new DominioException("No puedes deshabilitar una empresa de la que tú dependes.");
                if (habilitar)
                    empresa.Objeto.Habilitar();
                else
                    empresa.Objeto.Deshabilitar();
                await GuardarAsync(habilitar ? "habilitar" : "deshabilitar", empresa, actor, ct);
                return guid;
            },
            ct
        );

    /// <summary>Deja a la empresa exactamente con estas aplicaciones. Sus filiales no las heredan.</summary>
    public Task<(string? Error, Guid Empresa)> EstablecerAplicacionesAsync(
        Guid guid,
        IReadOnlyCollection<Guid> elegidas,
        Actor actor,
        CancellationToken ct = default
    ) =>
        IntentarAsync(
            async () =>
            {
                if (await BuscarAsync(guid, actor.Guid, Permiso.GestionarAplicaciones, ct) is not var (_, empresa))
                    throw new DominioException(NoExiste);
                var existentes = (await aplicaciones.ListarAsync(ct)).Where(a => elegidas.Contains(a.Guid)).ToList();
                var ahora = reloj.Ahora();
                var actuales = await aplicaciones.AsignacionesAsync(guid, ct);
                var seMantienen = actuales.Where(a => a.EstaVigente(ahora) && elegidas.Contains(a.AplicacionGuid)).ToList();
                foreach (var asignacion in actuales.Except(seMantienen))
                    aplicaciones.Retirar(asignacion);
                foreach (var aplicacion in existentes.ExceptBy(seMantienen.Select(a => a.AplicacionGuid), a => a.Guid))
                    aplicaciones.Asignar(new EmpresaAplicacion(guid, aplicacion.Guid, ahora));
                await GuardarAsync(
                    $"aplicaciones [{string.Join(", ", existentes.Select(a => a.ClientId ?? a.Nombre))}]",
                    empresa,
                    actor,
                    ct
                );
                return guid;
            },
            ct
        );

    private async Task<(Autoridad, Empresa)?> BuscarAsync(Guid guid, Guid admin, Permiso permiso, CancellationToken ct) =>
        await autorizador.DeAsync(admin, ct) is { } autoridad
        && await empresas.ObtenerAsync(guid, ct) is { } empresa
        && autoridad.Puede(permiso, empresa.Objeto)
            ? (autoridad, empresa)
            : null;

    private async Task<(Autoridad Autoridad, Empresa Empresa)> GestionableAsync(Guid guid, Guid admin, CancellationToken ct) =>
        await BuscarAsync(guid, admin, Permiso.GestionarEmpresas, ct) ?? throw new DominioException(NoExiste);

    private async Task<Empresa?> MatrizAsync(Guid? guid, Guid admin, CancellationToken ct)
    {
        if (guid is { } matriz)
            return (await GestionableAsync(matriz, admin, ct)).Empresa;
        return (await autorizador.DeAsync(admin, ct))?.Puede(Permiso.GestionarEmpresas, null) == true
            ? null
            : throw new DominioException("Elige la empresa de la que depende.");
    }

    private static IdentificadorFiscal? Leer(string? texto) => string.IsNullOrWhiteSpace(texto) ? null : IdentificadorFiscal.Crear(texto);

    private async Task GuardarAsync(string accion, Empresa empresa, Actor actor, CancellationToken ct)
    {
        await empresas.GuardarAsync(ct); // Antes de auditar: puede que otra empresa tenga ya ese identificador fiscal.
        await auditoria.RegistrarAsync(
            TipoEvento.AdministracionEmpresa,
            null,
            actor,
            $"{accion}: {empresa.RazonSocial} ({empresa.Guid})",
            ct
        );
        log.LogWarning("Administración: {Accion} sobre la empresa {EmpresaGuid} por {AdminGuid}", accion, empresa.Guid, actor.Guid);
    }

    /// <summary>El bloqueo rodea a la transacción: soltarlo antes de confirmarla dejaría a otro decidir con el árbol anterior.</summary>
    private async Task<T> BloqueandoElArbolAsync<T>(Func<Task<T>> accion, CancellationToken ct)
    {
        await using var bloqueo = await objetos.BloquearArbolAsync(ct); // Descarta lo leído antes.
        return await accion();
    }

    /// <summary>El cambio y su auditoría se guardan juntos. Un dato que no cumple las reglas lo deshace todo y se devuelve como error.</summary>
    private async Task<(string? Error, Guid Empresa)> IntentarAsync(Func<Task<Guid>> accion, CancellationToken ct)
    {
        try
        {
            return (null, await trabajo.EnTransaccionAsync(accion, ct));
        }
        catch (DominioException ex)
        {
            return (ex.Message, default);
        }
    }
}
