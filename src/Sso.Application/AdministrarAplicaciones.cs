using System.Buffers.Text;
using System.Security.Cryptography;
using Microsoft.Extensions.Logging;
using Sso.Application.Puertos;
using Sso.Domain;
using Sso.Domain.Puertos;

namespace Sso.Application;

/// <param name="Habilitada">Si no, ningún usuario puede entrar en ella.</param>
public record FichaAplicacion(ClienteOidc Cliente, bool Habilitada, IReadOnlyList<RolAplicacion> Roles);

/// <summary>Alta, cambios y baja de aplicaciones y de sus roles. Exige el permiso para gestionarlas: sin él, para quien pregunta no existe ninguna.</summary>
public class AdministrarAplicaciones(
    IRegistroAplicaciones registro,
    IRolRepository roles,
    IAplicacionRepository asignables,
    CierreEnAplicaciones cierre,
    Autorizador autorizador,
    IUnidadDeTrabajo trabajo,
    Auditoria auditoria,
    ILogger<AdministrarAplicaciones> log
)
{
    private const string SinPermiso = "No puedes administrar aplicaciones.";

    public async Task<IReadOnlyList<ClienteOidc>> ListarAsync(Guid admin, CancellationToken ct = default) =>
        await PuedeAsync(admin, ct) ? await registro.ListarAsync(ct) : [];

    public async Task<FichaAplicacion?> FichaAsync(string clientId, Guid admin, CancellationToken ct = default) =>
        await PuedeAsync(admin, ct) && await registro.ObtenerAsync(clientId, ct) is { } cliente
            ? new(cliente, await asignables.BuscarAsync(clientId, ct) is { Enabled: true }, await roles.ListarAsync(clientId, ct))
            : null;

    /// <summary>Las definidas en la configuración se reescriben al arrancar: solo se cambian allí.</summary>
    public bool EsDeConfiguracion(string clientId) => registro.EsDeConfiguracion(clientId);

    /// <summary>Deshabilitada, ningún usuario puede entrar en ella aunque su empresa la tenga asignada. También vale para las de la configuración.</summary>
    public async Task HabilitarAsync(string clientId, bool habilitar, Actor actor, CancellationToken ct = default)
    {
        if (!await PuedeAsync(actor.Guid, ct) || await asignables.BuscarAsync(clientId, ct) is not { } aplicacion)
            return;
        if (habilitar)
            aplicacion.Habilitar();
        else
            aplicacion.Deshabilitar();
        await AuditarAsync(habilitar ? "habilitar" : "deshabilitar", clientId, actor, ct); // Guarda también el cambio.
    }

    /// <summary>Crea o cambia una aplicación. Si estrena secreto lo devuelve: no se podrá recuperar después.</summary>
    public async Task<(string? Error, string? Secreto)> GuardarAsync(
        DatosCliente datos,
        bool nueva,
        Actor actor,
        CancellationToken ct = default
    )
    {
        if (!await PuedeAsync(actor.Guid, ct))
            return (SinPermiso, null);
        ClienteOidc aplicacion;
        try
        {
            aplicacion = ClienteOidc.Crear(datos);
            cierre.Comprobar(aplicacion);
        }
        catch (DominioException ex)
        {
            return (ex.Message, null);
        }
        if (registro.EsDeConfiguracion(aplicacion.ClientId))
            return ("Esta aplicación se define en la configuración del SSO.", null);
        return await trabajo.EnTransaccionAsync<(string?, string?)>(
            async () =>
            {
                var existentes = await registro.ListarAsync(ct);
                var anterior = existentes.SingleOrDefault(a => a.ClientId == aplicacion.ClientId);
                if (nueva && anterior is not null)
                    return ("Ya existe una aplicación con ese client_id.", null);
                if (!nueva && anterior is null)
                    return ("La aplicación no existe.", null);
                if (
                    aplicacion.Audiencias.Except(existentes.Where(a => a.Introspeccion).Select(a => a.ClientId)).FirstOrDefault() is
                    { } audiencia
                )
                    return ($"'{audiencia}' no es una API registrada.", null);

                var secreto = aplicacion.Confidencial && anterior?.Confidencial != true ? NuevoSecreto() : null;
                await registro.GuardarAsync(aplicacion, secreto, ct);
                await AuditarAsync(nueva ? "crear" : "cambiar", aplicacion.ClientId, actor, ct);
                return (null, secreto);
            },
            ct
        );
    }

    /// <summary>El secreto anterior deja de valer al momento. Devuelve null si la aplicación no existe, no tiene o es de la configuración.</summary>
    public async Task<string?> RenovarSecretoAsync(string clientId, Actor actor, CancellationToken ct = default)
    {
        if (!await PuedeAsync(actor.Guid, ct) || registro.EsDeConfiguracion(clientId))
            return null;
        return await trabajo.EnTransaccionAsync(
            async () =>
            {
                if (await registro.ObtenerAsync(clientId, ct) is not { Confidencial: true } aplicacion)
                    return null;
                var secreto = NuevoSecreto();
                await registro.GuardarAsync(aplicacion, secreto, ct);
                await AuditarAsync("renovar-secreto", clientId, actor, ct);
                return secreto;
            },
            ct
        );
    }

    /// <summary>Borra también sus tokens, consentimientos y roles.</summary>
    public async Task<bool> BorrarAsync(string clientId, Actor actor, CancellationToken ct = default)
    {
        if (!await PuedeAsync(actor.Guid, ct) || registro.EsDeConfiguracion(clientId))
            return false;
        return await trabajo.EnTransaccionAsync(
            async () =>
            {
                if (!await registro.BorrarAsync(clientId, ct))
                    return false;
                await AuditarAsync("borrar", clientId, actor, ct);
                return true;
            },
            ct
        );
    }

    /// <summary>Devuelve un error, o null si se creó.</summary>
    public async Task<string?> CrearRolAsync(string clientId, string nombre, Actor actor, CancellationToken ct = default)
    {
        if (!await PuedeAsync(actor.Guid, ct))
            return SinPermiso;
        RolAplicacion rol;
        try
        {
            rol = new RolAplicacion(clientId, nombre);
        }
        catch (DominioException ex)
        {
            return ex.Message;
        }
        return await trabajo.EnTransaccionAsync(
            async () =>
            {
                if (!await roles.CrearAsync(rol, ct))
                    return "La aplicación ya tiene ese rol.";
                await AuditarAsync($"crear-rol {rol.Nombre}", clientId, actor, ct);
                return null;
            },
            ct
        );
    }

    public async Task BorrarRolAsync(string clientId, Guid rol, Actor actor, CancellationToken ct = default)
    {
        if (!await PuedeAsync(actor.Guid, ct))
            return;
        await trabajo.EnTransaccionAsync(
            async () =>
            {
                if (
                    (await roles.ListarAsync(clientId, ct)).SingleOrDefault(r => r.Guid == rol) is not { } existente
                    || !await roles.BorrarAsync(rol, ct)
                )
                    return false;
                await AuditarAsync($"borrar-rol {existente.Nombre}", clientId, actor, ct);
                return true;
            },
            ct
        );
    }

    private async Task<bool> PuedeAsync(Guid admin, CancellationToken ct) =>
        (await autorizador.DeAsync(admin, ct))?.Tiene(Permiso.GestionarAplicaciones) == true;

    private async Task AuditarAsync(string accion, string clientId, Actor actor, CancellationToken ct)
    {
        await auditoria.RegistrarAsync(TipoEvento.AdministracionAplicacion, null, actor, $"{accion}: {clientId}", ct);
        log.LogWarning("Administración: {Accion} en la aplicación {ClientId} por {AdminGuid}", accion, clientId, actor.Guid);
    }

    private static string NuevoSecreto() => Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));
}
