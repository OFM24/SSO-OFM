using System.Buffers.Text;
using System.Security.Cryptography;
using Microsoft.Extensions.Logging;
using Sso.Application.Puertos;
using Sso.Domain;
using Sso.Domain.Puertos;

namespace Sso.Application;

/// <summary>Alta, cambios y baja de aplicaciones y de sus roles por un administrador.</summary>
public class AdministrarAplicaciones(IRegistroAplicaciones registro, IRolRepository roles, IAplicacionRepository asignables, Auditoria auditoria, ILogger<AdministrarAplicaciones> log)
{
    public Task<IReadOnlyList<ClienteOidc>> ListarAsync(CancellationToken ct = default) => registro.ListarAsync(ct);
    public Task<ClienteOidc?> ObtenerAsync(string clientId, CancellationToken ct = default) => registro.ObtenerAsync(clientId, ct);
    public Task<IReadOnlyList<RolAplicacion>> RolesAsync(string? clientId = null, CancellationToken ct = default) => roles.ListarAsync(clientId, ct);

    /// <summary>Las definidas en la configuración se reescriben al arrancar: solo se cambian allí.</summary>
    public bool EsDeConfiguracion(string clientId) => registro.EsDeConfiguracion(clientId);

    public async Task<bool> EstaHabilitadaAsync(string clientId, CancellationToken ct = default) => await asignables.BuscarAsync(clientId, ct) is { Enabled: true };

    /// <summary>Deshabilitada, ningún usuario puede entrar en ella aunque su empresa la tenga asignada. También vale para las de la configuración.</summary>
    public async Task HabilitarAsync(string clientId, bool habilitar, string? admin, ContextoAcceso contexto, CancellationToken ct = default)
    {
        if (await asignables.BuscarAsync(clientId, ct) is not { } aplicacion) return;
        if (habilitar) aplicacion.Habilitar();
        else aplicacion.Deshabilitar();
        await AuditarAsync(habilitar ? "habilitar" : "deshabilitar", clientId, admin, contexto, ct); // Guarda también el cambio.
    }

    /// <summary>Crea o cambia una aplicación. Si estrena secreto lo devuelve: no se podrá recuperar después.</summary>
    public async Task<(string? Error, string? Secreto)> GuardarAsync(DatosCliente datos, bool nueva, string? admin, ContextoAcceso contexto, CancellationToken ct = default)
    {
        ClienteOidc aplicacion;
        try
        {
            aplicacion = ClienteOidc.Crear(datos);
        }
        catch (DominioException ex)
        {
            return (ex.Message, null);
        }
        if (registro.EsDeConfiguracion(aplicacion.ClientId)) return ("Esta aplicación se define en la configuración del SSO.", null);
        var existentes = await registro.ListarAsync(ct);
        var anterior = existentes.SingleOrDefault(a => a.ClientId == aplicacion.ClientId);
        if (nueva && anterior is not null) return ("Ya existe una aplicación con ese client_id.", null);
        if (!nueva && anterior is null) return ("La aplicación no existe.", null);
        if (aplicacion.Audiencias.Except(existentes.Where(a => a.Introspeccion).Select(a => a.ClientId)).FirstOrDefault() is { } audiencia)
            return ($"'{audiencia}' no es una API registrada.", null);

        var secreto = aplicacion.Confidencial && anterior?.Confidencial != true ? NuevoSecreto() : null;
        await registro.GuardarAsync(aplicacion, secreto, ct);
        await AuditarAsync(nueva ? "crear" : "cambiar", aplicacion.ClientId, admin, contexto, ct);
        return (null, secreto);
    }

    /// <summary>El secreto anterior deja de valer al momento. Devuelve null si la aplicación no existe, no tiene o es de la configuración.</summary>
    public async Task<string?> RenovarSecretoAsync(string clientId, string? admin, ContextoAcceso contexto, CancellationToken ct = default)
    {
        if (registro.EsDeConfiguracion(clientId) || await registro.ObtenerAsync(clientId, ct) is not { Confidencial: true } aplicacion) return null;
        var secreto = NuevoSecreto();
        await registro.GuardarAsync(aplicacion, secreto, ct);
        await AuditarAsync("renovar-secreto", clientId, admin, contexto, ct);
        return secreto;
    }

    /// <summary>Borra también sus tokens, consentimientos y roles.</summary>
    public async Task<bool> BorrarAsync(string clientId, string? admin, ContextoAcceso contexto, CancellationToken ct = default)
    {
        if (registro.EsDeConfiguracion(clientId) || !await registro.BorrarAsync(clientId, ct)) return false;
        await AuditarAsync("borrar", clientId, admin, contexto, ct);
        return true;
    }

    /// <summary>Devuelve un error, o null si se creó.</summary>
    public async Task<string?> CrearRolAsync(string clientId, string nombre, string? admin, ContextoAcceso contexto, CancellationToken ct = default)
    {
        try
        {
            var rol = new RolAplicacion(clientId, nombre);
            if (!await roles.CrearAsync(rol, ct)) return "La aplicación ya tiene ese rol.";
            await AuditarAsync($"crear-rol {rol.Nombre}", clientId, admin, contexto, ct);
            return null;
        }
        catch (DominioException ex)
        {
            return ex.Message;
        }
    }

    public async Task BorrarRolAsync(string clientId, Guid rol, string? admin, ContextoAcceso contexto, CancellationToken ct = default)
    {
        if ((await roles.ListarAsync(clientId, ct)).SingleOrDefault(r => r.Guid == rol) is not { } existente) return;
        if (await roles.BorrarAsync(rol, ct)) await AuditarAsync($"borrar-rol {existente.Nombre}", clientId, admin, contexto, ct);
    }

    private async Task AuditarAsync(string accion, string clientId, string? admin, ContextoAcceso contexto, CancellationToken ct)
    {
        await auditoria.RegistrarAsync(TipoEvento.AdministracionAplicacion, null, contexto, $"{accion}: {clientId}", actor: admin, ct: ct);
        log.LogWarning("Administración: {Accion} en la aplicación {ClientId} por {AdminGuid}", accion, clientId, admin);
    }

    private static string NuevoSecreto() => Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));
}
