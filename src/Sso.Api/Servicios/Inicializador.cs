using Artifact.Sso.MySql.Migrations;
using Microsoft.Extensions.Options;
using Sso.Api.Adaptadores;
using Sso.Application;
using Sso.Application.Puertos;
using Sso.Domain;
using Sso.Domain.Puertos;

namespace Sso.Api.Servicios;

/// <summary>Tareas de arranque: scripts SQL, primer administrador y clientes OIDC de la configuración.</summary>
public static class Inicializador
{
    public static async Task InicializarAsync(this WebApplication app)
    {
        await using var ambito = app.Services.CreateAsyncScope();
        var servicios = ambito.ServiceProvider;
        var opciones = servicios.GetRequiredService<IOptions<SsoOptions>>().Value;

        var bd = servicios.GetRequiredService<DataBaseInitializer>();
        // Si arrancan varias instancias a la vez, lo hace una y las demás esperan.
        await bd.EnExclusivaAsync(async () =>
        {
            if (opciones.AplicarMigraciones) bd.Aplicar();
            await servicios.GetRequiredService<SelloAuditoria>().CargarAsync(bd);
            if (!await bd.AuditoriaProtegidaAsync())
                app.Logger.LogWarning("MySQL no impide modificar la auditoría: faltan sus triggers. Los cambios se detectan igualmente. Consulta el README.");
            await CrearAdministradorAsync(servicios, app.Configuration, app.Logger);
            foreach (var cliente in opciones.Clientes)
                await GuardarClienteAsync(servicios.GetRequiredService<IRegistroAplicaciones>(), servicios.GetRequiredService<IRolRepository>(), cliente, opciones.Issuer);
            if (opciones.Issuer is not null) await servicios.GetRequiredService<RegistrarSsoPropio>().EjecutarAsync(opciones.Issuer.AbsoluteUri);
        });
    }

    private static async Task CrearAdministradorAsync(IServiceProvider servicios, IConfiguration cfg, ILogger log)
    {
        var registro = servicios.GetRequiredService<RegistrarUsuario>();
        if (await registro.HayAdministradorAsync()) return;
        if (cfg["SSO_ADMIN_USER"] is not { Length: > 0 } usuario || cfg["SSO_ADMIN_EMAIL"] is not { Length: > 0 } email
            || cfg["SSO_ADMIN_PASSWORD"] is not { Length: > 0 } password)
        {
            log.LogWarning("No hay administradores. Define SSO_ADMIN_USER, SSO_ADMIN_EMAIL y SSO_ADMIN_PASSWORD para crear el primero.");
            return;
        }
        var error = await registro.PrimerAdministradorAsync(usuario, email, password, cfg["SSO_ADMIN_EMPRESA"] ?? "SSO");
        if (error is not null) throw new InvalidOperationException($"No se pudo crear el primer administrador: {error}");
        log.LogInformation("Primer administrador creado.");
    }

    private static async Task GuardarClienteAsync(IRegistroAplicaciones registro, IRolRepository roles, ClienteOptions cliente, Uri? issuer)
    {
        var confidencial = !string.IsNullOrEmpty(cliente.ClientSecret);
        var datos = new DatosCliente
        {
            ClientId = cliente.ClientId, Nombre = cliente.Nombre ?? cliente.ClientId, Confidencial = confidencial, PrimeraParte = cliente.PrimeraParte,
            Introspeccion = cliente.Introspeccion, ClientCredentials = confidencial, Consentimiento = cliente.Consentimiento,
            Scopes = cliente.Scopes.Count > 0 ? cliente.Scopes : ClienteOidc.ScopesDisponibles,
            RedirectUris = cliente.RedirectUris, PostLogoutRedirectUris = cliente.PostLogoutRedirectUris, Audiencias = cliente.Audiencias, LogoutUri = cliente.LogoutUri,
            InicioUri = cliente.InicioUri, ExigeRol = cliente.ExigeRol
        };
        ClienteOidc aplicacion;
        List<RolAplicacion> propios;
        try
        {
            propios = [.. cliente.Roles.Select(r => new RolAplicacion(cliente.ClientId, r))];
            aplicacion = ClienteOidc.Crear(datos);
        }
        catch (DominioException ex)
        {
            throw new InvalidOperationException($"Sso:Clientes, '{cliente.ClientId}': {ex.Message}", ex);
        }
        if (cliente.LogoutUri is not null && issuer is null)
            throw new InvalidOperationException($"Sso:Clientes, '{cliente.ClientId}': LogoutUri requiere definir Sso:Issuer, que firma los avisos.");
        await registro.GuardarAsync(aplicacion, cliente.ClientSecret);
        foreach (var rol in propios) await roles.CrearAsync(rol); // Si ya existe, no hace nada.
    }
}
