using Artifact.Sso.MySql.Entities;
using Artifact.Sso.MySql.Migrations;
using Artifact.Sso.MySql.Repositories;
using Microsoft.Extensions.Options;
using OpenIddict.Abstractions;
using static OpenIddict.Abstractions.OpenIddictConstants;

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
            await CrearAdministradorAsync(servicios, app.Configuration, app.Logger);
            foreach (var cliente in opciones.Clientes)
                await GuardarClienteAsync(servicios.GetRequiredService<IOpenIddictApplicationManager>(), cliente);
        });
    }

    private static async Task CrearAdministradorAsync(IServiceProvider servicios, IConfiguration cfg, ILogger log)
    {
        if (await servicios.GetRequiredService<IUsuarioRepository>().HayAdministradorAsync()) return;
        if (cfg["SSO_ADMIN_USER"] is not { Length: > 0 } usuario || cfg["SSO_ADMIN_EMAIL"] is not { Length: > 0 } email
            || cfg["SSO_ADMIN_PASSWORD"] is not { Length: > 0 } password)
        {
            log.LogWarning("No hay administradores. Define SSO_ADMIN_USER, SSO_ADMIN_EMAIL y SSO_ADMIN_PASSWORD para crear el primero.");
            return;
        }
        var error = await servicios.GetRequiredService<CuentaService>()
            .RegistrarAsync(usuario, email, password, cfg["SSO_ADMIN_EMPRESA"] ?? "SSO", Rol.AdminId, verificado: true);
        if (error is not null) throw new InvalidOperationException($"No se pudo crear el primer administrador: {error}");
        log.LogInformation("Primer administrador creado.");
    }

    private static async Task GuardarClienteAsync(IOpenIddictApplicationManager manager, ClienteOptions cliente)
    {
        var confidencial = !string.IsNullOrEmpty(cliente.ClientSecret);
        if (cliente.Introspeccion && !confidencial)
            throw new InvalidOperationException($"El cliente '{cliente.ClientId}' necesita ClientSecret para usar la introspección.");
        var descriptor = new OpenIddictApplicationDescriptor
        {
            ClientId = cliente.ClientId,
            ClientSecret = confidencial ? cliente.ClientSecret : null,
            ClientType = confidencial ? ClientTypes.Confidential : ClientTypes.Public,
            ConsentType = ConsentTypes.Implicit,
            DisplayName = cliente.Nombre ?? cliente.ClientId,
            Permissions = { Permissions.Endpoints.Token, Permissions.Endpoints.Revocation }
        };
        if (cliente.RedirectUris.Count > 0 || cliente.PrimeraParte)
        {
            descriptor.Permissions.UnionWith([
                Permissions.Endpoints.Authorization, Permissions.Endpoints.EndSession,
                Permissions.GrantTypes.AuthorizationCode, Permissions.GrantTypes.RefreshToken, Permissions.ResponseTypes.Code,
                Permissions.Scopes.Email, Permissions.Scopes.Profile, Permissions.Scopes.Roles
            ]);
            descriptor.Requirements.Add(Requirements.Features.ProofKeyForCodeExchange);
        }
        if (cliente.Introspeccion) descriptor.Permissions.Add(Permissions.Endpoints.Introspection);
        if (cliente.PrimeraParte) descriptor.Permissions.Add(AuthorizeChallenge.Permiso);
        if (confidencial) descriptor.Permissions.Add(Permissions.GrantTypes.ClientCredentials);
        descriptor.RedirectUris.UnionWith(cliente.RedirectUris.Select(u => new Uri(u)));
        descriptor.PostLogoutRedirectUris.UnionWith(cliente.PostLogoutRedirectUris.Select(u => new Uri(u)));

        if (await manager.FindByClientIdAsync(cliente.ClientId) is { } existente) await manager.UpdateAsync(existente, descriptor);
        else await manager.CreateAsync(descriptor);
    }
}
