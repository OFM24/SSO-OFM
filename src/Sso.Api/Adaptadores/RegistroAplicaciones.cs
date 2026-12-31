using System.Text.Json;
using Microsoft.Extensions.Options;
using OpenIddict.Abstractions;
using Sso.Api.Servicios;
using Sso.Application;
using Sso.Application.Puertos;
using Sso.Domain.Puertos;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Sso.Api.Adaptadores;

/// <summary>Traduce entre <see cref="ClienteOidc"/> y los clientes de OpenIddict, que guarda el secreto como hash.</summary>
public class RegistroAplicaciones(IOpenIddictApplicationManager manager, IAplicacionRepository asignables, IOptions<SsoOptions> opciones)
    : IRegistroAplicaciones
{
    private const string PropiedadAudiencias = "sso:audiencias";
    private const string PropiedadLogout = "sso:logout_uri";
    private const string PropiedadInicio = "sso:inicio_uri";
    private const string PropiedadExigeRol = "sso:exige_rol";

    public async Task<IReadOnlyList<ClienteOidc>> ListarAsync(CancellationToken ct = default)
    {
        var lista = new List<ClienteOidc>();
        await foreach (var cliente in manager.ListAsync(cancellationToken: ct))
            lista.Add(await LeerAsync(cliente, ct));
        return [.. lista.OrderBy(a => a.Nombre, StringComparer.CurrentCultureIgnoreCase)];
    }

    public async Task<ClienteOidc?> ObtenerAsync(string clientId, CancellationToken ct = default) =>
        await manager.FindByClientIdAsync(clientId, ct) is { } cliente ? await LeerAsync(cliente, ct) : null;

    public bool EsDeConfiguracion(string clientId) => opciones.Value.Clientes.Any(c => c.ClientId == clientId);

    public async Task<bool> BorrarAsync(string clientId, CancellationToken ct = default)
    {
        if (await manager.FindByClientIdAsync(clientId, ct) is not { } cliente)
            return false;
        await manager.DeleteAsync(cliente, ct);
        return true;
    }

    public async Task GuardarAsync(ClienteOidc aplicacion, string? secreto, CancellationToken ct = default)
    {
        var existente = await manager.FindByClientIdAsync(aplicacion.ClientId, ct);
        var descriptor = new OpenIddictApplicationDescriptor();
        if (existente is not null)
            await manager.PopulateAsync(descriptor, existente, ct); // Conserva el hash del secreto.
        descriptor.ClientId = aplicacion.ClientId;
        descriptor.ClientSecret = aplicacion.Confidencial ? secreto ?? descriptor.ClientSecret : null;
        descriptor.ClientType = aplicacion.Confidencial ? ClientTypes.Confidential : ClientTypes.Public;
        descriptor.ConsentType = aplicacion.Consentimiento ? ConsentTypes.Explicit : ConsentTypes.Implicit;
        descriptor.DisplayName = aplicacion.Nombre;

        descriptor.Permissions.Clear();
        descriptor.Requirements.Clear();
        descriptor.Permissions.UnionWith([Permissions.Endpoints.Token, Permissions.Endpoints.Revocation]);
        if (aplicacion.RedirectUris.Count > 0 || aplicacion.PrimeraParte)
        {
            descriptor.Permissions.UnionWith([
                Permissions.Endpoints.Authorization,
                Permissions.Endpoints.EndSession,
                Permissions.GrantTypes.AuthorizationCode,
                Permissions.ResponseTypes.Code,
            ]);
            // El protocolo no trata offline_access como un scope más: lo autoriza el permiso de refresco.
            descriptor.Permissions.UnionWith(
                aplicacion.Scopes.Select(s =>
                    s == ClienteOidc.AccesoSinConexion ? Permissions.GrantTypes.RefreshToken : Permissions.Prefixes.Scope + s
                )
            );
            descriptor.Requirements.Add(Requirements.Features.ProofKeyForCodeExchange);
        }
        if (aplicacion.Introspeccion)
            descriptor.Permissions.Add(Permissions.Endpoints.Introspection);
        if (aplicacion.PrimeraParte)
            descriptor.Permissions.Add(AuthorizeChallenge.Permiso);
        if (aplicacion.ClientCredentials)
            descriptor.Permissions.Add(Permissions.GrantTypes.ClientCredentials);

        descriptor.RedirectUris.Clear();
        descriptor.RedirectUris.UnionWith(aplicacion.RedirectUris.Select(u => new Uri(u)));
        descriptor.PostLogoutRedirectUris.Clear();
        descriptor.PostLogoutRedirectUris.UnionWith(aplicacion.PostLogoutRedirectUris.Select(u => new Uri(u)));
        descriptor.Properties[PropiedadAudiencias] = JsonSerializer.SerializeToElement(aplicacion.Audiencias);
        descriptor.Properties[PropiedadLogout] = JsonSerializer.SerializeToElement(aplicacion.LogoutUri);
        descriptor.Properties[PropiedadInicio] = JsonSerializer.SerializeToElement(aplicacion.InicioUri);
        descriptor.Properties[PropiedadExigeRol] = JsonSerializer.SerializeToElement(aplicacion.ExigeRol);

        if (existente is null)
            await manager.CreateAsync(descriptor, ct);
        else
            await manager.UpdateAsync(existente, descriptor, ct);
        await asignables.RegistrarAsync(aplicacion.ClientId, aplicacion.Nombre, ct); // Para poder asignarla a empresas.
    }

    private async Task<ClienteOidc> LeerAsync(object cliente, CancellationToken ct)
    {
        var d = new OpenIddictApplicationDescriptor();
        await manager.PopulateAsync(d, cliente, ct);
        T? Propiedad<T>(string nombre) => d.Properties.TryGetValue(nombre, out var valor) ? valor.Deserialize<T>() : default;
        return ClienteOidc.Restaurar(
            new DatosCliente
            {
                ClientId = d.ClientId!,
                Nombre = d.DisplayName ?? d.ClientId!,
                Confidencial = d.ClientType == ClientTypes.Confidential,
                PrimeraParte = d.Permissions.Contains(AuthorizeChallenge.Permiso),
                Introspeccion = d.Permissions.Contains(Permissions.Endpoints.Introspection),
                ClientCredentials = d.Permissions.Contains(Permissions.GrantTypes.ClientCredentials),
                Consentimiento = d.ConsentType == ConsentTypes.Explicit,
                Scopes =
                [
                    .. ClienteOidc.ScopesDisponibles.Where(s =>
                        d.Permissions.Contains(
                            s == ClienteOidc.AccesoSinConexion ? Permissions.GrantTypes.RefreshToken : Permissions.Prefixes.Scope + s
                        )
                    ),
                ],
                RedirectUris = [.. d.RedirectUris.Select(u => u.OriginalString)],
                PostLogoutRedirectUris = [.. d.PostLogoutRedirectUris.Select(u => u.OriginalString)],
                Audiencias = Propiedad<string[]>(PropiedadAudiencias) ?? [],
                LogoutUri = Propiedad<string>(PropiedadLogout),
                InicioUri = Propiedad<string>(PropiedadInicio),
                ExigeRol = Propiedad<bool>(PropiedadExigeRol),
            }
        );
    }
}
