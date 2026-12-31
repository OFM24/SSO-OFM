using System.Collections.Immutable;
using System.Security.Claims;
using OpenIddict.Abstractions;
using Sso.Application;
using Sso.Application.Puertos;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Sso.Api.Adaptadores;

/// <summary>Los guarda como autorizaciones permanentes de OpenIddict.</summary>
public class Consentimientos(
    IOpenIddictAuthorizationManager autorizaciones,
    IOpenIddictApplicationManager clientes,
    IOpenIddictTokenManager tokens
) : IConsentimientos
{
    public async Task<string?> BuscarAsync(Guid usuario, string clientId, IEnumerable<string> scopes, CancellationToken ct = default)
    {
        await foreach (
            var autorizacion in autorizaciones.FindAsync(
                usuario.ToString(),
                await IdAsync(clientId, ct),
                Statuses.Valid,
                AuthorizationTypes.Permanent,
                scopes.ToImmutableArray(),
                ct
            )
        )
            return await autorizaciones.GetIdAsync(autorizacion, ct);
        return null;
    }

    public async Task ConcederAsync(Guid usuario, string clientId, IEnumerable<string> scopes, CancellationToken ct = default)
    {
        var identidad = new ClaimsIdentity("sso", Claims.Name, Claims.Role);
        identidad.SetClaim(Claims.Subject, usuario.ToString());
        await autorizaciones.CreateAsync(
            identidad,
            usuario.ToString(),
            (await IdAsync(clientId, ct))!,
            AuthorizationTypes.Permanent,
            scopes.ToImmutableArray(),
            ct
        );
    }

    public async Task<IReadOnlyList<Consentimiento>> ListarAsync(Guid usuario, CancellationToken ct = default)
    {
        var lista = new List<Consentimiento>();
        await foreach (var autorizacion in VigentesAsync(usuario, null, ct))
        {
            if (await clientes.FindByIdAsync((await autorizaciones.GetApplicationIdAsync(autorizacion, ct))!, ct) is not { } cliente)
                continue;
            var clientId = (await clientes.GetClientIdAsync(cliente, ct))!;
            lista.Add(
                new(
                    clientId,
                    await clientes.GetDisplayNameAsync(cliente, ct) ?? clientId,
                    await autorizaciones.GetScopesAsync(autorizacion, ct),
                    await autorizaciones.GetCreationDateAsync(autorizacion, ct)
                )
            );
        }
        return
        [
            .. lista
                .GroupBy(c => c.ClientId)
                .Select(g => g.First() with { Scopes = [.. g.SelectMany(c => c.Scopes).Distinct()], Fecha = g.Max(c => c.Fecha) }),
        ];
    }

    public async Task<bool> RetirarAsync(Guid usuario, string clientId, CancellationToken ct = default)
    {
        if (await IdAsync(clientId, ct) is not { } cliente)
            return false;
        var vigentes = new List<object>();
        await foreach (var autorizacion in VigentesAsync(usuario, cliente, ct))
            vigentes.Add(autorizacion);
        foreach (var autorizacion in vigentes)
        {
            await autorizaciones.TryRevokeAsync(autorizacion, ct);
            await tokens.RevokeByAuthorizationIdAsync((await autorizaciones.GetIdAsync(autorizacion, ct))!, ct);
        }
        return vigentes.Count > 0;
    }

    private IAsyncEnumerable<object> VigentesAsync(Guid usuario, string? cliente, CancellationToken ct) =>
        autorizaciones.FindAsync(usuario.ToString(), cliente, Statuses.Valid, AuthorizationTypes.Permanent, null, ct);

    private async Task<string?> IdAsync(string clientId, CancellationToken ct) =>
        await clientes.FindByClientIdAsync(clientId, ct) is { } cliente ? await clientes.GetIdAsync(cliente, ct) : null;

    public static string Describir(string scope) =>
        scope switch
        {
            "profile" => "Tu nombre de usuario y tu empresa",
            "email" => "Tu dirección de email",
            "roles" => "Tus roles",
            ClienteOidc.AccesoSinConexion => "Mantener el acceso cuando no estés usando la aplicación",
            _ => scope,
        };
}
