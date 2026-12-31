using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Sso.Application;
using Sso.Domain;

namespace Sso.Api.Servicios;

/// <summary>El usuario tiene el permiso sobre alguna rama y, si se le exige, ha entrado con segundo factor. Los casos de uso comprueban después si la que pide es una de ellas.</summary>
public sealed record RequierePermiso(Permiso Permiso) : IAuthorizationRequirement;

/// <summary>Se consulta en cada petición: un permiso retirado deja de valer al momento.</summary>
public sealed class AutorizacionPermisos(Autorizador autorizador) : AuthorizationHandler<RequierePermiso>
{
    protected override async Task HandleRequirementAsync(AuthorizationHandlerContext contexto, RequierePermiso requisito)
    {
        if (!Guid.TryParse(contexto.User.FindFirstValue(ClaimTypes.NameIdentifier), out var usuario))
            return; // Sin sesión.
        if (await autorizador.DeAsync(usuario) is not { } autoridad || !autoridad.Tiene(requisito.Permiso))
            return;
        if (!autorizador.ExigeSegundoFactor(autoridad) || contexto.User.HasClaim(c => c.Type == Sesion.ClaimMfa))
            contexto.Succeed(requisito);
    }
}
