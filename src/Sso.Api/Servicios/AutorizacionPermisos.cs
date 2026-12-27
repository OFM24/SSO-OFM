using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Sso.Application;
using Sso.Domain;

namespace Sso.Api.Servicios;

/// <summary>El usuario tiene el permiso sobre alguna rama. Los casos de uso comprueban después si la que pide es una de ellas.</summary>
public sealed record RequierePermiso(Permiso Permiso) : IAuthorizationRequirement;

/// <summary>Se consulta en cada petición: un permiso retirado deja de valer al momento.</summary>
public sealed class AutorizacionPermisos(Autorizador autorizador) : AuthorizationHandler<RequierePermiso>
{
    protected override async Task HandleRequirementAsync(AuthorizationHandlerContext contexto, RequierePermiso requisito)
    {
        if ((await autorizador.DeAsync(contexto.User.FindFirstValue(ClaimTypes.NameIdentifier)))?.Tiene(requisito.Permiso) == true) contexto.Succeed(requisito);
    }
}
