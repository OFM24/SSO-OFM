using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Sso.Application;
using Sso.Domain;
using Sso.Domain.Organizacion;

namespace Sso.Api.Pages.Admin;

[Authorize(nameof(Permiso.VerUsuarios))]
public class UsuarioModel(AdministrarUsuarios casos, AdministrarPermisos permisos, ConsultarUsuarios consulta, AdministrarEmpresas empresas)
    : PaginaAdmin
{
    [BindProperty(SupportsGet = true)]
    public Guid Guid { get; set; }

    [BindProperty]
    public CodigoRol? Rol { get; set; }

    [BindProperty]
    public List<Guid> RolesAplicacion { get; set; } = [];

    [BindProperty]
    public Guid Empresa { get; set; }

    /// <summary>Último día en que vale el acceso, incluido.</summary>
    [BindProperty]
    public DateOnly? Hasta { get; set; }
    public FichaUsuario Ficha { get; private set; } = null!;
    public string? Error { get; private set; }

    /// <summary>Aquellas a las que se le puede asignar.</summary>
    public IReadOnlyList<Empresa> Empresas { get; private set; } = [];

    public async Task<IActionResult> OnGetAsync(CancellationToken ct)
    {
        if (await consulta.FichaAsync(Guid, Admin, ct) is not { } ficha)
            return NotFound();
        Ficha = ficha;
        if (ficha.PuedeGestionar)
            Empresas = await empresas.ListarAsync(Admin, Permiso.GestionarUsuarios, ct);
        return Page();
    }

    public async Task<IActionResult> OnPostAccionAsync(string accion, CancellationToken ct)
    {
        var hecho = accion switch
        {
            "verificar" => await casos.VerificarAsync(Guid, Actor, ct),
            "bloquear" => await casos.BloquearAsync(Guid, Actor, ct),
            "desbloquear" => await casos.DesbloquearAsync(Guid, Actor, ct),
            "restablecer-mfa" => await casos.RestablecerMfaAsync(Guid, Actor, ct),
            "revocar-tokens" => await casos.RevocarTokensAsync(Guid, Actor, ct),
            _ => false,
        };
        return hecho ? RedirectToPage(new { Guid }) : NotFound();
    }

    public Task<IActionResult> OnPostRolesAsync(CancellationToken ct) =>
        IntentarAsync(Rol is { } rol ? () => permisos.AsignarRolesAsync(Guid, rol, RolesAplicacion, Actor, ct) : null, ct);

    public Task<IActionResult> OnPostEmpresaAsync(CancellationToken ct) =>
        IntentarAsync(() => permisos.AsignarEmpresaAsync(Guid, Empresa, Actor, ct), ct);

    public Task<IActionResult> OnPostConcederAsync(CancellationToken ct) =>
        IntentarAsync(
            Rol is { } rol
                ? () =>
                    permisos.ConcederAccesoAsync(
                        Guid,
                        Empresa,
                        rol,
                        Hasta?.AddDays(1).ToDateTime(TimeOnly.MinValue, DateTimeKind.Utc),
                        Actor,
                        ct
                    )
                : null,
            ct
        );

    public async Task<IActionResult> OnPostRetirarAsync(Guid acceso, CancellationToken ct) =>
        await permisos.RetirarAccesoAsync(Guid, acceso, Actor, ct) ? RedirectToPage(new { Guid }) : NotFound();

    /// <param name="accion">Nulo si falta algún dato.</param>
    private async Task<IActionResult> IntentarAsync(Func<Task<string?>>? accion, CancellationToken ct)
    {
        // Una fecha mal escrita llega como vacía: sin esto, el acceso no caducaría nunca.
        Error = ModelState.IsValid && accion is not null ? await accion() : "Revisa los datos.";
        return Error is null ? RedirectToPage(new { Guid }) : await OnGetAsync(ct);
    }
}
