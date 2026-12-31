using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Sso.Application;
using Sso.Domain;
using Sso.Domain.Organizacion;

namespace Sso.Api.Pages.Admin;

[Authorize(nameof(Permiso.VerEmpresas))]
public class EmpresaModel(AdministrarEmpresas casos) : PaginaAdmin
{
    [BindProperty(SupportsGet = true)]
    public Guid Guid { get; set; }

    [BindProperty]
    public string? RazonSocial { get; set; }

    [BindProperty]
    public string? IdentificadorFiscal { get; set; }

    [BindProperty]
    public Guid? Matriz { get; set; }

    [BindProperty]
    public List<Guid> Aplicaciones { get; set; } = [];
    public string? Error { get; private set; }
    public FichaEmpresa Ficha { get; private set; } = null!;

    /// <summary>De las que puede pasar a depender.</summary>
    public IReadOnlyList<Empresa> Matrices { get; private set; } = [];

    public async Task<IActionResult> OnGetAsync(CancellationToken ct)
    {
        if (await casos.FichaAsync(Guid, Admin, ct) is not { } ficha)
            return NotFound();
        Ficha = ficha;
        if (ficha.PuedeMover)
            Matrices = [.. (await casos.ListarAsync(Admin, Permiso.GestionarEmpresas, ct)).Where(e => e.Guid != Guid)];
        return Page();
    }

    public async Task<IActionResult> OnPostCambiarAsync(CancellationToken ct) =>
        await ResponderAsync(await casos.CambiarAsync(Guid, RazonSocial ?? "", IdentificadorFiscal, Actor, ct), ct);

    public async Task<IActionResult> OnPostMoverAsync(CancellationToken ct) =>
        await ResponderAsync(await casos.MoverAsync(Guid, Matriz, Actor, ct), ct);

    public async Task<IActionResult> OnPostHabilitarAsync(bool habilitar, CancellationToken ct) =>
        await ResponderAsync(await casos.HabilitarAsync(Guid, habilitar, Actor, ct), ct);

    public async Task<IActionResult> OnPostAplicacionesAsync(CancellationToken ct) =>
        await ResponderAsync(await casos.EstablecerAplicacionesAsync(Guid, Aplicaciones, Actor, ct), ct);

    private async Task<IActionResult> ResponderAsync((string? Error, Guid) resultado, CancellationToken ct)
    {
        Error = resultado.Error;
        return Error is null ? RedirectToPage(new { Guid }) : await OnGetAsync(ct);
    }
}
