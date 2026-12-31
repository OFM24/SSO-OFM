using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Sso.Application;
using Sso.Domain;
using Sso.Domain.Organizacion;

namespace Sso.Api.Pages.Admin;

[Authorize(nameof(Permiso.VerEmpresas))]
public class EmpresasModel(AdministrarEmpresas casos) : PaginaAdmin
{
    [BindProperty]
    public string? RazonSocial { get; set; }

    [BindProperty]
    public string? IdentificadorFiscal { get; set; }

    [BindProperty]
    public Guid? Matriz { get; set; }
    public string? Error { get; private set; }

    /// <summary>Cada una detrás de su matriz, con su nivel dentro de lo que se ve.</summary>
    public IReadOnlyList<(Empresa Empresa, int Nivel)> Arbol { get; private set; } = [];

    /// <summary>Aquellas bajo las que se puede crear una filial.</summary>
    public IReadOnlyList<Empresa> Matrices { get; private set; } = [];

    public async Task OnGetAsync(CancellationToken ct)
    {
        Arbol = Ordenar(await casos.ListarAsync(Admin, ct: ct));
        Matrices = await casos.ListarAsync(Admin, Permiso.GestionarEmpresas, ct);
    }

    public async Task<IActionResult> OnPostAsync(CancellationToken ct)
    {
        (Error, var guid) = await casos.CrearAsync(RazonSocial ?? "", IdentificadorFiscal, Matriz, Actor, ct);
        if (Error is null)
            return RedirectToPage("Empresa", new { guid });
        await OnGetAsync(ct);
        return Page();
    }

    private static List<(Empresa, int)> Ordenar(IReadOnlyList<Empresa> empresas)
    {
        var visibles = empresas.Select(e => (Guid?)e.ObjetoGuid).ToHashSet();
        var hijas = empresas.ToLookup(e => visibles.Contains(e.Objeto.PadreGuid) ? e.Objeto.PadreGuid : null);
        var orden = new List<(Empresa, int)>();
        // Pila en lugar de recursión: no hay límite de niveles.
        var pendientes = new Stack<(Empresa Empresa, int Nivel)>(hijas[null].Reverse().Select(e => (e, 0)));
        while (pendientes.TryPop(out var actual))
        {
            orden.Add(actual);
            foreach (var hija in hijas[actual.Empresa.ObjetoGuid].Reverse())
                pendientes.Push((hija, actual.Nivel + 1));
        }
        return orden;
    }
}
