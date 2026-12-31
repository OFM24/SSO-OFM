using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Sso.Application;
using Sso.Domain;

namespace Sso.Api.Pages.Admin;

[Authorize(nameof(Permiso.GestionarAplicaciones))]
public class AplicacionModel(AdministrarAplicaciones casos) : PaginaAdmin
{
    /// <summary>client_id que se está viendo; nulo al registrar una nueva.</summary>
    [BindProperty(SupportsGet = true)]
    public string? Id { get; set; }

    [BindProperty]
    public string? ClientId { get; set; }

    [BindProperty]
    public string? Nombre { get; set; }

    [BindProperty]
    public bool Confidencial { get; set; }

    [BindProperty]
    public bool Consentimiento { get; set; }

    [BindProperty]
    public bool PrimeraParte { get; set; }

    [BindProperty]
    public bool Introspeccion { get; set; }

    [BindProperty]
    public bool ClientCredentials { get; set; }

    [BindProperty]
    public string? RedirectUris { get; set; }

    [BindProperty]
    public string? PostLogoutRedirectUris { get; set; }

    [BindProperty]
    public string? LogoutUri { get; set; }

    [BindProperty]
    public string? InicioUri { get; set; }

    [BindProperty]
    public bool ExigeRol { get; set; }

    [BindProperty]
    public List<string> Scopes { get; set; } = [];

    [BindProperty]
    public List<string> Audiencias { get; set; } = [];

    [BindProperty]
    public string? NombreRol { get; set; }

    public string? Error { get; private set; }
    public string? Secreto { get; private set; }
    public bool SoloLectura => Id is not null && casos.EsDeConfiguracion(Id);
    public IReadOnlyList<ClienteOidc> Apis { get; private set; } = [];

    /// <summary>Nula al registrar una nueva.</summary>
    public FichaAplicacion? Ficha { get; private set; }
    public bool Habilitada => Ficha?.Habilitada == true;
    public IReadOnlyList<RolAplicacion> Roles => Ficha?.Roles ?? [];

    public async Task<IActionResult> OnGetAsync(CancellationToken ct)
    {
        if (Id is not null)
            return await MostrarAsync(ct);
        Scopes = [.. ClienteOidc.ScopesDisponibles];
        await CargarListasAsync(ct);
        return Page();
    }

    public async Task<IActionResult> OnPostGuardarAsync(CancellationToken ct)
    {
        var aplicacion = new DatosCliente
        {
            ClientId = Id ?? ClientId?.Trim() ?? "",
            Nombre = Nombre ?? "",
            Confidencial = Confidencial,
            Consentimiento = Consentimiento,
            PrimeraParte = PrimeraParte,
            Introspeccion = Introspeccion,
            ClientCredentials = ClientCredentials,
            RedirectUris = Lineas(RedirectUris),
            PostLogoutRedirectUris = Lineas(PostLogoutRedirectUris),
            LogoutUri = string.IsNullOrWhiteSpace(LogoutUri) ? null : LogoutUri.Trim(),
            InicioUri = string.IsNullOrWhiteSpace(InicioUri) ? null : InicioUri.Trim(),
            ExigeRol = ExigeRol,
            Scopes = Scopes,
            Audiencias = Audiencias,
        };
        (Error, Secreto) = await casos.GuardarAsync(aplicacion, nueva: Id is null, Actor, ct);
        if (Error is not null)
        {
            await CargarListasAsync(ct);
            return Page();
        }
        Id = aplicacion.ClientId;
        return Secreto is null ? RedirectToPage(new { Id }) : await MostrarAsync(ct);
    }

    public async Task<IActionResult> OnPostHabilitarAsync(bool habilitar, CancellationToken ct)
    {
        await casos.HabilitarAsync(Id ?? "", habilitar, Actor, ct);
        return RedirectToPage(new { Id });
    }

    public async Task<IActionResult> OnPostRenovarSecretoAsync(CancellationToken ct)
    {
        Secreto = await casos.RenovarSecretoAsync(Id ?? "", Actor, ct);
        return await MostrarAsync(ct);
    }

    public async Task<IActionResult> OnPostBorrarAsync(CancellationToken ct)
    {
        await casos.BorrarAsync(Id ?? "", Actor, ct);
        return RedirectToPage("Aplicaciones", new { Id = (string?)null });
    }

    public async Task<IActionResult> OnPostCrearRolAsync(CancellationToken ct)
    {
        Error = await casos.CrearRolAsync(Id ?? "", NombreRol ?? "", Actor, ct);
        return Error is null ? RedirectToPage(new { Id }) : await MostrarAsync(ct);
    }

    public async Task<IActionResult> OnPostBorrarRolAsync(Guid rol, CancellationToken ct)
    {
        await casos.BorrarRolAsync(Id ?? "", rol, Actor, ct);
        return RedirectToPage(new { Id });
    }

    private async Task<IActionResult> MostrarAsync(CancellationToken ct)
    {
        await CargarListasAsync(ct);
        if (Ficha?.Cliente is not { } a)
            return NotFound();
        (ClientId, Nombre, Confidencial, Consentimiento, PrimeraParte) = (
            a.ClientId,
            a.Nombre,
            a.Confidencial,
            a.Consentimiento,
            a.PrimeraParte
        );
        (Introspeccion, ClientCredentials, LogoutUri) = (a.Introspeccion, a.ClientCredentials, a.LogoutUri);
        (RedirectUris, PostLogoutRedirectUris) = (string.Join('\n', a.RedirectUris), string.Join('\n', a.PostLogoutRedirectUris));
        (InicioUri, ExigeRol) = (a.InicioUri, a.ExigeRol);
        (Scopes, Audiencias) = ([.. a.Scopes], [.. a.Audiencias]);
        return Page();
    }

    private async Task CargarListasAsync(CancellationToken ct)
    {
        Response.Headers.CacheControl = "no-store";
        Apis = [.. (await casos.ListarAsync(Admin, ct)).Where(a => a.Introspeccion)];
        if (Id is not null)
            Ficha = await casos.FichaAsync(Id, Admin, ct);
    }

    private static string[] Lineas(string? texto) =>
        (texto ?? "").Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
}
