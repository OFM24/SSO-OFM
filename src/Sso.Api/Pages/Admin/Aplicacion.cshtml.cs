using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.Extensions.Options;
using Sso.Api.Servicios;
using Sso.Application;
using Sso.Domain;

namespace Sso.Api.Pages.Admin;

[Authorize(nameof(Permiso.GestionarAplicaciones))]
public class AplicacionModel(AdministrarAplicaciones casos, IOptions<SsoOptions> opciones) : PageModel
{
    /// <summary>client_id que se está viendo; nulo al registrar una nueva.</summary>
    [BindProperty(SupportsGet = true)] public string? Id { get; set; }
    [BindProperty] public string? ClientId { get; set; }
    [BindProperty] public string? Nombre { get; set; }
    [BindProperty] public bool Confidencial { get; set; }
    [BindProperty] public bool Consentimiento { get; set; }
    [BindProperty] public bool PrimeraParte { get; set; }
    [BindProperty] public bool Introspeccion { get; set; }
    [BindProperty] public bool ClientCredentials { get; set; }
    [BindProperty] public string? RedirectUris { get; set; }
    [BindProperty] public string? PostLogoutRedirectUris { get; set; }
    [BindProperty] public string? LogoutUri { get; set; }
    [BindProperty] public string? InicioUri { get; set; }
    [BindProperty] public bool ExigeRol { get; set; }
    [BindProperty] public List<string> Scopes { get; set; } = [];
    [BindProperty] public List<string> Audiencias { get; set; } = [];
    [BindProperty] public string? NombreRol { get; set; }

    public string? Error { get; private set; }
    public string? Secreto { get; private set; }
    public bool SoloLectura => Id is not null && casos.EsDeConfiguracion(Id);
    public IReadOnlyList<ClienteOidc> Apis { get; private set; } = [];
    public bool Habilitada { get; private set; }
    public IReadOnlyList<RolAplicacion> Roles { get; private set; } = [];
    private string? Admin => User.FindFirstValue(ClaimTypes.NameIdentifier);
    private ContextoAcceso Contexto => ContextoHttp.Web(HttpContext);

    public async Task<IActionResult> OnGetAsync(CancellationToken ct)
    {
        if (Id is not null) return await MostrarAsync(ct);
        Scopes = [.. ClienteOidc.ScopesDisponibles];
        await CargarListasAsync(ct);
        return Page();
    }

    public async Task<IActionResult> OnPostGuardarAsync(CancellationToken ct)
    {
        var aplicacion = new DatosCliente
        {
            ClientId = Id ?? ClientId?.Trim() ?? "", Nombre = Nombre ?? "", Confidencial = Confidencial, Consentimiento = Consentimiento, PrimeraParte = PrimeraParte,
            Introspeccion = Introspeccion, ClientCredentials = ClientCredentials, RedirectUris = Lineas(RedirectUris), PostLogoutRedirectUris = Lineas(PostLogoutRedirectUris),
            LogoutUri = string.IsNullOrWhiteSpace(LogoutUri) ? null : LogoutUri.Trim(),
            InicioUri = string.IsNullOrWhiteSpace(InicioUri) ? null : InicioUri.Trim(), ExigeRol = ExigeRol, Scopes = Scopes, Audiencias = Audiencias
        };
        if (aplicacion.LogoutUri is not null && opciones.Value.Issuer is null) Error = "Para avisar del cierre de sesión hay que definir Sso:Issuer.";
        else (Error, Secreto) = await casos.GuardarAsync(aplicacion, nueva: Id is null, Admin, Contexto, ct);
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
        await casos.HabilitarAsync(Id ?? "", habilitar, Admin, Contexto, ct);
        return RedirectToPage(new { Id });
    }

    public async Task<IActionResult> OnPostRenovarSecretoAsync(CancellationToken ct)
    {
        Secreto = await casos.RenovarSecretoAsync(Id ?? "", Admin, Contexto, ct);
        return await MostrarAsync(ct);
    }

    public async Task<IActionResult> OnPostBorrarAsync(CancellationToken ct)
    {
        await casos.BorrarAsync(Id ?? "", Admin, Contexto, ct);
        return RedirectToPage("Aplicaciones", new { Id = (string?)null });
    }

    public async Task<IActionResult> OnPostCrearRolAsync(CancellationToken ct)
    {
        Error = await casos.CrearRolAsync(Id ?? "", NombreRol ?? "", Admin, Contexto, ct);
        return Error is null ? RedirectToPage(new { Id }) : await MostrarAsync(ct);
    }

    public async Task<IActionResult> OnPostBorrarRolAsync(Guid rol, CancellationToken ct)
    {
        await casos.BorrarRolAsync(Id ?? "", rol, Admin, Contexto, ct);
        return RedirectToPage(new { Id });
    }

    private async Task<IActionResult> MostrarAsync(CancellationToken ct)
    {
        if (await casos.ObtenerAsync(Id!, ct) is not { } a) return NotFound();
        (ClientId, Nombre, Confidencial, Consentimiento, PrimeraParte) = (a.ClientId, a.Nombre, a.Confidencial, a.Consentimiento, a.PrimeraParte);
        (Introspeccion, ClientCredentials, LogoutUri) = (a.Introspeccion, a.ClientCredentials, a.LogoutUri);
        (RedirectUris, PostLogoutRedirectUris) = (string.Join('\n', a.RedirectUris), string.Join('\n', a.PostLogoutRedirectUris));
        (InicioUri, ExigeRol) = (a.InicioUri, a.ExigeRol);
        (Scopes, Audiencias) = ([.. a.Scopes], [.. a.Audiencias]);
        await CargarListasAsync(ct);
        return Page();
    }

    private async Task CargarListasAsync(CancellationToken ct)
    {
        Response.Headers.CacheControl = "no-store";
        Apis = [.. (await casos.ListarAsync(ct)).Where(a => a.Introspeccion)];
        if (Id is not null) (Roles, Habilitada) = (await casos.RolesAsync(Id, ct), await casos.EstaHabilitadaAsync(Id, ct));
    }

    private static string[] Lineas(string? texto) => (texto ?? "").Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
}
