using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.WebUtilities;
using Sso.Api.Endpoints;
using Sso.Api.Servicios;
using Sso.Application;
using Sso.Application.Puertos;
using Sso.Domain;

namespace Sso.Api.Pages.Cuenta;

/// <summary>Pregunta y vuelve a /connect/authorize, que es quien valida la petición y responde a la aplicación.</summary>
[Authorize]
public class ConsentimientoModel(Sesiones sesiones, IRegistroAplicaciones aplicaciones, Consentimientos consentimientos, Auditoria auditoria) : PageModel
{
    [BindProperty(SupportsGet = true)] public string? ReturnUrl { get; set; }
    [BindProperty] public bool Aceptar { get; set; }
    public ClienteOidc Aplicacion { get; private set; } = null!;
    public IReadOnlyList<string> Scopes { get; private set; } = [];
    public string Destino { get; private set; } = "";

    public async Task<IActionResult> OnGetAsync(CancellationToken ct) => await LeerPeticionAsync(ct) ? Page() : BadRequest();

    public async Task<IActionResult> OnPostAsync(CancellationToken ct)
    {
        if (!await LeerPeticionAsync(ct)) return BadRequest();
        if (await sesiones.ObtenerSesionAsync(User, ct) is not { } valida) return RedirectToPage("Login", new { ReturnUrl });
        if (!Aceptar) return LocalRedirect(QueryHelpers.AddQueryString(ReturnUrl!, ConnectEndpoints.ConsentimientoDenegado, "1"));

        await consentimientos.ConcederAsync(valida.Usuario.Guid, Aplicacion.ClientId, Scopes.Append("openid"), ct);
        await auditoria.RegistrarConsentimientoAsync(valida.Usuario.Guid, Aplicacion.ClientId, Scopes, ContextoHttp.Web(HttpContext), ct);
        return LocalRedirect(ReturnUrl!);
    }

    private async Task<bool> LeerPeticionAsync(CancellationToken ct)
    {
        var inicio = Request.PathBase + "/connect/authorize?";
        if (!Url.IsLocalUrl(ReturnUrl) || !ReturnUrl!.StartsWith(inicio, StringComparison.Ordinal)) return false;
        var parametros = QueryHelpers.ParseQuery(ReturnUrl[(inicio.Length - 1)..]);
        string Parametro(string nombre) => parametros.GetValueOrDefault(nombre).ToString();
        if (await aplicaciones.ObtenerAsync(Parametro("client_id"), ct) is not { } aplicacion) return false;
        Aplicacion = aplicacion;
        // Solo los que tiene autorizados: el resto los rechazaría /connect/authorize.
        Scopes = [.. Parametro("scope").Split(' ', StringSplitOptions.RemoveEmptyEntries).Intersect(aplicacion.Scopes)];
        var vuelta = Parametro("redirect_uri");
        if (vuelta.Length == 0) vuelta = aplicacion.RedirectUris.Count == 1 ? aplicacion.RedirectUris[0] : "";
        if (!aplicacion.RedirectUris.Contains(vuelta)) return false;
        Destino = new Uri(vuelta).GetLeftPart(UriPartial.Authority);
        return true;
    }
}
