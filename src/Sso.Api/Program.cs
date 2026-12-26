using System.Security.Cryptography.X509Certificates;
using System.Threading.RateLimiting;
using Artifact.Sso.MySql;
using Artifact.Sso.MySql.Context;
using Artifact.Sso.MySql.Entities;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Options;
using Sso.Api;
using Sso.Api.Endpoints;
using Sso.Api.Servicios;
using static OpenIddict.Abstractions.OpenIddictConstants;

var builder = WebApplication.CreateBuilder(args);
var servicios = builder.Services;

servicios.AddOptions<SsoOptions>().BindConfiguration("Sso").ValidateDataAnnotations().ValidateOnStart();
var opciones = builder.Configuration.GetSection("Sso").Get<SsoOptions>() ?? new SsoOptions();

servicios.AddSsoMySql(builder.Configuration);
servicios.AddScoped<CuentaService>();
servicios.AddHostedService<LimpiezaTokens>();
servicios.AddRazorPages();

var proteccion = servicios.AddDataProtection().SetApplicationName("SSO-OFM");
if (!string.IsNullOrEmpty(opciones.DataProtectionPath))
    proteccion.PersistKeysToFileSystem(new DirectoryInfo(opciones.DataProtectionPath));

servicios.AddAuthentication(Sesion.Esquema).AddCookie(o =>
{
    o.Cookie.Name = "__Host-sso";
    o.Cookie.SecurePolicy = CookieSecurePolicy.Always;
    o.Cookie.SameSite = SameSiteMode.Lax;
    o.LoginPath = "/Cuenta/Login";
    o.AccessDeniedPath = "/Cuenta/Login";
    o.ExpireTimeSpan = TimeSpan.FromHours(8);
    o.Events = new CookieAuthenticationEvents
    {
        OnValidatePrincipal = Sesion.ValidarCookieAsync,
        OnRedirectToLogin = c => RedirigirOEstado(c, StatusCodes.Status401Unauthorized),
        OnRedirectToAccessDenied = c => RedirigirOEstado(c, StatusCodes.Status403Forbidden)
    };
});
servicios.AddAuthorizationBuilder().AddPolicy(AdminEndpoints.Politica, p => p.RequireRole(Rol.Admin));

servicios.AddOpenIddict()
    // MySQL no admite el SQL de las operaciones masivas (DELETE con LIMIT en una subconsulta).
    .AddCore(o => o.UseEntityFrameworkCore().UseDbContext<SsoDbContext>().DisableBulkOperations())
    .AddServer(o =>
    {
        o.SetAuthorizationEndpointUris("connect/authorize", AuthorizeChallenge.Ruta.TrimStart('/'))
            .SetTokenEndpointUris("connect/token")
            .SetUserInfoEndpointUris("connect/userinfo")
            .SetEndSessionEndpointUris("connect/logout")
            .SetIntrospectionEndpointUris("connect/introspect")
            .SetRevocationEndpointUris("connect/revoke");
        o.AllowAuthorizationCodeFlow().RequireProofKeyForCodeExchange().AllowRefreshTokenFlow().AllowClientCredentialsFlow();
        o.Configure(c => c.CodeChallengeMethods.Remove(CodeChallengeMethods.Plain)); // Solo S256.
        o.RegisterScopes(Scopes.Email, Scopes.Profile, Scopes.Roles, Scopes.OfflineAccess);
        o.AddAuthorizeChallenge();
        IntrospeccionSesion.Registrar(o);
        o.SetAccessTokenLifetime(TimeSpan.FromMinutes(15)).SetRefreshTokenLifetime(TimeSpan.FromDays(14));
        // Los access tokens van firmados pero sin cifrar, para que cualquier API pueda validarlos con el JWKS.
        o.DisableAccessTokenEncryption();

        if (builder.Environment.IsDevelopment())
            o.AddEphemeralEncryptionKey().AddEphemeralSigningKey(); // Los tokens dejan de valer al reiniciar.
        else
            o.AddSigningCertificate(Cargar(opciones.CertificadoFirma, "CertificadoFirma"))
                .AddEncryptionCertificate(Cargar(opciones.CertificadoCifrado, "CertificadoCifrado"));

        o.UseAspNetCore().EnableAuthorizationEndpointPassthrough().EnableTokenEndpointPassthrough()
            .EnableUserInfoEndpointPassthrough().EnableEndSessionEndpointPassthrough();
    });

// Limita por IP las peticiones que llevan contraseñas: formularios de cuenta y authorize-challenge.
servicios.AddRateLimiter(o =>
{
    o.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    o.GlobalLimiter = PartitionedRateLimiter.Create<HttpContext, string>(http =>
        HttpMethods.IsPost(http.Request.Method) && (http.Request.Path.StartsWithSegments("/Cuenta") || AuthorizeChallenge.EsChallenge(http.Request))
            ? RateLimitPartition.GetFixedWindowLimiter(http.Connection.RemoteIpAddress?.ToString() ?? "", _ => new FixedWindowRateLimiterOptions
            {
                PermitLimit = http.RequestServices.GetRequiredService<IOptions<SsoOptions>>().Value.PeticionesPorMinuto,
                Window = TimeSpan.FromMinutes(1)
            })
            : RateLimitPartition.GetNoLimiter(""));
});

var app = builder.Build();
await app.InicializarAsync();

if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler(e => e.Run(c => c.Response.WriteAsync("Se ha producido un error.")));
    app.UseHsts();
}
app.UseHttpsRedirection();
app.Use((http, siguiente) =>
{
    http.Response.Headers.ContentSecurityPolicy = "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'";
    http.Response.Headers.XContentTypeOptions = "nosniff";
    return siguiente(http);
});
app.UseRouting();
app.UseRateLimiter();
app.UseAuthentication();
app.UseAuthorization();
app.MapRazorPages();
app.MapConnect();
app.MapAdmin();
app.MapHealthChecks("/health");
app.Run();

static Task RedirigirOEstado(Microsoft.AspNetCore.Authentication.RedirectContext<CookieAuthenticationOptions> contexto, int estado)
{
    if (contexto.Request.Path.StartsWithSegments("/admin")) contexto.Response.StatusCode = estado;
    else contexto.Response.Redirect(contexto.RedirectUri);
    return Task.CompletedTask;
}

static X509Certificate2 Cargar(CertificadoOptions? certificado, string nombre) => certificado is null
    ? throw new InvalidOperationException($"Fuera de Development es obligatorio configurar Sso:{nombre}:Path (PFX).")
    : X509CertificateLoader.LoadPkcs12FromFile(certificado.Path, certificado.Password);

public partial class Program;
