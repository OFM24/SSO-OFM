using System.Security.Cryptography.X509Certificates;
using Artifact.Sso.MySql;
using Artifact.Sso.MySql.Context;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.HttpOverrides;
using Sso.Api;
using Sso.Api.Adaptadores;
using Sso.Api.Endpoints;
using Sso.Api.Proteccion;
using Sso.Api.Servicios;
using Sso.Application;
using Sso.Application.Puertos;
using Sso.Domain;
using Sso.Domain.Puertos;
using StackExchange.Redis;
using static OpenIddict.Abstractions.OpenIddictConstants;
using static OpenIddict.Server.OpenIddictServerEvents;

var builder = WebApplication.CreateBuilder(args);
builder.Configuration.AddAjustesRemotos(args); // Antes de leer cualquier ajuste.
var servicios = builder.Services;

servicios.AddOptions<SsoOptions>().BindConfiguration("Sso").ValidateDataAnnotations().ValidateOnStart();
servicios.AddOptions<OpcionesCuentas>().BindConfiguration("Sso").ValidateDataAnnotations().ValidateOnStart();
var opciones = builder.Configuration.GetSection("Sso").Get<SsoOptions>() ?? new SsoOptions();
var cuentas = builder.Configuration.GetSection("Sso").Get<OpcionesCuentas>() ?? new OpcionesCuentas();

builder.AddTelemetria();
builder.WebHost.ConfigureKestrel(k =>
{
    k.AddServerHeader = false;
    k.Limits.MaxRequestBodySize = 64 * 1024; // Aquí solo llegan formularios pequeños.
    k.Limits.RequestHeadersTimeout = TimeSpan.FromSeconds(10); // Conexiones que envían cabeceras a cuentagotas.
    k.Limits.MaxConcurrentConnections = 10_000;
});

servicios.AddSsoMySql(builder.Configuration);
servicios.AddSsoApplication();

// Adaptadores de los puertos de Sso.Application; los de persistencia los registra AddSsoMySql.
servicios.AddSingleton<IHasherPassword, HasherPassword>();
servicios.AddSingleton<ICifradorSecretos, CifradorSecretos>();
servicios.AddSingleton<SelloAuditoria>();
servicios.AddSingleton<ISelloAuditoria>(s => s.GetRequiredService<SelloAuditoria>());
servicios.AddScoped<IRegistroAplicaciones, RegistroAplicaciones>();
servicios.AddScoped<Consentimientos>();
servicios.AddScoped<EmisorTokens>();
servicios.AddHttpContextAccessor();
servicios.AddScoped<Passkeys>();
servicios.AddHttpClient(AvisosCierre.Cliente, c => c.Timeout = TimeSpan.FromSeconds(5))
    .ConfigurePrimaryHttpMessageHandler(() => new SocketsHttpHandler { AllowAutoRedirect = false });
servicios.AddHostedService<AvisosCierre>();
servicios.AddSingleton<ColaCorreo>();
servicios.AddSingleton<ICorreo>(s => s.GetRequiredService<ColaCorreo>());
servicios.AddHostedService<EnviadorCorreo>();
servicios.AddHttpClient<PasswordsFiltradas>(c =>
{
    c.BaseAddress = new Uri($"https://{PasswordsFiltradas.Servidor}/");
    c.Timeout = TimeSpan.FromSeconds(3);
    c.DefaultRequestHeaders.UserAgent.ParseAdd("SSO");
    c.DefaultRequestHeaders.Add("Add-Padding", "true"); // Iguala el tamaño de las respuestas.
}).RemoveAllLoggers(); // La URL contiene parte del hash de la contraseña.
servicios.AddTransient<IPasswordsFiltradas>(s => s.GetRequiredService<PasswordsFiltradas>());

// Límites de peticiones: compartidos si hay Redis; si no, por instancia.
servicios.AddSingleton<ContadoresLocales>();
if (builder.Configuration.GetConnectionString("Redis") is { Length: > 0 } redis)
{
    var cfgRedis = ConfigurationOptions.Parse(redis);
    cfgRedis.AbortOnConnectFail = false; // El SSO arranca y funciona aunque Redis no esté.
    cfgRedis.BacklogPolicy = BacklogPolicy.FailFast;
    cfgRedis.AsyncTimeout = 500;
    servicios.AddSingleton<IConnectionMultiplexer>(_ => ConnectionMultiplexer.Connect(cfgRedis));
    servicios.AddSingleton<IContadores, ContadoresRedis>();
}
else servicios.AddSingleton<IContadores>(s => s.GetRequiredService<ContadoresLocales>());
servicios.AddSingleton<DeteccionAtaques>();
servicios.AddSingleton<IDeteccionAtaques>(s => s.GetRequiredService<DeteccionAtaques>());
servicios.AddSingleton<LimitePeticiones>();

if (opciones.Proxies.Count > 0)
    servicios.Configure<ForwardedHeadersOptions>(o =>
    {
        o.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
        o.ForwardLimit = null; // Recorre la cadena mientras cada salto sea un proxy conocido.
        o.KnownNetworks.Clear();
        o.KnownProxies.Clear();
        foreach (var red in opciones.Proxies.Select(Redes.Leer))
            o.KnownNetworks.Add(new Microsoft.AspNetCore.HttpOverrides.IPNetwork(red.BaseAddress, red.PrefixLength));
    });

servicios.AddHostedService<LimpiezaTokens>();
servicios.AddRazorPages();

// Claves en MySQL para que todas las instancias lean las mismas cookies y secretos TOTP.
var proteccion = servicios.AddDataProtection().SetApplicationName("SSO-OFM").PersistKeysToDbContext<SsoDbContext>();
if (!builder.Environment.IsDevelopment())
{
    var cifrado = Cargar(opciones.CertificadoCifrado, "CertificadoCifrado");
    proteccion.ProtectKeysWithCertificate(cifrado).UnprotectKeysWithAnyCertificate(cifrado);
}

servicios.AddAuthentication(Sesion.Esquema).AddCookie(o =>
{
    o.Cookie.Name = "__Host-sso";
    o.Cookie.SecurePolicy = CookieSecurePolicy.Always;
    o.Cookie.SameSite = SameSiteMode.Lax;
    o.LoginPath = "/Cuenta/Login";
    o.AccessDeniedPath = "/Cuenta/Login";
    o.ExpireTimeSpan = SesionUsuario.VigenciaWeb;
    o.Events = new CookieAuthenticationEvents
    {
        OnValidatePrincipal = Sesion.ValidarCookieAsync,
        OnRedirectToLogin = c => RedirigirOEstado(c, StatusCodes.Status401Unauthorized),
        OnRedirectToAccessDenied = c => RedirigirOEstado(c, StatusCodes.Status403Forbidden)
    };
}).AddCookie(Sesion.EsquemaPendiente, o =>
{
    o.Cookie.Name = "__Host-sso-mfa";
    o.Cookie.SecurePolicy = CookieSecurePolicy.Always;
    o.Cookie.SameSite = SameSiteMode.Lax;
    o.ExpireTimeSpan = TimeSpan.FromMinutes(10);
    o.SlidingExpiration = false;
});
servicios.AddScoped<IAuthorizationHandler, AutorizacionPermisos>();
var autorizacion = servicios.AddAuthorizationBuilder();
foreach (var permiso in Enum.GetValues<Permiso>()) // Una política por permiso, con su nombre.
    autorizacion.AddPolicy(permiso.ToString(), p =>
    {
        p.RequireAuthenticatedUser().AddRequirements(new RequierePermiso(permiso));
        if (cuentas.MfaObligatorioAdmin) p.RequireClaim(Sesion.ClaimMfa);
    });

servicios.AddOpenIddict()
    // MySQL no admite el SQL de las operaciones masivas (DELETE con LIMIT en una subconsulta).
    .AddCore(o => o.UseEntityFrameworkCore().UseDbContext<SsoDbContext>().DisableBulkOperations())
    .AddServer(o =>
    {
        if (opciones.Issuer is not null) o.SetIssuer(opciones.Issuer);
        o.SetAuthorizationEndpointUris("connect/authorize", AuthorizeChallenge.Ruta.TrimStart('/'))
            .SetTokenEndpointUris("connect/token")
            .SetUserInfoEndpointUris("connect/userinfo")
            .SetEndSessionEndpointUris("connect/logout")
            .SetIntrospectionEndpointUris("connect/introspect")
            .SetRevocationEndpointUris("connect/revoke")
            // La primera es la que se anuncia; la otra se mantiene para quien la tenga configurada.
            .SetJsonWebKeySetEndpointUris(".well-known/jwks.json", ".well-known/jwks");
        o.AllowAuthorizationCodeFlow().RequireProofKeyForCodeExchange().AllowRefreshTokenFlow().AllowClientCredentialsFlow();
        o.Configure(c => c.CodeChallengeMethods.Remove(CodeChallengeMethods.Plain)); // Solo S256.
        o.RegisterScopes(Scopes.Email, Scopes.Profile, Scopes.Roles, Scopes.OfflineAccess);
        o.RegisterClaims(Claims.Name, Claims.Email, Claims.Role, ConnectEndpoints.ClaimRolesAplicacion, EmisorTokens.ClaimEmpresa, EmisorTokens.ClaimEmpresaId, Sesion.ClaimSesion);
        o.AddEventHandler<HandleConfigurationRequestContext>(h => h.UseInlineHandler(contexto =>
        {
            contexto.Metadata["backchannel_logout_supported"] = true;
            contexto.Metadata["backchannel_logout_session_supported"] = true;
            return default;
        }));
        o.AddAuthorizeChallenge();
        IntrospeccionSesion.Registrar(o);
        IntrospeccionTokenLargo.Registrar(o);
        RefreshReutilizado.Registrar(o);
        o.SetAccessTokenLifetime(TimeSpan.FromMinutes(15)).SetRefreshTokenLifetime(TimeSpan.FromDays(14));
        // Cada refresh token sirve una vez, sin margen: usarlo de nuevo cierra la sesión (RefreshReutilizado).
        o.SetRefreshTokenReuseLeeway(TimeSpan.Zero);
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

var app = builder.Build();
await app.InicializarAsync();

if (opciones.Proxies.Count > 0) app.UseForwardedHeaders();
if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler(e => e.Run(c => c.Response.WriteAsync("Se ha producido un error.")));
    app.UseHsts();
}
app.UseMiddleware<LimitePeticiones>();
app.UseHttpsRedirection();
app.Use((http, siguiente) =>
{
    http.Response.Headers.ContentSecurityPolicy = "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'";
    http.Response.Headers.XContentTypeOptions = "nosniff";
    return siguiente(http);
});
app.UseStaticFiles(new StaticFileOptions
{
    // Las páginas los piden con ?v=<hash>: se guardan y no gastan el límite de peticiones en cada visita.
    OnPrepareResponse = c => { if (c.Context.Request.Query.ContainsKey("v")) c.Context.Response.Headers.CacheControl = "public, max-age=31536000, immutable"; }
});
app.UseRouting();
app.UseAuthentication();
app.UseAuthorization();
app.MapRazorPages();
app.MapConnect();
app.MapAdmin();
app.MapHealthChecks("/health");
app.MapHealthChecks("/health/live", new() { Predicate = _ => false }); // El proceso responde, sin mirar la BD.
app.Run();

static Task RedirigirOEstado(Microsoft.AspNetCore.Authentication.RedirectContext<CookieAuthenticationOptions> contexto, int estado)
{
    // Las páginas de administración redirigen al login; sus endpoints y los accesos denegados responden con el estado.
    if (contexto.Request.Path.StartsWithSegments("/admin") && (estado == StatusCodes.Status403Forbidden || !HttpMethods.IsGet(contexto.Request.Method))) contexto.Response.StatusCode = estado;
    else contexto.Response.Redirect(contexto.RedirectUri);
    return Task.CompletedTask;
}

static X509Certificate2 Cargar(CertificadoOptions? certificado, string nombre) => certificado switch
{
    { Pfx.Length: > 0 } => X509CertificateLoader.LoadPkcs12(Convert.FromBase64String(certificado.Pfx), certificado.Password),
    { Path.Length: > 0 } => X509CertificateLoader.LoadPkcs12FromFile(certificado.Path, certificado.Password),
    _ => throw new InvalidOperationException($"Fuera de Development es obligatorio configurar Sso:{nombre}:Pfx (base64) o Sso:{nombre}:Path.")
};

public partial class Program;
