using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Sso.Application;

public static class ServiceExtensions
{
    /// <summary>Registra los casos de uso. Quien llama aporta los adaptadores de los puertos y <see cref="OpcionesCuentas"/>.</summary>
    public static IServiceCollection AddSsoApplication(this IServiceCollection servicios)
    {
        servicios.TryAddSingleton(TimeProvider.System);
        return servicios
            .AddScoped<Alertas>()
            .AddScoped<SegundoFactor>()
            .AddScoped<VerificadorCredenciales>()
            .AddScoped<PoliticaPassword>()
            .AddScoped<IniciarSesion>()
            .AddScoped<RegistrarUsuario>()
            .AddScoped<CambiarPassword>()
            .AddScoped<GestionMfa>()
            .AddScoped<Sesiones>()
            .AddScoped<GestionApiSecret>()
            .AddScoped<AdministrarUsuarios>()
            .AddScoped<AdministrarPermisos>()
            .AddScoped<ConsultarUsuarios>()
            .AddScoped<UsuariosGestionables>()
            .AddScoped<TokensLargaDuracion>()
            .AddScoped<Auditoria>()
            .AddScoped<AdministrarAplicaciones>()
            .AddScoped<GestionPasskeys>()
            .AddScoped<Autorizador>()
            .AddScoped<AccesoAplicaciones>()
            .AddScoped<AdministrarEmpresas>()
            .AddScoped<RegistrarSsoPropio>()
            .AddScoped<CierreEnAplicaciones>()
            .AddScoped<AplicacionesDeConfiguracion>()
            .AddScoped<ConsultarAuditoria>()
            .AddScoped<GestionConsentimientos>();
    }

    internal static DateTime Ahora(this TimeProvider reloj) => reloj.GetUtcNow().UtcDateTime;
}
