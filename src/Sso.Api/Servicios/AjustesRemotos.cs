using AppConfig.Sdk;

namespace Sso.Api.Servicios;

/// <summary>Lee los ajustes de AppConfig. Solo su dirección y su clave se definen fuera: APPCONFIG_URL y APPCONFIG_KEY.</summary>
public static class AjustesRemotos
{
    /// <summary>
    /// Sin APPCONFIG_URL no hace nada. Con ella, AppConfig manda sobre appsettings.json, y las variables de entorno y los
    /// argumentos, sobre AppConfig. Si no responde, el SSO no arranca: sin sus ajustes no puede funcionar.
    /// </summary>
    public static void AddAjustesRemotos(this ConfigurationManager configuracion, string[] args)
    {
        if (configuracion["APPCONFIG_URL"] is not { Length: > 0 } url)
            return;
        configuracion.AddAppConfig(o =>
        {
            o.Url = url;
            o.ApiKey = configuracion["APPCONFIG_KEY"] ?? "";
            // Los logs aún no están configurados. Mientras dura el fallo se conservan los últimos valores.
            o.AlFallar = ex => Console.Error.WriteLine($"AppConfig no responde: {ex.Message}");
        });
        // El último origen gana.
        configuracion.AddEnvironmentVariables();
        configuracion.AddCommandLine(args);
    }
}
