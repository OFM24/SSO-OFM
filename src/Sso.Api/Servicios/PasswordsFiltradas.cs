using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Options;

namespace Sso.Api.Servicios;

/// <summary>
/// Consulta Have I Been Pwned con k-anonimato: solo se envían los 5 primeros caracteres del SHA-1,
/// así que el servicio no puede saber qué contraseña se comprueba.
/// </summary>
public class PasswordsFiltradas(HttpClient http, IOptions<SsoOptions> opciones, ILogger<PasswordsFiltradas> log)
{
    public const string Servidor = "api.pwnedpasswords.com";

    public async Task<bool> EstaFiltradaAsync(string password, CancellationToken ct = default)
    {
        if (!opciones.Value.ComprobarPasswordsFiltradas) return false;
        var hash = Convert.ToHexString(SHA1.HashData(Encoding.UTF8.GetBytes(password)));
        try
        {
            var respuesta = await http.GetStringAsync("range/" + hash[..5], ct);
            return respuesta.Split('\n').Select(l => l.Trim().Split(':'))
                .Any(p => p.Length == 2 && p[0].Equals(hash[5..], StringComparison.OrdinalIgnoreCase) && p[1] != "0"); // 0 = relleno.
        }
        catch (Exception ex) when (ex is HttpRequestException || (ex is TaskCanceledException && !ct.IsCancellationRequested))
        {
            // Una caída del servicio externo no debe impedir registrarse ni cambiar la contraseña.
            log.LogWarning("No se pudo consultar si la contraseña está filtrada ({Error}); se acepta.", ex.GetType().Name);
            return false;
        }
    }
}
