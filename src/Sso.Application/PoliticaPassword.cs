using Microsoft.Extensions.Options;
using Sso.Application.Puertos;
using Sso.Domain;

namespace Sso.Application;

public class PoliticaPassword(IPasswordsFiltradas filtradas, IOptions<OpcionesCuentas> opciones)
{
    /// <summary>Acota el coste de calcular el hash.</summary>
    public const int LongitudMaxima = 128;

    public TimeSpan Vigencia => TimeSpan.FromDays(opciones.Value.PasswordVigenciaDias);

    /// <summary>Devuelve un error, o null si la contraseña es aceptable.</summary>
    internal async Task<string?> ValidarAsync(string password, Usuario usuario, CancellationToken ct)
    {
        var minima = opciones.Value.PasswordLongitudMinima;
        if (password.Length < minima || password.Length > LongitudMaxima)
            return $"La contraseña debe tener entre {minima} y {LongitudMaxima} caracteres.";
        if (
            password.Contains(usuario.NombreUsuario.Valor, StringComparison.OrdinalIgnoreCase)
            || password.Contains(usuario.Email.Valor, StringComparison.OrdinalIgnoreCase)
        )
            return "La contraseña no puede contener el nombre de usuario ni el email.";
        return opciones.Value.ComprobarPasswordsFiltradas && await filtradas.EstaFiltradaAsync(password, ct)
            ? "Esta contraseña aparece en filtraciones conocidas. Elige otra."
            : null;
    }
}
