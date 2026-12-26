using System.Text.RegularExpressions;
using Artifact.Sso.MySql.Entities;
using Artifact.Sso.MySql.Repositories;
using Artifact.Sso.MySql.Security;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using MySqlConnector;

namespace Sso.Api.Servicios;

public record ResultadoLogin(ResultadoAcceso Estado, Usuario? Usuario);

public partial class CuentaService(IUsuarioRepository usuarios, PasswordService passwords, IOptions<SsoOptions> opciones)
{
    private const int PasswordLongitudMaxima = 128;
    private readonly SsoOptions _opciones = opciones.Value;

    public async Task<ResultadoLogin> LoginAsync(string identificador, string password, string? ip, CancellationToken ct = default)
    {
        var (estado, usuario) = await VerificarCredencialesAsync(identificador, password, ct);
        if (estado == ResultadoAcceso.Permitido)
        {
            // El estado de la cuenta solo se revela a quien conoce la contraseña.
            estado = usuario!.ComprobarAcceso(DateTime.UtcNow);
            if (estado == ResultadoAcceso.Permitido)
            {
                usuario.LastLogin = DateTime.UtcNow;
                usuario.IntentosFallidos = 0;
                usuario.BloqueadoHasta = null;
            }
        }
        usuarios.Auditar(usuario?.Guid, estado, ip);
        await usuarios.GuardarAsync(ct);
        return new ResultadoLogin(estado, estado == ResultadoAcceso.Permitido ? usuario : null);
    }

    /// <summary>Devuelve un mensaje de error, o null si el usuario se creó (pendiente de verificar).</summary>
    public async Task<string?> RegistrarAsync(string nombreUsuario, string email, string password, string empresa,
        int rolId = Rol.UsuarioId, bool verificado = false, CancellationToken ct = default)
    {
        nombreUsuario = nombreUsuario.Trim();
        email = email.Trim().ToLowerInvariant();
        empresa = empresa.Trim();
        if (!NombreValido().IsMatch(nombreUsuario))
            return "El nombre de usuario debe tener entre 3 y 64 caracteres: letras sin acento, números, punto, guion o guion bajo.";
        if (email.Length > 254 || !EmailValido().IsMatch(email)) return "El email no es válido.";
        if (empresa.Length is 0 or > 150) return "La empresa es obligatoria (máximo 150 caracteres).";
        if (ValidarPassword(password, nombreUsuario, email) is { } error) return error;

        const string duplicado = "El nombre de usuario o el email no están disponibles.";
        if (await usuarios.ExisteAsync(nombreUsuario, email, ct)) return duplicado;

        var usuario = new Usuario
        {
            NombreUsuario = nombreUsuario, Email = email, RolId = rolId, Verificado = verificado,
            Objeto = new Objeto { Tipo = TipoObjeto.Usuario, Empresa = empresa, Sistema = "SSO", Validated = verificado }
        };
        usuario.EstablecerPassword(passwords.Hash(password), DateTime.UtcNow, TimeSpan.FromDays(_opciones.PasswordVigenciaDias));
        usuarios.Agregar(usuario);
        try
        {
            await usuarios.GuardarAsync(ct);
        }
        catch (DbUpdateException ex) when (ex.InnerException is MySqlException { ErrorCode: MySqlErrorCode.DuplicateKeyEntry })
        {
            return duplicado; // Otra petición registró los mismos datos a la vez.
        }
        return null;
    }

    /// <summary>Permite cambiar también una contraseña fuera de vigencia. Devuelve un error, o null si se cambió.</summary>
    public async Task<string?> CambiarPasswordAsync(string identificador, string actual, string nueva, string? ip, CancellationToken ct = default)
    {
        var (credenciales, usuario) = await VerificarCredencialesAsync(identificador, actual, ct);
        var estado = credenciales == ResultadoAcceso.Permitido ? usuario!.ComprobarAcceso(DateTime.UtcNow) : credenciales;
        if (estado is not (ResultadoAcceso.Permitido or ResultadoAcceso.PasswordNoVigente))
        {
            usuarios.Auditar(usuario?.Guid, estado, ip);
            await usuarios.GuardarAsync(ct);
            return Mensaje(estado);
        }
        if (ValidarPassword(nueva, usuario!.NombreUsuario, usuario.Email) is { } error) return error;

        var anteriores = await usuarios.UltimosPasswordHashAsync(usuario.Guid, _opciones.PasswordHistorico, ct);
        if (anteriores.Prepend(usuario.PasswordHash).Any(h => passwords.Verificar(h, nueva)))
            return "La contraseña nueva no puede ser igual a una reciente.";

        usuarios.AgregarHistorico(usuario);
        usuario.EstablecerPassword(passwords.Hash(nueva), DateTime.UtcNow, TimeSpan.FromDays(_opciones.PasswordVigenciaDias));
        usuario.IntentosFallidos = 0;
        await usuarios.GuardarAsync(ct);
        return null;
    }

    public async Task<string?> RotarApiSecretAsync(Guid guid, CancellationToken ct = default)
    {
        if (await usuarios.ObtenerAsync(guid, ct) is not { } usuario) return null;
        var secreto = ApiSecretService.Rotar(usuario, DateTime.UtcNow.AddDays(_opciones.ApiSecretVigenciaDias));
        await usuarios.GuardarAsync(ct);
        return secreto;
    }

    /// <summary>Usuario de una sesión emitida antes, o null si la sesión ya no es válida.</summary>
    public Task<Usuario?> ValidarSesionAsync(string? guid, string? sello, CancellationToken ct = default) =>
        ValidarHuellaAsync(guid, Guid.TryParse(sello, out var valor) ? Sesion.Huella(valor) : null, ct);

    /// <summary>Igual que <see cref="ValidarSesionAsync"/>, a partir de la huella que lleva el access token.</summary>
    public async Task<Usuario?> ValidarHuellaAsync(string? guid, string? huella, CancellationToken ct = default)
    {
        if (!Guid.TryParse(guid, out var id) || huella is null) return null;
        var usuario = await usuarios.ObtenerAsync(id, ct);
        if (usuario is null || Sesion.Huella(usuario.SecurityStamp) != huella) return null;
        // El bloqueo temporal frena intentos de login; no debe permitir que un tercero cierre sesiones ajenas.
        return usuario.ComprobarAcceso(DateTime.UtcNow) is ResultadoAcceso.Permitido or ResultadoAcceso.BloqueoTemporal ? usuario : null;
    }

    public static string Mensaje(ResultadoAcceso estado) => estado switch
    {
        ResultadoAcceso.Bloqueado or ResultadoAcceso.ObjetoDeshabilitado => "La cuenta está bloqueada. Contacta con un administrador.",
        ResultadoAcceso.NoVerificado => "La cuenta está pendiente de verificación.",
        ResultadoAcceso.PasswordNoVigente => "La contraseña está fuera de su periodo de vigencia. Cámbiala para continuar.",
        _ => "Credenciales no válidas o cuenta bloqueada temporalmente."
    };

    private async Task<(ResultadoAcceso, Usuario?)> VerificarCredencialesAsync(string identificador, string password, CancellationToken ct)
    {
        if (password.Length > PasswordLongitudMaxima) return (ResultadoAcceso.CredencialesInvalidas, null);
        var usuario = await usuarios.BuscarPorLoginAsync(identificador, ct);
        if (usuario is null || usuario.BloqueadoHasta > DateTime.UtcNow)
        {
            passwords.VerificarFicticio(password);
            return (usuario is null ? ResultadoAcceso.CredencialesInvalidas : ResultadoAcceso.BloqueoTemporal, usuario);
        }
        if (passwords.Verificar(usuario.PasswordHash, password)) return (ResultadoAcceso.Permitido, usuario);

        await usuarios.RegistrarFalloAsync(usuario.Guid, _opciones.MaximoIntentos, DateTime.UtcNow.AddMinutes(_opciones.BloqueoMinutos), ct);
        return (ResultadoAcceso.CredencialesInvalidas, usuario);
    }

    private string? ValidarPassword(string password, string nombreUsuario, string email)
    {
        if (password.Length < _opciones.PasswordLongitudMinima || password.Length > PasswordLongitudMaxima)
            return $"La contraseña debe tener entre {_opciones.PasswordLongitudMinima} y {PasswordLongitudMaxima} caracteres.";
        if (password.Contains(nombreUsuario, StringComparison.OrdinalIgnoreCase) || password.Contains(email, StringComparison.OrdinalIgnoreCase))
            return "La contraseña no puede contener el nombre de usuario ni el email.";
        return null;
    }

    [GeneratedRegex(@"\A[A-Za-z0-9._-]{3,64}\z")]
    private static partial Regex NombreValido();

    [GeneratedRegex(@"\A[^@\s]+@[^@\s]+\.[^@\s]+\z")]
    private static partial Regex EmailValido();
}
