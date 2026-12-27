using Microsoft.Extensions.Logging;
using Sso.Application.Puertos;
using Sso.Domain;
using Sso.Domain.Puertos;

namespace Sso.Application;

public record TokenValido(Usuario Usuario, TokenLargaDuracion Token);

/// <summary>Creación, validación y revocación de tokens de hasta 2 años.</summary>
public class TokensLargaDuracion(ITokenRepository tokens, IUsuarioRepository usuarios, ICatalogoApis apis, VerificadorCredenciales credenciales,
    Alertas alertas, TimeProvider reloj, ILogger<TokensLargaDuracion> log)
{
    /// <summary>Tiempo que se conservan los caducados y revocados, por si hay que investigar un incidente.</summary>
    public static readonly TimeSpan Retencion = TimeSpan.FromDays(180);

    public IReadOnlyList<ApiDisponible> Apis => apis.Listar();

    public Task<IReadOnlyList<TokenLargaDuracion>> VigentesAsync(Guid usuario, CancellationToken ct = default) => tokens.VigentesAsync(usuario, ct);

    /// <summary>Exige tener segundo factor y confirmar la identidad: equivale a entregar hasta 2 años de acceso.</summary>
    public async Task<(string? Error, string? Valor)> CrearAsync(Usuario usuario, string nombre, string api, int meses, string password, string? codigo,
        ContextoAcceso contexto, CancellationToken ct = default)
    {
        if (!usuario.MfaActivo) return ("Activa la verificación en dos pasos para poder crear tokens.", null);
        if (Apis.All(a => a.Id != api)) return ("Elige una API de la lista.", null);
        if ((await tokens.VigentesAsync(usuario.Guid, ct)).Count >= TokenLargaDuracion.MaximoPorUsuario)
            return ($"No puedes tener más de {TokenLargaDuracion.MaximoPorUsuario} tokens. Revoca alguno que ya no uses.", null);
        TokenLargaDuracion token;
        string valor;
        try
        {
            (token, valor) = TokenLargaDuracion.Emitir(usuario.Guid, nombre, api, meses, reloj.Ahora());
        }
        catch (DominioException ex)
        {
            return (ex.Message, null);
        }
        // Lo último, para no gastar un código si los datos no sirven.
        if (await credenciales.ConfirmarIdentidadAsync(usuario, password, codigo, contexto, ct) is { } error) return (error, null);

        tokens.Agregar(token);
        await tokens.GuardarAsync(ct);
        log.LogInformation("Token {TokenGuid} creado por {UsuarioGuid} para {Api}, caduca {Expira:yyyy-MM-dd}", token.Guid, usuario.Guid, api, token.Expira);
        await alertas.CrearAsync(TipoAlerta.TokenCreado, usuario, contexto.Ip,
            $"Se ha creado el token \"{token.Nombre}\" para {api}, válido hasta el {token.Expira:yyyy-MM-dd}.", ct);
        return (null, valor);
    }

    /// <summary>Devuelve null si no existe, caducó, se revocó o su usuario ya no puede acceder.</summary>
    public async Task<TokenValido?> ValidarAsync(string valor, CancellationToken ct = default)
    {
        if (!TokenLargaDuracion.TieneFormato(valor) || await tokens.BuscarPorHashAsync(Secretos.Hash(valor), ct) is not { } token) return null;
        var ahora = reloj.Ahora();
        if (!token.EstaVigente(ahora) || await usuarios.ObtenerAsync(token.UsuarioGuid, ct) is not { PuedeUsarTokens: true } usuario) return null;
        if (token.UltimoUso is null || ahora - token.UltimoUso > TimeSpan.FromMinutes(5)) await tokens.RegistrarUsoAsync(token.Guid, ct);
        return new TokenValido(usuario, token);
    }

    public async Task RevocarAsync(Guid token, Guid usuario, CancellationToken ct = default)
    {
        if (await tokens.RevocarAsync(token, usuario, ct)) log.LogInformation("Token {TokenGuid} revocado por {UsuarioGuid}", token, usuario);
    }

    public async Task RevocarTodosAsync(Guid usuario, CancellationToken ct = default) =>
        log.LogInformation("{Revocados} tokens revocados de {UsuarioGuid}", await tokens.RevocarTodosAsync(usuario, ct), usuario);

    public Task<int> BorrarAntiguosAsync(CancellationToken ct = default) => tokens.BorrarAnterioresAsync(reloj.Ahora() - Retencion, ct);
}
