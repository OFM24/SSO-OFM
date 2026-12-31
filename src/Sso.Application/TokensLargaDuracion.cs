using Microsoft.Extensions.Logging;
using Sso.Domain;
using Sso.Domain.Puertos;

namespace Sso.Application;

public record TokenValido(TokenLargaDuracion Token, AccesoConcedido Acceso);

/// <summary>Creación, validación y revocación de tokens de hasta 2 años.</summary>
public class TokensLargaDuracion(
    ITokenRepository tokens,
    IUsuarioRepository usuarios,
    AccesoAplicaciones acceso,
    VerificadorCredenciales credenciales,
    Alertas alertas,
    Auditoria auditoria,
    TimeProvider reloj,
    ILogger<TokensLargaDuracion> log
)
{
    /// <summary>Tiempo que se conservan los caducados y revocados, por si hay que investigar un incidente.</summary>
    public static readonly TimeSpan Retencion = TimeSpan.FromDays(180);

    /// <summary>APIs para las que puede pedirlos: las que saben validarlos y su empresa tiene asignadas.</summary>
    public async Task<IReadOnlyList<ClienteOidc>> ApisAsync(Usuario usuario, CancellationToken ct = default) =>
        [.. (await acceso.PermitidasAsync(usuario, ct)).Where(a => a.Introspeccion)];

    public Task<IReadOnlyList<TokenLargaDuracion>> VigentesAsync(Guid usuario, CancellationToken ct = default) =>
        tokens.VigentesAsync(usuario, reloj.Ahora(), ct);

    /// <summary>Exige tener segundo factor y confirmar la identidad: equivale a entregar hasta 2 años de acceso.</summary>
    public async Task<(string? Error, string? Valor)> CrearAsync(
        Usuario usuario,
        string nombre,
        string api,
        int meses,
        string password,
        string? codigo,
        ContextoAcceso contexto,
        CancellationToken ct = default
    )
    {
        if (!usuario.MfaActivo)
            return ("Activa la verificación en dos pasos para poder crear tokens.", null);
        if ((await ApisAsync(usuario, ct)).All(a => a.ClientId != api))
            return ("Elige una API de la lista.", null);
        if ((await tokens.VigentesAsync(usuario.Guid, reloj.Ahora(), ct)).Count >= TokenLargaDuracion.MaximoPorUsuario)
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
        if (await credenciales.ConfirmarIdentidadAsync(usuario, password, codigo, contexto, ct) is { } error)
            return (error, null);

        tokens.Agregar(token);
        await auditoria.RegistrarAsync(
            TipoEvento.TokenCreado,
            usuario.Guid,
            contexto,
            $"{token.Guid} para {api}, hasta {token.Expira:yyyy-MM-dd}.",
            ct: ct
        ); // Guarda también el token.
        log.LogInformation(
            "Token {TokenGuid} creado por {UsuarioGuid} para {Api}, caduca {Expira:yyyy-MM-dd}",
            token.Guid,
            usuario.Guid,
            api,
            token.Expira
        );
        await alertas.CrearAsync(
            TipoAlerta.TokenCreado,
            usuario,
            contexto.Ip,
            $"Se ha creado el token \"{token.Nombre}\" para {api}, válido hasta el {token.Expira:yyyy-MM-dd}.",
            ct
        );
        return (null, valor);
    }

    /// <summary>Devuelve null si no existe, caducó, se revocó o su usuario ya no puede acceder, él mismo o su empresa.</summary>
    public async Task<TokenValido?> ValidarAsync(string valor, CancellationToken ct = default)
    {
        if (!TokenLargaDuracion.TieneFormato(valor) || await tokens.BuscarPorHashAsync(Secretos.Hash(valor), ct) is not { } token)
            return null;
        var ahora = reloj.Ahora();
        if (
            !token.EstaVigente(ahora)
            || await usuarios.ObtenerAsync(token.UsuarioGuid, ct) is not { PuedeUsarTokens: true } usuario
            || await acceso.ConsultarAsync(usuario, token.Api, ct) is not { } concedido
        )
            return null;
        if (token.UltimoUso is null || ahora - token.UltimoUso > TimeSpan.FromMinutes(5))
            await tokens.RegistrarUsoAsync(token.Guid, ahora, ct);
        return new TokenValido(token, concedido);
    }

    public async Task RevocarAsync(Guid token, Guid usuario, ContextoAcceso contexto, CancellationToken ct = default)
    {
        if (!await tokens.RevocarAsync(token, usuario, reloj.Ahora(), ct))
            return;
        await auditoria.RegistrarAsync(TipoEvento.TokenRevocado, usuario, contexto, $"{token}.", ct: ct);
        log.LogInformation("Token {TokenGuid} revocado por {UsuarioGuid}", token, usuario);
    }

    public async Task RevocarTodosAsync(Guid usuario, ContextoAcceso contexto, CancellationToken ct = default)
    {
        var revocados = await tokens.RevocarTodosAsync(usuario, reloj.Ahora(), ct);
        await auditoria.RegistrarAsync(TipoEvento.TokenRevocado, usuario, contexto, $"Todos: {revocados}.", ct: ct);
        log.LogInformation("{Revocados} tokens revocados de {UsuarioGuid}", revocados, usuario);
    }

    public Task<int> BorrarAntiguosAsync(CancellationToken ct = default) => tokens.BorrarAnterioresAsync(reloj.Ahora() - Retencion, ct);
}
