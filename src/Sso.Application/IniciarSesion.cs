using Sso.Domain;
using Sso.Domain.Puertos;

namespace Sso.Application;

/// <param name="Usuario">Presente si la contraseña era correcta y solo falta, como mucho, el segundo factor.</param>
/// <param name="Sesion">Presente solo si el acceso se completó.</param>
public record ResultadoLogin(ResultadoAcceso Estado, Usuario? Usuario, SesionUsuario? Sesion);

public class IniciarSesion(
    VerificadorCredenciales credenciales,
    ISeguridadRepository seguridad,
    IPasskeyRepository passkeys,
    IUsuarioRepository usuarios,
    AccesoAplicaciones aplicaciones,
    Autorizador autorizador,
    Alertas alertas,
    TimeProvider reloj
)
{
    /// <summary>Comprueba usuario y contraseña y, si se indica, el segundo factor.</summary>
    public async Task<ResultadoLogin> ConPasswordAsync(
        string identificador,
        string password,
        ContextoAcceso contexto,
        string? codigoMfa = null,
        CancellationToken ct = default
    )
    {
        using var traza = Instrumentacion.Trazas.StartActivity("sso.login");
        var (estado, usuario) = await credenciales.VerificarPasswordAsync(identificador, password, contexto.Ip, ct);
        // El estado de la cuenta solo se revela a quien conoce la contraseña.
        if (estado == ResultadoAcceso.Permitido)
            estado = usuario!.ComprobarAcceso(reloj.Ahora());
        if (
            estado == ResultadoAcceso.Permitido
            && contexto.Cliente is { } cliente
            && await aplicaciones.ConsultarAsync(usuario!, cliente, ct) is null
        )
            estado = ResultadoAcceso.AplicacionNoAsignada;
        if (estado != ResultadoAcceso.Permitido)
            return await RechazarAsync(estado, usuario, contexto, ct);

        if (usuario!.MfaActivo)
            return string.IsNullOrEmpty(codigoMfa)
                ? await RechazarAsync(ResultadoAcceso.MfaRequerido, usuario, contexto, ct)
                : await ComprobarMfaAsync(usuario, codigoMfa, contexto, ct);
        if (await autorizador.ExigeSegundoFactorAsync(usuario, ct))
            return await RechazarAsync(ResultadoAcceso.MfaPorActivar, usuario, contexto, ct);
        return await CompletarAsync(usuario, contexto, conMfa: false, ct);
    }

    /// <summary>Segundo paso del acceso web, tras una contraseña correcta.</summary>
    public async Task<ResultadoLogin> ConSegundoFactorAsync(
        Usuario usuario,
        string codigo,
        ContextoAcceso contexto,
        CancellationToken ct = default
    )
    {
        using var traza = Instrumentacion.Trazas.StartActivity("sso.login_mfa");
        var estado = usuario.ComprobarAcceso(reloj.Ahora());
        return estado == ResultadoAcceso.Permitido
            ? await ComprobarMfaAsync(usuario, codigo, contexto, ct)
            : await RechazarAsync(estado, usuario, contexto, ct);
    }

    /// <summary>Abre la sesión. Quien llama ya ha comprobado todos los factores.</summary>
    internal async Task<ResultadoLogin> CompletarAsync(Usuario usuario, ContextoAcceso contexto, bool conMfa, CancellationToken ct)
    {
        var (hayAnteriores, conocido) = await seguridad.ComprobarOrigenAsync(usuario.Guid, contexto.DispositivoId, contexto.Red, ct);
        var ahora = reloj.Ahora();
        usuario.RegistrarAcceso(ahora);
        var sesion = SesionUsuario.Abrir(usuario.Guid, contexto, conMfa, ahora);
        seguridad.Agregar(sesion);
        await credenciales.AuditarAsync(ResultadoAcceso.Permitido, usuario, contexto, ct);
        if (hayAnteriores && !conocido)
            await alertas.CrearAsync(
                TipoAlerta.AccesoNuevo,
                usuario,
                contexto.Ip,
                $"Acceso desde un dispositivo y una red nuevos: {ContextoAcceso.DescribirDispositivo(contexto.UserAgent)}.",
                ct
            );
        return new ResultadoLogin(ResultadoAcceso.Permitido, usuario, sesion);
    }

    /// <summary>Con una respuesta de WebAuthn ya comprobada. Equivale a dos factores: el dispositivo y el PIN o la biometría que lo desbloquean.</summary>
    public async Task<ResultadoLogin> ConPasskeyAsync(
        Passkey passkey,
        long contador,
        ContextoAcceso contexto,
        CancellationToken ct = default
    )
    {
        using var traza = Instrumentacion.Trazas.StartActivity("sso.login");
        var usuario = await usuarios.ObtenerAsync(passkey.UsuarioGuid, ct);
        if (usuario is null || !await passkeys.RegistrarUsoAsync(passkey.Guid, contador, reloj.Ahora(), ct))
            return await RechazarAsync(ResultadoAcceso.CredencialesInvalidas, usuario, contexto, ct);
        var estado = usuario.ComprobarAcceso(reloj.Ahora());
        return estado == ResultadoAcceso.Permitido
            ? await CompletarAsync(usuario, contexto, conMfa: true, ct)
            : await RechazarAsync(estado, usuario, contexto, ct);
    }

    private async Task<ResultadoLogin> ComprobarMfaAsync(Usuario usuario, string codigo, ContextoAcceso contexto, CancellationToken ct) =>
        await credenciales.VerificarMfaAsync(usuario, codigo, contexto.Ip, ct)
            ? await CompletarAsync(usuario, contexto, conMfa: true, ct)
            : await RechazarAsync(ResultadoAcceso.MfaInvalido, usuario, contexto, ct);

    private async Task<ResultadoLogin> RechazarAsync(
        ResultadoAcceso estado,
        Usuario? usuario,
        ContextoAcceso contexto,
        CancellationToken ct
    )
    {
        await credenciales.AuditarAsync(estado, usuario, contexto, ct);
        return new ResultadoLogin(estado, estado is ResultadoAcceso.MfaRequerido or ResultadoAcceso.MfaPorActivar ? usuario : null, null);
    }
}
