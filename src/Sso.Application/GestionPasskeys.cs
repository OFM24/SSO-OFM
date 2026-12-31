using Sso.Domain;
using Sso.Domain.Puertos;

namespace Sso.Application;

/// <summary>El usuario administra sus passkeys. La criptografía de WebAuthn la comprueba la web antes de llamar aquí.</summary>
public class GestionPasskeys(
    IPasskeyRepository passkeys,
    VerificadorCredenciales credenciales,
    IUnidadDeTrabajo trabajo,
    Alertas alertas,
    Auditoria auditoria,
    TimeProvider reloj
)
{
    public Task<IReadOnlyList<Passkey>> ListarAsync(Guid usuario, CancellationToken ct = default) => passkeys.DeUsuarioAsync(usuario, ct);

    public Task<Passkey?> BuscarAsync(byte[] credencialId, CancellationToken ct = default) => passkeys.BuscarAsync(credencialId, ct);

    /// <summary>Paso previo a registrar una: quien use un equipo ajeno no debe poder añadir la suya. Devuelve un error, o null.</summary>
    public async Task<string?> AutorizarAltaAsync(
        Usuario usuario,
        string password,
        string? codigo,
        ContextoAcceso contexto,
        CancellationToken ct = default
    ) =>
        (await passkeys.DeUsuarioAsync(usuario.Guid, ct)).Count >= Passkey.MaximoPorUsuario
            ? $"No puedes tener más de {Passkey.MaximoPorUsuario} passkeys."
            : await credenciales.ConfirmarIdentidadAsync(usuario, password, codigo, contexto, ct);

    /// <summary>Guarda una credencial ya comprobada. Devuelve un error, o null.</summary>
    public async Task<string?> AgregarAsync(
        Usuario usuario,
        string nombre,
        byte[] credencialId,
        byte[] clavePublica,
        long contador,
        ContextoAcceso contexto,
        CancellationToken ct = default
    )
    {
        Passkey passkey;
        try
        {
            passkey = new Passkey(usuario.Guid, nombre, credencialId, clavePublica, contador, reloj.Ahora());
        }
        catch (DominioException ex)
        {
            return ex.Message;
        }
        var detalle = $"Se ha añadido la passkey \"{passkey.Nombre}\".";
        passkeys.Agregar(passkey);
        await AuditarAsync(usuario, detalle, contexto, ct); // Guarda también la passkey.
        await AvisarAsync(usuario, detalle, contexto, ct);
        return null;
    }

    public async Task BorrarAsync(Usuario usuario, Guid passkey, ContextoAcceso contexto, CancellationToken ct = default)
    {
        const string Detalle = "Se ha borrado una passkey.";
        var borrada = await trabajo.EnTransaccionAsync(
            async () =>
            {
                if (!await passkeys.BorrarAsync(passkey, usuario.Guid, ct))
                    return false;
                await AuditarAsync(usuario, Detalle, contexto, ct);
                return true;
            },
            ct
        );
        if (borrada)
            await AvisarAsync(usuario, Detalle, contexto, ct);
    }

    private Task AuditarAsync(Usuario usuario, string detalle, ContextoAcceso contexto, CancellationToken ct) =>
        auditoria.RegistrarAsync(TipoEvento.PasskeyModificada, usuario.Guid, contexto, detalle, ct: ct);

    private Task AvisarAsync(Usuario usuario, string detalle, ContextoAcceso contexto, CancellationToken ct) =>
        alertas.CrearAsync(TipoAlerta.PasskeyModificada, usuario, contexto.Ip, detalle, ct);
}
