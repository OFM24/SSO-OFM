using Microsoft.Extensions.Logging;
using Sso.Application.Puertos;
using Sso.Domain;
using Sso.Domain.Puertos;

namespace Sso.Application;

public class RegistrarUsuario(IUsuarioRepository usuarios, IHasherPassword passwords, PoliticaPassword politica, Auditoria auditoria, TimeProvider reloj, ILogger<RegistrarUsuario> log)
{
    /// <summary>Devuelve un mensaje de error, o null si el usuario se creó (pendiente de verificar).</summary>
    public Task<string?> EjecutarAsync(string nombreUsuario, string email, string password, string empresa, ContextoAcceso? contexto = null, CancellationToken ct = default) =>
        CrearAsync(nombreUsuario, email, password, empresa, administrador: false, contexto, ct);

    /// <summary>Crea el primer administrador, ya verificado. Devuelve un error, o null si se creó.</summary>
    public Task<string?> PrimerAdministradorAsync(string nombreUsuario, string email, string password, string empresa, CancellationToken ct = default) =>
        CrearAsync(nombreUsuario, email, password, empresa, administrador: true, null, ct);

    public Task<bool> HayAdministradorAsync(CancellationToken ct = default) => usuarios.HayAdministradorAsync(ct);

    private async Task<string?> CrearAsync(string nombreUsuario, string email, string password, string empresa, bool administrador, ContextoAcceso? contexto, CancellationToken ct)
    {
        try
        {
            var usuario = Usuario.Registrar(NombreUsuario.Crear(nombreUsuario), Email.Crear(email), empresa, administrador ? Rol.AdminId : Rol.UsuarioId);
            if (administrador) usuario.Verificar();
            if (await politica.ValidarAsync(password, usuario, ct) is { } error) return error;
            if (await usuarios.ExisteAsync(usuario.NombreUsuario, usuario.Email, ct)) throw new UsuarioDuplicadoException();
            usuario.EstablecerPassword(passwords.Hash(password), reloj.Ahora(), politica.Vigencia);
            usuarios.Agregar(usuario);
            await usuarios.GuardarAsync(ct); // También falla si otra petición registró los mismos datos a la vez.
            await auditoria.RegistrarAsync(TipoEvento.Registro, usuario.Guid, contexto, ct: ct);
            log.LogInformation("Usuario {UsuarioGuid} registrado", usuario.Guid);
            return null;
        }
        catch (DominioException ex)
        {
            return ex.Message;
        }
    }
}
