using Microsoft.Extensions.Logging;
using Sso.Application.Puertos;
using Sso.Domain;
using Sso.Domain.Organizacion;
using Sso.Domain.Puertos;

namespace Sso.Application;

public class RegistrarUsuario(
    IUsuarioRepository usuarios,
    IObjetoRepository objetos,
    IEmpresaRepository empresas,
    IHasherPassword passwords,
    PoliticaPassword politica,
    Auditoria auditoria,
    ICorreo correo,
    TimeProvider reloj,
    ILogger<RegistrarUsuario> log
)
{
    /// <summary>
    /// Devuelve un mensaje de error, o null si se ha recibido: queda pendiente de verificar y de que le asignen empresa. Si el nombre o el email ya existen
    /// contesta lo mismo y tarda lo mismo, para no decirle a cualquiera quién tiene cuenta: se avisa por correo a la dirección indicada.
    /// </summary>
    /// <param name="empresa">La que dice el usuario. Solo orienta al administrador.</param>
    public Task<string?> EjecutarAsync(
        string nombreUsuario,
        string email,
        string password,
        string empresa,
        ContextoAcceso? contexto = null,
        CancellationToken ct = default
    ) => CrearAsync(nombreUsuario, email, password, empresa, administrador: false, contexto, ct);

    /// <summary>Crea el primer administrador, ya verificado, y su empresa si no existe. Devuelve un error, o null si se creó.</summary>
    public Task<string?> PrimerAdministradorAsync(
        string nombreUsuario,
        string email,
        string password,
        string empresa,
        CancellationToken ct = default
    ) => CrearAsync(nombreUsuario, email, password, empresa, administrador: true, null, ct);

    public Task<bool> HayAdministradorAsync(CancellationToken ct = default) => usuarios.HayAdministradorAsync(ct);

    private async Task<string?> CrearAsync(
        string nombreUsuario,
        string email,
        string password,
        string empresa,
        bool administrador,
        ContextoAcceso? contexto,
        CancellationToken ct
    )
    {
        try
        {
            var rol = (await usuarios.RolesAsync(ct)).Single(r => r.Codigo == (administrador ? CodigoRol.Admin : CodigoRol.Usuario));
            var usuario = Usuario.Registrar(
                NombreUsuario.Crear(nombreUsuario),
                Email.Crear(email),
                await objetos.TipoAsync(TiposObjeto.Usuario, ct),
                rol,
                empresa
            );
            if (administrador)
            {
                usuario.AsignarA((await EmpresaAsync(empresa, ct)).Objeto);
                usuario.Verificar();
            }
            if (await politica.ValidarAsync(password, usuario, ct) is { } error)
                return error;
            usuario.EstablecerPassword(passwords.Hash(password), reloj.Ahora(), politica.Vigencia); // Antes de mirar si existe: es lo que tarda.
            if (await usuarios.ExisteAsync(usuario.NombreUsuario, usuario.Email, ct))
                return administrador ? new UsuarioDuplicadoException().Message : await AvisarDuplicadoAsync(usuario, contexto, ct);
            usuarios.Agregar(usuario);
            try
            {
                await usuarios.GuardarAsync(ct);
            }
            catch (UsuarioDuplicadoException) when (!administrador)
            {
                return await AvisarDuplicadoAsync(usuario, null, ct);
            } // Otra petición registró los mismos datos a la vez.
            await auditoria.RegistrarAsync(TipoEvento.Registro, usuario.Guid, contexto, ct: ct);
            log.LogInformation("Usuario {UsuarioGuid} registrado", usuario.Guid);
            return null;
        }
        catch (DominioException ex)
        {
            return ex.Message;
        }
    }

    /// <param name="contexto">Null si no se puede auditar, porque la inserción que ha fallado sigue pendiente.</param>
    private async Task<string?> AvisarDuplicadoAsync(Usuario usuario, ContextoAcceso? contexto, CancellationToken ct)
    {
        if (contexto is not null)
            await auditoria.RegistrarAsync(TipoEvento.Registro, null, contexto, "Rechazado: el nombre o el email ya existen.", ct: ct);
        correo.Encolar(
            new Mensaje(
                usuario.Email.Valor,
                "Tu solicitud de cuenta",
                """
                Alguien ha pedido una cuenta con esta dirección, y no se ha creado porque el email o el nombre de usuario ya están en uso.

                Si has sido tú y ya tenías cuenta, entra con ella. Si no, pídela otra vez con otro nombre de usuario. Si no has sido tú, no hagas nada.
                """
            )
        );
        return null;
    }

    private async Task<Empresa> EmpresaAsync(string razonSocial, CancellationToken ct)
    {
        if (
            (await empresas.ListarAsync(ct: ct)).FirstOrDefault(e =>
                e.RazonSocial.Equals(razonSocial.Trim(), StringComparison.OrdinalIgnoreCase)
            ) is
            { } existente
        )
            return (await empresas.ObtenerAsync(existente.Guid, ct))!;
        var nueva = new Empresa(await objetos.TipoAsync(TiposObjeto.Empresa, ct), razonSocial);
        empresas.Agregar(nueva);
        return nueva;
    }
}
