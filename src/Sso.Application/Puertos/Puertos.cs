using Sso.Domain;
using Sso.Domain.Puertos;

namespace Sso.Application.Puertos;

/// <summary>Hash lento y con sal, propio de contraseñas.</summary>
public interface IHasherPassword
{
    string Hash(string password);
    bool Verificar(string hash, string password);

    /// <summary>El hash usa un algoritmo o parámetros más débiles que los actuales.</summary>
    bool NecesitaRenovarse(string hash);

    /// <summary>Consume el mismo tiempo que una verificación real, para no revelar si el usuario existe.</summary>
    void VerificarFicticio(string password);
}

/// <summary>Cifra secretos que hay que poder recuperar. Cada uno queda ligado a su usuario.</summary>
public interface ICifradorSecretos
{
    string Cifrar(byte[] secreto, Guid usuario);

    /// <summary>Devuelve null si no se puede descifrar, por ejemplo porque se perdieron las claves.</summary>
    byte[]? Descifrar(string cifrado, Guid usuario);
}

public interface IPasswordsFiltradas
{
    /// <summary>Devuelve false también si no se pudo consultar.</summary>
    Task<bool> EstaFiltradaAsync(string password, CancellationToken ct = default);
}

public record Mensaje(string Para, string Asunto, string Texto);

public interface ICorreo
{
    /// <summary>No espera al envío. No hace nada si no hay servidor configurado.</summary>
    void Encolar(Mensaje mensaje);
}

/// <summary>Aplicaciones registradas. El secreto se guarda como hash.</summary>
public interface IRegistroAplicaciones
{
    Task<IReadOnlyList<ClienteOidc>> ListarAsync(CancellationToken ct = default);
    Task<ClienteOidc?> ObtenerAsync(string clientId, CancellationToken ct = default);

    /// <remarks>Escribe en dos tablas, la de clientes y la de aplicaciones asignables: llamar dentro de una <see cref="IUnidadDeTrabajo"/>.</remarks>
    /// <param name="secreto">Nulo para conservar el que tenga.</param>
    Task GuardarAsync(ClienteOidc aplicacion, string? secreto, CancellationToken ct = default);
    Task<bool> BorrarAsync(string clientId, CancellationToken ct = default);
    bool EsDeConfiguracion(string clientId);
}

/// <summary>Entrega a una aplicación el aviso de que se ha cerrado una sesión.</summary>
public interface INotificadorCierre
{
    /// <summary>Se puede firmar el aviso: exige un emisor fijo.</summary>
    bool Disponible { get; }

    /// <summary>Devuelve false si no lo ha recibido y hay que volver a intentarlo.</summary>
    Task<bool> NotificarAsync(AvisoCierre aviso, string destino, CancellationToken ct = default);
}

public interface IDeteccionAtaques
{
    /// <summary>Cuenta un fallo entre todas las instancias. Devuelve true cuando toca avisar de un ataque masivo.</summary>
    Task<bool> RegistrarFalloAsync();

    /// <summary>Veces que esa cuenta se ha bloqueado por fallos en las últimas 24 horas, más o menos.</summary>
    Task<int> BloqueosRecientesAsync(Guid usuario);
    Task RegistrarBloqueoAsync(Guid usuario);
}
