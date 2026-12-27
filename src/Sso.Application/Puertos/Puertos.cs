namespace Sso.Application.Puertos;

/// <summary>Hash lento y con sal, propio de contraseñas.</summary>
public interface IHasherPassword
{
    string Hash(string password);
    bool Verificar(string hash, string password);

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

public record ApiDisponible(string Id, string Nombre);

public interface ICatalogoApis
{
    /// <summary>APIs para las que se pueden pedir tokens de larga duración.</summary>
    IReadOnlyList<ApiDisponible> Listar();
}

public interface IDeteccionAtaques
{
    /// <summary>Cuenta un fallo entre todas las instancias. Devuelve true cuando toca avisar de un ataque masivo.</summary>
    Task<bool> RegistrarFalloAsync();
}
