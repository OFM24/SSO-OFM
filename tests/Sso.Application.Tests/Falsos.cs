using Microsoft.Extensions.DependencyInjection;
using Sso.Application.Puertos;
using Sso.Domain;
using Sso.Domain.Puertos;
using Sso.Domain.Tests;

namespace Sso.Application.Tests;

public class RelojFalso : TimeProvider
{
    public DateTimeOffset Momento { get; set; } = new(2026, 1, 15, 12, 0, 0, TimeSpan.Zero);

    public override DateTimeOffset GetUtcNow() => Momento;
}

/// <summary>Persistencia y demás puertos en memoria.</summary>
public class Falsos
    : IUsuarioRepository,
        ISeguridadRepository,
        IHasherPassword,
        ICifradorSecretos,
        IPasswordsFiltradas,
        ICorreo,
        IDeteccionAtaques,
        ITokenRepository,
        IRegistroAplicaciones,
        IAuditoriaRepository,
        IRolRepository,
        IPasskeyRepository,
        IUnidadDeTrabajo,
        INotificadorCierre
{
    public Task<T> EnTransaccionAsync<T>(Func<Task<T>> trabajo, CancellationToken ct = default) => trabajo();

    public bool Disponible { get; set; }

    public Task<bool> NotificarAsync(AvisoCierre aviso, string destino, CancellationToken ct = default) =>
        throw new NotSupportedException();

    public List<Usuario> Usuarios { get; } = [];

    /// <summary>Administrador de todo, aparte de los usuarios de cada test.</summary>
    public Usuario Admin { get; } = Catalogo.NuevoUsuario("root", Catalogo.RolAdmin);
    public FalsaOrganizacion Organizacion { get; } = new();
    public List<SesionUsuario> Sesiones { get; } = [];
    public List<Alerta> Alertas { get; } = [];
    public List<EventoAuditoria> Eventos { get; } = [];
    public IEnumerable<ResultadoAcceso> Auditoria => Eventos.Where(e => e.Tipo == TipoEvento.Acceso).Select(e => e.Resultado!.Value);
    public List<ClienteOidc> Aplicaciones { get; } =
    [
        ClienteOidc.Crear(
            new()
            {
                ClientId = "api",
                Nombre = "API",
                Confidencial = true,
                Introspeccion = true,
            }
        ),
    ];
    public List<RolAplicacion> RolesApp { get; } = [];
    public List<Passkey> Passkeys { get; } = [];
    public string PrefijoHash { get; set; } = "hash:";
    public List<Mensaje> Correos { get; } = [];
    public List<TokenLargaDuracion> Tokens { get; } = [];
    public Dictionary<Guid, int> Fallos { get; } = [];
    public HashSet<string> Codigos { get; private set; } = [];
    public int VerificacionesFicticias { get; private set; }
    public bool Filtrada { get; set; }
    private readonly HashSet<string> _historico = [];
    private long _paso;

    public Task<Usuario?> ObtenerAsync(Guid guid, CancellationToken ct = default) =>
        Task.FromResult(Usuarios.Append(Admin).SingleOrDefault(u => u.Guid == guid));

    public Task<Usuario?> BuscarPorLoginAsync(string identificador, CancellationToken ct = default) =>
        Task.FromResult(Usuarios.SingleOrDefault(u => u.NombreUsuario.Valor == identificador || u.Email.Valor == identificador));

    public Task<Usuario?> BuscarPorApiSecretAsync(string apiSecret, DateTime ahoraUtc, CancellationToken ct = default) =>
        throw new NotSupportedException();

    public Task<bool> ExisteAsync(NombreUsuario nombreUsuario, Email email, CancellationToken ct = default) =>
        Task.FromResult(Usuarios.Any(u => u.NombreUsuario == nombreUsuario || u.Email == email));

    public Task<bool> HayAdministradorAsync(CancellationToken ct = default) =>
        Task.FromResult(Usuarios.Any(u => u.Rol.Codigo == CodigoRol.Admin));

    public Task<IReadOnlyList<string>> UltimosPasswordHashAsync(Guid guid, int cantidad, CancellationToken ct = default) =>
        Task.FromResult<IReadOnlyList<string>>([.. _historico]);

    public Task<bool> RegistrarFalloAsync(Guid guid, int maximo, DateTime bloqueadoHastaUtc, CancellationToken ct = default)
    {
        UltimoBloqueo = bloqueadoHastaUtc;
        return Task.FromResult((Fallos[guid] = Fallos.GetValueOrDefault(guid) + 1) == maximo);
    }

    public void Agregar(Usuario usuario) => Usuarios.Add(usuario);

    public void AgregarHistorico(Usuario usuario, DateTime ahoraUtc) => _historico.Add(usuario.PasswordHash);

    public Task<IReadOnlyList<Usuario>> ListarAsync(
        string? texto,
        int cantidad,
        IReadOnlyCollection<Guid>? ramas = null,
        CancellationToken ct = default
    ) => Task.FromResult<IReadOnlyList<Usuario>>([.. Usuarios.Where(u => ramas is null || ramas.Any(u.Objeto.EstaEn))]);

    public Task<IReadOnlyList<Rol>> RolesAsync(CancellationToken ct = default) => Task.FromResult<IReadOnlyList<Rol>>(Catalogo.Roles);

    public Task RegistrarAsync(EventoAuditoria evento, CancellationToken ct = default)
    {
        Eventos.Add(evento);
        return Task.CompletedTask;
    }

    public Task<IReadOnlyList<EventoAuditoria>> UltimosAsync(
        Guid? usuario,
        int cantidad,
        long? antesDe = null,
        CancellationToken ct = default
    ) => Task.FromResult<IReadOnlyList<EventoAuditoria>>(Eventos);

    public Task<long?> BuscarAlteracionAsync(CancellationToken ct = default) => Task.FromResult<long?>(null);

    public Task<IReadOnlyList<ClienteOidc>> ListarAsync(CancellationToken ct = default) =>
        Task.FromResult<IReadOnlyList<ClienteOidc>>(Aplicaciones);

    public Task<ClienteOidc?> ObtenerAsync(string clientId, CancellationToken ct = default) =>
        Task.FromResult(Aplicaciones.SingleOrDefault(a => a.ClientId == clientId));

    public Task GuardarAsync(ClienteOidc aplicacion, string? secreto, CancellationToken ct = default)
    {
        Aplicaciones.RemoveAll(a => a.ClientId == aplicacion.ClientId);
        Aplicaciones.Add(aplicacion);
        return Task.CompletedTask;
    }

    public Task<bool> BorrarAsync(string clientId, CancellationToken ct = default) =>
        Task.FromResult(Aplicaciones.RemoveAll(a => a.ClientId == clientId) == 1);

    public bool EsDeConfiguracion(string clientId) => clientId == "api";

    Task<IReadOnlyList<RolAplicacion>> IRolRepository.ListarAsync(string? clienteId, CancellationToken ct) =>
        Task.FromResult<IReadOnlyList<RolAplicacion>>(RolesApp);

    Task<IReadOnlyList<RolAplicacion>> IRolRepository.DeUsuarioAsync(Guid usuario, string? clienteId, CancellationToken ct) =>
        Task.FromResult<IReadOnlyList<RolAplicacion>>([]);

    public Task<bool> CrearAsync(RolAplicacion rol, CancellationToken ct = default) => throw new NotSupportedException();

    public Task<bool> BorrarAsync(Guid rol, CancellationToken ct = default) => throw new NotSupportedException();

    public Task EstablecerAsync(Guid usuario, IReadOnlyCollection<Guid> roles, CancellationToken ct = default) => Task.CompletedTask;

    public void Agregar(Passkey passkey) => Passkeys.Add(passkey);

    public Task<Passkey?> BuscarAsync(byte[] credencialId, CancellationToken ct = default) => throw new NotSupportedException();

    public Task<IReadOnlyList<Passkey>> DeUsuarioAsync(Guid usuario, CancellationToken ct = default) =>
        Task.FromResult<IReadOnlyList<Passkey>>(Passkeys);

    public Task<bool> RegistrarUsoAsync(Guid passkey, long contador, DateTime ahoraUtc, CancellationToken ct = default) =>
        Task.FromResult(contador > 0);

    public Task<bool> BorrarAsync(Guid passkey, Guid usuario, CancellationToken ct = default) => throw new NotSupportedException();

    public Task<int> BorrarTodasAsync(Guid usuario, CancellationToken ct = default) =>
        Task.FromResult(Passkeys.RemoveAll(p => p.UsuarioGuid == usuario));

    public Task GuardarAsync(CancellationToken ct = default) => Task.CompletedTask;

    public void Agregar(SesionUsuario sesion) => Sesiones.Add(sesion);

    public void Agregar(Alerta alerta) => Alertas.Add(alerta);

    public Task<SesionUsuario?> ObtenerSesionAsync(Guid sesion, Guid usuario, CancellationToken ct = default) =>
        Task.FromResult(Sesiones.SingleOrDefault(s => s.Guid == sesion && s.UsuarioGuid == usuario));

    public Task<IReadOnlyList<SesionUsuario>> SesionesActivasAsync(Guid usuario, DateTime ahoraUtc, CancellationToken ct = default) =>
        Task.FromResult<IReadOnlyList<SesionUsuario>>([.. Sesiones.Where(s => s.Expira > ahoraUtc)]);

    public Task RegistrarUsoAsync(Guid sesion, DateTime ahoraUtc, DateTime expiraUtc, CancellationToken ct = default) => Task.CompletedTask;

    public Task MarcarMfaAsync(Guid sesion, CancellationToken ct = default) => Task.CompletedTask;

    public Task<bool> CerrarSesionAsync(Guid sesion, Guid usuario, DateTime ahoraUtc, CancellationToken ct = default) =>
        Task.FromResult(Sesiones.RemoveAll(s => s.Guid == sesion && s.UsuarioGuid == usuario) == 1);

    public Task<int> CerrarSesionesAsync(Guid usuario, DateTime ahoraUtc, Guid? excepto = null, CancellationToken ct = default) =>
        Task.FromResult(Sesiones.RemoveAll(s => s.UsuarioGuid == usuario && s.Guid != excepto));

    public Task<(bool HayAnteriores, bool Conocido)> ComprobarOrigenAsync(
        Guid usuario,
        Guid? dispositivo,
        string? red,
        CancellationToken ct = default
    ) => Task.FromResult((Sesiones.Count > 0, Sesiones.Any(s => s.Red == red)));

    public Task<IReadOnlyList<Alerta>> UltimasAlertasAsync(Guid usuario, int cantidad, CancellationToken ct = default) =>
        Task.FromResult<IReadOnlyList<Alerta>>(Alertas);

    public Task<bool> ConsumirPasoTotpAsync(Guid usuario, long paso, CancellationToken ct = default)
    {
        if (paso <= _paso)
            return Task.FromResult(false);
        _paso = paso;
        return Task.FromResult(true);
    }

    public Task<bool> ConsumirCodigoRecuperacionAsync(Guid usuario, string hash, DateTime ahoraUtc, CancellationToken ct = default) =>
        Task.FromResult(Codigos.Remove(hash));

    public Task ReemplazarCodigosAsync(Guid usuario, IEnumerable<string> hashes, CancellationToken ct = default)
    {
        Codigos = [.. hashes];
        return Task.CompletedTask;
    }

    public Task<int> CodigosDisponiblesAsync(Guid usuario, CancellationToken ct = default) => Task.FromResult(Codigos.Count);

    public Task<int> BorrarSesionesAnterioresAsync(DateTime limiteUtc, CancellationToken ct = default) => throw new NotSupportedException();

    public void Agregar(TokenLargaDuracion token) => Tokens.Add(token);

    public Task<TokenLargaDuracion?> BuscarPorHashAsync(string hash, CancellationToken ct = default) =>
        Task.FromResult(Tokens.SingleOrDefault(t => t.Hash == hash));

    public Task<IReadOnlyList<TokenLargaDuracion>> VigentesAsync(Guid usuario, DateTime ahoraUtc, CancellationToken ct = default) =>
        Task.FromResult<IReadOnlyList<TokenLargaDuracion>>([.. Tokens.Where(t => t.UsuarioGuid == usuario && t.EstaVigente(ahoraUtc))]);

    public Task RegistrarUsoAsync(Guid token, DateTime ahoraUtc, CancellationToken ct = default) => Task.CompletedTask;

    public Task<bool> RevocarAsync(Guid token, Guid usuario, DateTime ahoraUtc, CancellationToken ct = default) =>
        Task.FromResult(Tokens.RemoveAll(t => t.Guid == token) == 1);

    public Task<int> RevocarTodosAsync(Guid usuario, DateTime ahoraUtc, CancellationToken ct = default) =>
        Task.FromResult(Tokens.RemoveAll(t => t.UsuarioGuid == usuario));

    public Task<int> BorrarAnterioresAsync(DateTime limiteUtc, CancellationToken ct = default) => throw new NotSupportedException();

    public string Hash(string password) => PrefijoHash + password;

    public bool Verificar(string hash, string password) => hash.Split(':')[1] == password;

    public bool NecesitaRenovarse(string hash) => !hash.StartsWith(PrefijoHash);

    public void VerificarFicticio(string password) => VerificacionesFicticias++;

    public string Cifrar(byte[] secreto, Guid usuario) => usuario + ":" + Convert.ToHexString(secreto);

    public byte[]? Descifrar(string cifrado, Guid usuario) =>
        cifrado.StartsWith(usuario + ":") ? Convert.FromHexString(cifrado[37..]) : null;

    public Task<bool> EstaFiltradaAsync(string password, CancellationToken ct = default) => Task.FromResult(Filtrada);

    public void Encolar(Mensaje mensaje) => Correos.Add(mensaje);

    public Task<bool> RegistrarFalloAsync() => Task.FromResult(false);

    public int Bloqueos { get; private set; }
    public DateTime? UltimoBloqueo { get; private set; }

    public Task<int> BloqueosRecientesAsync(Guid usuario) => Task.FromResult(Bloqueos);

    public Task RegistrarBloqueoAsync(Guid usuario)
    {
        Bloqueos++;
        Fallos[usuario] = 0;
        return Task.CompletedTask;
    }

    public IServiceProvider Servicios(TimeProvider reloj) =>
        new ServiceCollection()
            .AddLogging()
            .AddOptions()
            .AddSingleton(reloj)
            .AddSsoApplication()
            .AddSingleton<IUsuarioRepository>(this)
            .AddSingleton<ISeguridadRepository>(this)
            .AddSingleton<IHasherPassword>(this)
            .AddSingleton<ICifradorSecretos>(this)
            .AddSingleton<IPasswordsFiltradas>(this)
            .AddSingleton<ICorreo>(this)
            .AddSingleton<IDeteccionAtaques>(this)
            .AddSingleton<ITokenRepository>(this)
            .AddSingleton<IRegistroAplicaciones>(this)
            .AddSingleton<IAuditoriaRepository>(this)
            .AddSingleton<IRolRepository>(this)
            .AddSingleton<IPasskeyRepository>(this)
            .AddSingleton<IUnidadDeTrabajo>(this)
            .AddSingleton<INotificadorCierre>(this)
            .AddSingleton<IAvisoCierreRepository>(new CierreEnAplicacionesTests())
            .AddSingleton<IObjetoRepository>(Organizacion)
            .AddSingleton<IEmpresaRepository>(Organizacion)
            .AddSingleton<IAplicacionRepository>(Organizacion)
            .AddSingleton<IAccesoRepository>(Organizacion)
            .AddSingleton<IProveedorSsoRepository>(Organizacion)
            .BuildServiceProvider(validateScopes: false);
}
