using Sso.Application.Puertos;
using Sso.Domain;
using Sso.Domain.Puertos;

namespace Sso.Application.Tests;

/// <summary>A quién se avisa de que una sesión se ha cerrado, y cuántas veces se insiste.</summary>
public class CierreEnAplicacionesTests : IAvisoCierreRepository, INotificadorCierre
{
    private readonly RelojFalso _reloj = new();
    private readonly Falsos _falsos = new();
    private readonly CierreEnAplicaciones _cierre;
    private readonly List<double> _envios = []; // Segundos desde el principio.
    private (AvisoCierre Aviso, DateTime Proximo, bool Entregado)? _fila;
    private bool _responde;
    private bool _otraSeAdelanta;

    public CierreEnAplicacionesTests() => _cierre = new(this, _falsos, this, _reloj);

    private async Task CerrarSesionAsync(string? logoutUri)
    {
        var crm = ClienteOidc.Crear(
            new()
            {
                ClientId = "crm",
                Nombre = "CRM",
                LogoutUri = logoutUri,
            }
        );
        _falsos.Aplicaciones.Add(crm);
        await _cierre.ApuntarAsync(Guid.NewGuid(), crm);
    }

    private async Task EsperarAsync(TimeSpan tiempo)
    {
        var inicio = _reloj.Momento;
        for (; _reloj.Momento <= inicio + tiempo; _reloj.Momento += TimeSpan.FromSeconds(1))
        {
            var antes = _envios.Count;
            await _cierre.EnviarPendientesAsync();
            if (_envios.Count > antes)
                _envios[^1] = (_reloj.Momento - inicio).TotalSeconds;
        }
    }

    [Fact]
    public async Task Si_no_contesta_se_insiste_seis_veces_esperando_cada_vez_el_doble()
    {
        await CerrarSesionAsync("https://crm.example.com/logout");
        await EsperarAsync(TimeSpan.FromHours(2));
        Assert.Equal([0, 30, 90, 210, 450, 930], _envios);
        Assert.False(_fila!.Value.Entregado);
    }

    [Fact]
    public async Task En_cuanto_lo_recibe_no_se_le_avisa_mas()
    {
        await CerrarSesionAsync("https://crm.example.com/logout");
        await EsperarAsync(TimeSpan.FromSeconds(10));
        _responde = true;
        await EsperarAsync(TimeSpan.FromHours(2));
        Assert.Equal(2, _envios.Count);
        Assert.True(_fila!.Value.Entregado);
    }

    [Fact]
    public async Task No_se_avisa_a_quien_no_lo_pide_ni_si_lo_hace_otra_instancia()
    {
        await CerrarSesionAsync(null);
        Assert.Null(_fila);
        _falsos.Aplicaciones.Clear();
        await CerrarSesionAsync("https://crm.example.com/logout");
        _otraSeAdelanta = true;
        await EsperarAsync(TimeSpan.FromMinutes(1));
        Assert.Empty(_envios);
        (_otraSeAdelanta, _) = (false, _falsos.Aplicaciones.RemoveAll(_ => true)); // Se ha borrado: ya no hay a quién avisar.
        await EsperarAsync(TimeSpan.FromMinutes(1));
        Assert.Empty(_envios);
        Assert.True(_fila!.Value.Entregado);
    }

    Task IAvisoCierreRepository.RegistrarParticipanteAsync(Guid sesion, string clienteId, CancellationToken ct)
    {
        _fila = (new AvisoCierre(sesion, Guid.NewGuid(), clienteId, 0), DateTime.MinValue, false);
        return Task.CompletedTask;
    }

    Task<IReadOnlyList<AvisoCierre>> IAvisoCierreRepository.PendientesAsync(
        int maximoIntentos,
        int cantidad,
        DateTime ahoraUtc,
        CancellationToken ct
    ) =>
        Task.FromResult<IReadOnlyList<AvisoCierre>>(
            _fila is { Entregado: false } fila && fila.Aviso.Intentos < maximoIntentos && fila.Proximo <= ahoraUtc ? [fila.Aviso] : []
        );

    Task<bool> IAvisoCierreRepository.ReservarAsync(AvisoCierre aviso, DateTime reintentarUtc, CancellationToken ct)
    {
        if (_otraSeAdelanta)
            return Task.FromResult(false);
        _fila = (aviso with { Intentos = aviso.Intentos + 1 }, reintentarUtc, false);
        return Task.FromResult(true);
    }

    Task IAvisoCierreRepository.CompletarAsync(AvisoCierre aviso, DateTime ahoraUtc, CancellationToken ct)
    {
        _fila = _fila!.Value with { Entregado = true };
        return Task.CompletedTask;
    }

    bool INotificadorCierre.Disponible => true;

    Task<bool> INotificadorCierre.NotificarAsync(AvisoCierre aviso, string destino, CancellationToken ct)
    {
        Assert.Equal("https://crm.example.com/logout", destino);
        _envios.Add(0);
        return Task.FromResult(_responde);
    }
}
