using Sso.Domain;
using Sso.Domain.Organizacion;
using Sso.Domain.Puertos;
using Sso.Domain.Tests;
using AplicacionAsignable = Sso.Domain.Organizacion.Aplicacion;

namespace Sso.Application.Tests;

/// <summary>Empresas, aplicaciones asignables, accesos y proveedores en memoria.</summary>
public class FalsaOrganizacion : IObjetoRepository, IEmpresaRepository, IAplicacionRepository, IAccesoRepository, IProveedorSsoRepository
{
    public List<Empresa> Empresas { get; } = [];
    public List<AplicacionAsignable> Aplicaciones { get; } = [new("API", "api")];
    public List<EmpresaAplicacion> Asignaciones { get; } = [];
    public List<Acceso> Accesos { get; } = [];
    public List<ProveedorSso> Proveedores { get; } = [];
    public int Bloqueos { get; private set; }

    public Empresa Crear(string nombre, Empresa? matriz = null)
    {
        var empresa = new Empresa(Catalogo.TipoEmpresa, nombre, matriz: matriz);
        Empresas.Add(empresa);
        return empresa;
    }

    Task<Objeto?> IObjetoRepository.ObtenerAsync(Guid guid, CancellationToken ct) => Task.FromResult(Empresas.Select(e => e.Objeto).SingleOrDefault(o => o.Guid == guid));
    public Task<TipoObjeto> TipoAsync(Guid guid, CancellationToken ct = default) => Task.FromResult(Catalogo.Tipos.Single(t => t.Guid == guid));
    public Task<IReadOnlyList<Objeto>> RamaAsync(Guid raiz, CancellationToken ct = default) => throw new NotSupportedException();
    public Task<IAsyncDisposable> BloquearArbolAsync(CancellationToken ct = default)
    {
        Bloqueos++;
        return Task.FromResult<IAsyncDisposable>(new MemoryStream());
    }
    public void Agregar(Objeto objeto) => throw new NotSupportedException();

    public Task<Empresa?> ObtenerAsync(Guid guid, CancellationToken ct = default) => Task.FromResult(Empresas.SingleOrDefault(e => e.Guid == guid));
    public Task<Empresa?> DeObjetoAsync(Guid objeto, CancellationToken ct = default) => Task.FromResult(Empresas.SingleOrDefault(e => e.ObjetoGuid == objeto));
    public Task<IReadOnlyList<Empresa>> ListarAsync(IReadOnlyCollection<Guid>? ramas = null, CancellationToken ct = default) =>
        Task.FromResult<IReadOnlyList<Empresa>>([.. Empresas.Where(e => ramas is null || ramas.Any(e.Objeto.EstaEn)).OrderBy(e => e.RazonSocial)]);
    public void Agregar(Empresa empresa) => Empresas.Add(empresa);
    public Task GuardarAsync(CancellationToken ct = default) =>
        Empresas.Where(e => e.IdentificadorFiscal is not null).GroupBy(e => e.IdentificadorFiscal!.Valor).Any(g => g.Count() > 1) ? throw new IdentificadorFiscalDuplicadoException() : Task.CompletedTask;

    Task<IReadOnlyList<AplicacionAsignable>> IAplicacionRepository.ListarAsync(CancellationToken ct) => Task.FromResult<IReadOnlyList<AplicacionAsignable>>(Aplicaciones);
    Task<AplicacionAsignable?> IAplicacionRepository.BuscarAsync(string clientId, CancellationToken ct) => Task.FromResult(Aplicaciones.SingleOrDefault(a => a.ClientId == clientId));
    public Task RegistrarAsync(string clientId, string nombre, CancellationToken ct = default) => throw new NotSupportedException();
    public Task<IReadOnlyList<AplicacionAsignable>> DisponiblesAsync(Guid empresa, DateTime ahoraUtc, CancellationToken ct = default) =>
        Task.FromResult<IReadOnlyList<AplicacionAsignable>>([.. Aplicaciones.Where(a => a.Enabled && Asignaciones.Any(x => x.EmpresaGuid == empresa && x.AplicacionGuid == a.Guid && x.EstaVigente(ahoraUtc)))]);
    public async Task<bool> EstaDisponibleAsync(Guid empresa, string clientId, DateTime ahoraUtc, CancellationToken ct = default) =>
        (await DisponiblesAsync(empresa, ahoraUtc, ct)).Any(a => a.ClientId == clientId);
    public Task<IReadOnlyList<EmpresaAplicacion>> AsignacionesAsync(Guid empresa, CancellationToken ct = default) =>
        Task.FromResult<IReadOnlyList<EmpresaAplicacion>>([.. Asignaciones.Where(a => a.EmpresaGuid == empresa)]);
    public void Asignar(EmpresaAplicacion asignacion) => Asignaciones.Add(asignacion);
    public void Retirar(EmpresaAplicacion asignacion) => Asignaciones.Remove(asignacion);

    public Task<IReadOnlyList<Acceso>> DeUsuarioAsync(Guid usuario, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<Acceso>>([.. Accesos.Where(a => a.UsuarioGuid == usuario)]);
    public void Agregar(Acceso acceso) => Accesos.Add(acceso);
    public void Borrar(Acceso acceso) => Accesos.Remove(acceso);

    public Task<ProveedorSso?> BuscarAsync(string issuer, CancellationToken ct = default) => Task.FromResult(Proveedores.SingleOrDefault(p => p.Issuer == issuer));
    public void Agregar(ProveedorSso proveedor) => Proveedores.Add(proveedor);
    public Task<IdentidadSso?> BuscarIdentidadAsync(string issuer, string subject, CancellationToken ct = default) => throw new NotSupportedException();
    public Task<IReadOnlyList<IdentidadSso>> IdentidadesAsync(Guid objeto, CancellationToken ct = default) => throw new NotSupportedException();
    public Task<TokenSso?> BuscarTokenAsync(string hash, CancellationToken ct = default) => throw new NotSupportedException();
    public void Agregar(IdentidadSso identidad) => throw new NotSupportedException();
    public void Agregar(TokenSso token) => throw new NotSupportedException();
}
