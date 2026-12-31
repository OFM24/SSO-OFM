using Artifact.Sso.MySql.Context;
using Artifact.Sso.MySql.Repositories;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Sso.Application;
using Sso.Domain;
using Sso.Domain.Puertos;

namespace Sso.Api.Tests;

/// <summary>Lo que ocurre si algo se rompe a mitad.</summary>
public class ComportamientoTests(SsoFactory sso) : IClassFixture<SsoFactory>
{
    private static readonly ContextoAcceso Casa = new(TipoSesion.Web, null, "10.0.0.1", "10.0.0.0/24", null, null);

    /// <summary>Como el de verdad, pero la conexión se corta al revocar.</summary>
    private sealed class TokensQueFallan(SsoDbContext db) : TokenRepository(db), ITokenRepository
    {
        Task<int> ITokenRepository.RevocarTodosAsync(Guid usuario, DateTime ahoraUtc, CancellationToken ct) =>
            throw new IOException("Se ha cortado.");
    }

    private async Task<(Guid Usuario, Actor Admin)> CuentasAsync() =>
        ((await sso.LeerAsync(await sso.RegistrarAsync())).Guid, new((await sso.LeerAsync("admin")).Guid, Casa));

    private async Task<int> EventosAsync(Guid usuario, string detalle)
    {
        await using var db = sso.CrearContexto();
        return await db.Auditoria.CountAsync(e => e.UsuarioGuid == usuario && e.Detalle == detalle);
    }

    [Fact]
    public async Task Bloquear_a_alguien_lo_hace_todo_o_no_hace_nada()
    {
        var (usuario, admin) = await CuentasAsync();
        using var roto = sso.WithWebHostBuilder(b => b.ConfigureTestServices(s => s.AddScoped<ITokenRepository, TokensQueFallan>()));
        await using (var ambito = roto.Services.CreateAsyncScope())
            await Assert.ThrowsAsync<IOException>(() =>
                ambito.ServiceProvider.GetRequiredService<AdministrarUsuarios>().BloquearAsync(usuario, admin)
            );
        await using (var db = sso.CrearContexto())
            Assert.False((await db.Usuarios.SingleAsync(u => u.Guid == usuario)).Blocked);
        Assert.Equal(0, await EventosAsync(usuario, "bloquear"));

        await using (var ambito = sso.Services.CreateAsyncScope())
        {
            Assert.True(await ambito.ServiceProvider.GetRequiredService<AdministrarUsuarios>().BloquearAsync(usuario, admin));
            Assert.Equal((true, null), await ambito.ServiceProvider.GetRequiredService<ConsultarAuditoria>().ComprobarAsync(admin.Guid));
        }
        await using (var db = sso.CrearContexto())
            Assert.True((await db.Usuarios.SingleAsync(u => u.Guid == usuario)).Blocked);
        Assert.Equal(1, await EventosAsync(usuario, "bloquear"));
    }

    /// <summary>La conexión se corta al anotar el cambio.</summary>
    private sealed class AuditoriaQueFalla(SsoDbContext db, ISelloAuditoria sello) : AuditoriaRepository(db, sello), IAuditoriaRepository
    {
        Task IAuditoriaRepository.RegistrarAsync(EventoAuditoria evento, CancellationToken ct) => throw new IOException("Se ha cortado.");
    }

    private async Task CortandoLaAuditoriaAsync(Func<IServiceProvider, Task> accion)
    {
        using var roto = sso.WithWebHostBuilder(b => b.ConfigureTestServices(s => s.AddScoped<IAuditoriaRepository, AuditoriaQueFalla>()));
        await using var ambito = roto.Services.CreateAsyncScope();
        await Assert.ThrowsAsync<IOException>(() => accion(ambito.ServiceProvider));
    }

    [Fact]
    public async Task Una_empresa_no_se_crea_si_no_se_puede_auditar()
    {
        var (_, admin) = await CuentasAsync();
        await CortandoLaAuditoriaAsync(s => s.GetRequiredService<AdministrarEmpresas>().CrearAsync("Sin rastro", null, null, admin));
        await using var db = sso.CrearContexto();
        Assert.False(await db.Empresas.AnyAsync(e => e.RazonSocial == "Sin rastro"));
    }

    [Fact]
    public async Task Una_aplicacion_no_se_crea_ni_se_borra_si_no_se_puede_auditar()
    {
        var (_, admin) = await CuentasAsync();
        var nueva = new DatosCliente
        {
            ClientId = "sin-rastro",
            Nombre = "Sin rastro",
            Confidencial = true,
        };
        await CortandoLaAuditoriaAsync(s => s.GetRequiredService<AdministrarAplicaciones>().GuardarAsync(nueva, true, admin));
        await using (var db = sso.CrearContexto())
            Assert.False(await db.Aplicaciones.AnyAsync(a => a.ClientId == "sin-rastro"));

        await using var ambito = sso.Services.CreateAsyncScope();
        var casos = ambito.ServiceProvider.GetRequiredService<AdministrarAplicaciones>();
        Assert.NotNull((await casos.GuardarAsync(nueva, true, admin)).Secreto); // Se puede repetir, y ahora sí se ve el secreto.
        await CortandoLaAuditoriaAsync(s => s.GetRequiredService<AdministrarAplicaciones>().BorrarAsync("sin-rastro", admin));
        Assert.True(await casos.BorrarAsync("sin-rastro", admin));
    }

    [Fact]
    public async Task El_segundo_factor_no_se_activa_si_no_se_puede_auditar()
    {
        var (guid, _) = await CuentasAsync();
        await CortandoLaAuditoriaAsync(async s =>
        {
            var (usuario, mfa) = (
                (await s.GetRequiredService<IUsuarioRepository>().ObtenerAsync(guid))!,
                s.GetRequiredService<GestionMfa>()
            );
            var secreto = await mfa.ObtenerSecretoPendienteAsync(usuario);
            await mfa.ActivarAsync(usuario, null, "", SsoFactory.CodigoTotp(secreto), Casa);
        });
        await using var db = sso.CrearContexto();
        Assert.False((await db.Usuarios.SingleAsync(u => u.Guid == guid)).MfaActivo);
        Assert.Equal(0, await db.CodigosRecuperacion.CountAsync(c => c.UsuarioGuid == guid));
    }

    [Fact]
    public async Task Con_una_clave_de_auditoria_que_no_se_puede_leer_no_arranca_ni_la_sustituye()
    {
        var (_, admin) = await CuentasAsync();
        await using var db = sso.CrearContexto();
        Task<string> ClaveAsync() =>
            db.Database.SqlQuery<string>($"SELECT `Clave` AS `Value` FROM `auditoria_cadena` WHERE `Id` = 1").SingleAsync();
        var buena = await ClaveAsync();
        var ajena = Convert.ToBase64String(new byte[200]); // Cifrada con otro certificado.
        await db.Database.ExecuteSqlAsync($"UPDATE `auditoria_cadena` SET `Clave` = {ajena} WHERE `Id` = 1");
        using (var otra = sso.WithWebHostBuilder(_ => { }))
            Assert.Contains("clave de auditoría", Assert.ThrowsAny<Exception>(() => otra.Services).ToString());
        Assert.Equal(ajena, await ClaveAsync());

        await db.Database.ExecuteSqlAsync($"UPDATE `auditoria_cadena` SET `Clave` = {buena} WHERE `Id` = 1");
        using var recuperada = sso.WithWebHostBuilder(_ => { });
        await using var ambito = recuperada.Services.CreateAsyncScope();
        Assert.Equal((true, null), await ambito.ServiceProvider.GetRequiredService<ConsultarAuditoria>().ComprobarAsync(admin.Guid)); // Con el certificado bueno, todo sigue siendo verificable.
    }
}
