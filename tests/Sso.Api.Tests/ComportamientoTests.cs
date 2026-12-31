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
        Task<int> ITokenRepository.RevocarTodosAsync(Guid usuario, DateTime ahoraUtc, CancellationToken ct) => throw new IOException("Se ha cortado.");
    }

    private async Task<(Guid Usuario, Actor Admin)> CuentasAsync() => ((await sso.LeerAsync(await sso.RegistrarAsync())).Guid, new((await sso.LeerAsync("admin")).Guid, Casa));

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
            await Assert.ThrowsAsync<IOException>(() => ambito.ServiceProvider.GetRequiredService<AdministrarUsuarios>().BloquearAsync(usuario, admin));
        await using (var db = sso.CrearContexto()) Assert.False((await db.Usuarios.SingleAsync(u => u.Guid == usuario)).Blocked);
        Assert.Equal(0, await EventosAsync(usuario, "bloquear"));

        await using (var ambito = sso.Services.CreateAsyncScope())
        {
            Assert.True(await ambito.ServiceProvider.GetRequiredService<AdministrarUsuarios>().BloquearAsync(usuario, admin));
            Assert.Null(await ambito.ServiceProvider.GetRequiredService<Auditoria>().BuscarAlteracionAsync());
        }
        await using (var db = sso.CrearContexto()) Assert.True((await db.Usuarios.SingleAsync(u => u.Guid == usuario)).Blocked);
        Assert.Equal(1, await EventosAsync(usuario, "bloquear"));
    }

    [Fact]
    public async Task Con_una_clave_de_auditoria_que_no_se_puede_leer_no_arranca_ni_la_sustituye()
    {
        await CuentasAsync();
        await using var db = sso.CrearContexto();
        Task<string> ClaveAsync() => db.Database.SqlQuery<string>($"SELECT `Clave` AS `Value` FROM `auditoria_cadena` WHERE `Id` = 1").SingleAsync();
        var buena = await ClaveAsync();
        var ajena = Convert.ToBase64String(new byte[200]); // Cifrada con otro certificado.
        await db.Database.ExecuteSqlAsync($"UPDATE `auditoria_cadena` SET `Clave` = {ajena} WHERE `Id` = 1");
        using (var otra = sso.WithWebHostBuilder(_ => { }))
            Assert.Contains("clave de auditoría", Assert.ThrowsAny<Exception>(() => otra.Services).ToString());
        Assert.Equal(ajena, await ClaveAsync());

        await db.Database.ExecuteSqlAsync($"UPDATE `auditoria_cadena` SET `Clave` = {buena} WHERE `Id` = 1");
        using var recuperada = sso.WithWebHostBuilder(_ => { });
        await using var ambito = recuperada.Services.CreateAsyncScope();
        Assert.Null(await ambito.ServiceProvider.GetRequiredService<Auditoria>().BuscarAlteracionAsync()); // Con el certificado bueno, todo sigue siendo verificable.
    }
}
