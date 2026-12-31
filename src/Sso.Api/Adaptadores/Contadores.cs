using Microsoft.Extensions.Caching.Memory;
using StackExchange.Redis;

namespace Sso.Api.Adaptadores;

/// <summary>Contadores por ventana de tiempo fija, para limitar peticiones y detectar ataques.</summary>
public interface IContadores
{
    Task<long> IncrementarAsync(string clave, TimeSpan ventana);

    /// <summary>El mayor valor entre la ventana actual y la anterior.</summary>
    Task<long> LeerAsync(string clave, TimeSpan ventana);
}

/// <summary>Contadores de esta instancia. La memoria está acotada para que un ataque con muchas IP no la agote.</summary>
public sealed class ContadoresLocales : IContadores, IDisposable
{
    private sealed class Contador
    {
        public long Valor;
    }

    private readonly MemoryCache _cache = new(new MemoryCacheOptions { SizeLimit = 200_000 });

    public Task<long> IncrementarAsync(string clave, TimeSpan ventana)
    {
        return Task.FromResult(Interlocked.Increment(ref Obtener(Claves.De(clave, ventana), ventana * 2).Valor));
    }

    public Task<long> LeerAsync(string clave, TimeSpan ventana) =>
        Task.FromResult(Math.Max(Valor(Claves.De(clave, ventana)), Valor(Claves.De(clave, ventana, 1))));

    private Contador Obtener(string clave, TimeSpan duracion)
    {
        if (_cache.TryGetValue(clave, out Contador? existente))
            return existente!;
        // GetOrCreate no es atómico: con varias peticiones a la vez, cada una contaría en un contador distinto.
        lock (_cache)
        {
            if (_cache.TryGetValue(clave, out existente))
                return existente!;
            return _cache.Set(clave, new Contador(), new MemoryCacheEntryOptions { Size = 1, AbsoluteExpirationRelativeToNow = duracion });
        }
    }

    private long Valor(string clave) => _cache.TryGetValue(clave, out Contador? c) ? Interlocked.Read(ref c!.Valor) : 0;

    public void Dispose() => _cache.Dispose();
}

/// <summary>Contadores compartidos por todas las instancias. Si Redis falla, cada instancia sigue limitando por su cuenta.</summary>
public sealed class ContadoresRedis(IConnectionMultiplexer redis, ContadoresLocales locales, ILogger<ContadoresRedis> log) : IContadores
{
    private long _proximoAviso;

    public async Task<long> IncrementarAsync(string clave, TimeSpan ventana)
    {
        try
        {
            RedisKey k = Claves.De(clave, ventana);
            var lote = redis.GetDatabase().CreateBatch();
            var valor = lote.StringIncrementAsync(k);
            var caducidad = lote.KeyExpireAsync(k, ventana * 2);
            lote.Execute();
            await Task.WhenAll(valor, caducidad);
            return valor.Result;
        }
        catch (Exception ex) when (ex is RedisException or TimeoutException)
        {
            Avisar(ex);
            return await locales.IncrementarAsync(clave, ventana);
        }
    }

    public async Task<long> LeerAsync(string clave, TimeSpan ventana)
    {
        try
        {
            var valores = await redis.GetDatabase().StringGetAsync([Claves.De(clave, ventana), Claves.De(clave, ventana, 1)]);
            return valores.Max(v => v.TryParse(out long n) ? n : 0);
        }
        catch (Exception ex) when (ex is RedisException or TimeoutException)
        {
            Avisar(ex);
            return await locales.LeerAsync(clave, ventana);
        }
    }

    private void Avisar(Exception ex)
    {
        // Como mucho un aviso por minuto: durante un ataque habría miles.
        var ahora = Environment.TickCount64;
        var proximo = Interlocked.Read(ref _proximoAviso);
        if (ahora >= proximo && Interlocked.CompareExchange(ref _proximoAviso, ahora + 60_000, proximo) == proximo)
            log.LogError(ex, "Redis no responde: los límites se aplican por instancia hasta que vuelva.");
    }
}

internal static class Claves
{
    public static string De(string clave, TimeSpan ventana, int anteriores = 0) =>
        $"sso:{clave}:{(long)ventana.TotalSeconds}:{DateTimeOffset.UtcNow.ToUnixTimeSeconds() / (long)ventana.TotalSeconds - anteriores}";
}
