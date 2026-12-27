using System.Threading.Channels;
using MailKit;
using MailKit.Net.Smtp;
using MailKit.Security;
using Microsoft.Extensions.Options;
using MimeKit;

namespace Sso.Api.Servicios;

public record Mensaje(string Para, string Asunto, string Texto);

/// <summary>Cola de envío: un login nunca espera al servidor de correo.</summary>
public class ColaCorreo(IOptions<SsoOptions> opciones)
{
    private readonly Channel<Mensaje> _cola = Channel.CreateBounded<Mensaje>(new BoundedChannelOptions(1000) { FullMode = BoundedChannelFullMode.DropOldest });
    public ChannelReader<Mensaje> Pendientes => _cola.Reader;

    /// <summary>No hace nada si no hay servidor SMTP configurado.</summary>
    public void Encolar(Mensaje mensaje)
    {
        if (opciones.Value.Smtp is not null) _cola.Writer.TryWrite(mensaje);
    }
}

public class EnviadorCorreo(ColaCorreo cola, IOptions<SsoOptions> opciones, ILogger<EnviadorCorreo> log) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        await foreach (var mensaje in cola.Pendientes.ReadAllAsync(ct))
        {
            try
            {
                await EnviarAsync(opciones.Value.Smtp!, mensaje, ct);
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
            {
                log.LogError(ex, "No se pudo enviar el correo '{Asunto}'.", mensaje.Asunto);
            }
        }
    }

    private static async Task EnviarAsync(SmtpOptions smtp, Mensaje mensaje, CancellationToken ct)
    {
        using var correo = new MimeMessage { Subject = mensaje.Asunto, Body = new TextPart("plain") { Text = mensaje.Texto } };
        correo.From.Add(MailboxAddress.Parse(smtp.Remitente));
        correo.To.Add(MailboxAddress.Parse(mensaje.Para));
        using var cliente = new SmtpClient { Timeout = 15_000 };
        await cliente.ConnectAsync(smtp.Host, smtp.Port, smtp.SinTls ? SecureSocketOptions.None : SecureSocketOptions.Auto, ct);
        if (!string.IsNullOrEmpty(smtp.Usuario)) await cliente.AuthenticateAsync(smtp.Usuario, smtp.Password ?? "", ct);
        await cliente.SendAsync(new SendRequest(correo), ct);
        await cliente.DisconnectAsync(true, ct);
    }
}
