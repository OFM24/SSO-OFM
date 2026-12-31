using System.Buffers.Binary;
using System.Buffers.Text;
using System.Formats.Cbor;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Sso.Api.Tests;

/// <summary>Autenticador WebAuthn mínimo con una clave ES256: produce lo mismo que credential.toJSON() en un navegador.</summary>
public sealed class AutenticadorFalso(byte[]? id = null)
{
    private const string Origen = "https://localhost";
    private readonly ECDsa _clave = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private byte[] _usuario = [];
    private uint _contador;
    public byte[] Id { get; } = id ?? RandomNumberGenerator.GetBytes(32);

    public string Crear(string opciones)
    {
        var json = JsonSerializer.Deserialize<JsonElement>(opciones);
        _usuario = Base64Url.DecodeFromChars(json.GetProperty("user").GetProperty("id").GetString());
        var p = _clave.ExportParameters(false).Q;
        var cose = new CborWriter(CborConformanceMode.Ctap2Canonical);
        cose.WriteStartMap(5);
        cose.WriteInt32(1);
        cose.WriteInt32(2); // Tipo: curva elíptica.
        cose.WriteInt32(3);
        cose.WriteInt32(-7); // ES256.
        cose.WriteInt32(-1);
        cose.WriteInt32(1); // P-256.
        cose.WriteInt32(-2);
        cose.WriteByteString(p.X!);
        cose.WriteInt32(-3);
        cose.WriteByteString(p.Y!);
        cose.WriteEndMap();
        byte[] credencial = [.. new byte[16], (byte)(Id.Length >> 8), (byte)Id.Length, .. Id, .. cose.Encode()];

        var objeto = new CborWriter(CborConformanceMode.Ctap2Canonical);
        objeto.WriteStartMap(3);
        objeto.WriteTextString("fmt");
        objeto.WriteTextString("none");
        objeto.WriteTextString("attStmt");
        objeto.WriteStartMap(0);
        objeto.WriteEndMap();
        objeto.WriteTextString("authData");
        objeto.WriteByteString([.. Datos(0x45), .. credencial]); // Presencia, verificación y credencial.
        objeto.WriteEndMap();
        return Respuesta(
            new
            {
                clientDataJSON = Cliente("webauthn.create", json.GetProperty("challenge").GetString()!, Origen),
                attestationObject = Base64Url.EncodeToString(objeto.Encode()),
            }
        );
    }

    public string Firmar(string opciones, bool verificado = true, string origen = Origen, string? reto = null)
    {
        _contador++;
        var datos = Datos(verificado ? (byte)0x05 : (byte)0x01);
        var cliente = Cliente(
            "webauthn.get",
            reto ?? JsonSerializer.Deserialize<JsonElement>(opciones).GetProperty("challenge").GetString()!,
            origen
        );
        var firma = _clave.SignData(
            [.. datos, .. SHA256.HashData(Base64Url.DecodeFromChars(cliente))],
            HashAlgorithmName.SHA256,
            DSASignatureFormat.Rfc3279DerSequence
        );
        return Respuesta(
            new
            {
                clientDataJSON = cliente,
                authenticatorData = Base64Url.EncodeToString(datos),
                signature = Base64Url.EncodeToString(firma),
                userHandle = Base64Url.EncodeToString(_usuario),
            }
        );
    }

    private byte[] Datos(byte indicadores)
    {
        var contador = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(contador, _contador);
        return [.. SHA256.HashData("localhost"u8), indicadores, .. contador];
    }

    private static string Cliente(string tipo, string reto, string origen) =>
        Base64Url.EncodeToString(
            Encoding.UTF8.GetBytes(
                JsonSerializer.Serialize(
                    new
                    {
                        type = tipo,
                        challenge = reto,
                        origin = origen,
                        crossOrigin = false,
                    }
                )
            )
        );

    private string Respuesta(object response)
    {
        var texto = Base64Url.EncodeToString(Id);
        return JsonSerializer.Serialize(
            new
            {
                id = texto,
                rawId = texto,
                type = "public-key",
                clientExtensionResults = new { },
                response,
            }
        );
    }
}
