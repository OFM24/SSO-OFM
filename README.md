# SSO-OFM

Esqueleto de SSO con ASP.NET Core 9 y OpenID Connect (OpenIddict). El modelo de dominio y el acceso a MySQL están en [ArtifacrSQL-OFM](https://github.com/OFM24/ArtifacrSQL-OFM).

## Puesta en marcha

Clona los dos repositorios en la misma carpeta: este referencia el proyecto del otro por ruta relativa.

1. Copia `.env.example` a `.env`, define las contraseñas y ejecuta `docker compose up -d`. También sirve cualquier MySQL 8.
2. Guarda la configuración sensible fuera del repositorio, en variables de entorno (PowerShell):

   ```powershell
   $env:ConnectionStrings__SsoConnection = "Server=127.0.0.1;Port=3308;Database=sso;User ID=sso;Password=<contraseña>"
   $env:SSO_ADMIN_USER = "<usuario>"
   $env:SSO_ADMIN_EMAIL = "<email>"
   $env:SSO_ADMIN_PASSWORD = "<mínimo 12 caracteres, sin el nombre de usuario>"
   ```

3. Ejecuta `dotnet run --project src/Sso.Api` y abre <https://localhost:7443>. Si el navegador no confía en el certificado, ejecuta `dotnet dev-certs https --trust`.

En Development los scripts SQL se aplican al arrancar. Las variables `SSO_ADMIN_*` solo se usan si no hay ningún administrador.

## Endpoints

| Ruta | Uso |
| --- | --- |
| `/Cuenta/Login`, `/Cuenta/Registro`, `/Cuenta/CambiarPassword`, `/Cuenta/ApiSecret` | Páginas de usuario |
| `/connect/authorize`, `/connect/token`, `/connect/userinfo`, `/connect/logout` | OpenID Connect |
| `/.well-known/openid-configuration` | Descubrimiento |
| `POST /admin/usuarios/{guid}/verificar`, `/bloquear`, `/desbloquear` | Solo rol Admin; exigen la cabecera `X-Requested-With` |
| `/health` | Estado, incluida la base de datos |

Un usuario registrado no puede entrar hasta que un administrador lo verifica. Los clientes OIDC se definen en `Sso:Clientes`; con `ClientSecret` son confidenciales y pueden usar client credentials.

## Producción

- Son obligatorios dos certificados PFX: `Sso:CertificadoFirma:Path` y `Sso:CertificadoCifrado:Path` (con `Password` si la tienen).
- `Sso:DataProtectionPath` debe apuntar a un volumen persistente, o las sesiones se perderán al reiniciar el contenedor.
- `Sso:AplicarMigraciones` está desactivado: aplica los scripts en el despliegue o actívalo en una sola instancia.
- Detrás de un proxy hay que configurar `ForwardedHeaders`; sin ello, la IP de la auditoría y del límite de peticiones será la del proxy.
- .NET 9 está fuera de soporte. Conviene migrar a .NET 10 antes de publicar.

## Pendiente

Envío de emails de verificación, MFA, SAML, pantallas de administración, limpieza periódica de tokens caducados y autenticación de peticiones con el API secret (hoy se genera, se guarda como hash y se puede buscar, pero ningún endpoint lo acepta).

## Tests

`dotnet test` usa Docker. Para usar otro servidor, define `SSO_TEST_MYSQL` con una cadena de conexión sin base de datos; cada clase de tests crea la suya y la borra al terminar.
