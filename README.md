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
| `POST /connect/authorize-challenge` | Usuario y contraseña a cambio de un código (solo aplicaciones propias) |
| `POST /connect/introspect`, `POST /connect/revoke` | Validar (RFC 7662) y revocar (RFC 7009) tokens |
| `/.well-known/openid-configuration` | Descubrimiento |
| `POST /admin/usuarios/{guid}/verificar`, `/bloquear`, `/desbloquear` | Solo rol Admin; exigen la cabecera `X-Requested-With` |
| `/health` | Estado, incluida la base de datos |

Un usuario registrado no puede entrar hasta que un administrador lo verifica. Los clientes OIDC se definen en `Sso:Clientes`; con `ClientSecret` son confidenciales y pueden usar client credentials.

## Obtener un JWT con usuario y contraseña

OAuth 2.1 elimina el `password` grant, así que se hace en dos pasos, según el borrador del IETF [OAuth 2.0 for First-Party Applications](https://datatracker.ietf.org/doc/draft-ietf-oauth-first-party-apps/). Úsalo solo en aplicaciones propias; las de terceros deben usar `/connect/authorize`.

```json
"Clientes": [
  { "ClientId": "mi-app", "PrimeraParte": true, "Audiencias": [ "mi-api" ] },
  { "ClientId": "mi-api", "Introspeccion": true }
]
```

El `ClientSecret` de `mi-api` es obligatorio y va fuera del repositorio, por ejemplo en `Sso__Clientes__1__ClientSecret`.

1. Genera un `code_verifier` aleatorio (43-128 caracteres) y su `code_challenge` = BASE64URL(SHA256(verifier)). Pide el código:

   ```bash
   curl https://localhost:7443/connect/authorize-challenge \
     --data-urlencode client_id=mi-app --data-urlencode username=ana --data-urlencode "password=$PASSWORD" \
     --data-urlencode "scope=openid profile roles offline_access" \
     --data-urlencode "code_challenge=$CHALLENGE" --data-urlencode code_challenge_method=S256
   # {"authorization_code":"..."}
   ```

2. Canjéalo por los tokens. El código sirve una sola vez:

   ```bash
   curl https://localhost:7443/connect/token -d grant_type=authorization_code -d client_id=mi-app \
     --data-urlencode "code=$CODE" --data-urlencode "code_verifier=$VERIFIER"
   # {"access_token":"<JWT, 15 minutos>","refresh_token":"...", ...}
   ```

3. La API lo valida con sus propias credenciales:

   ```bash
   curl https://localhost:7443/connect/introspect -d client_id=mi-api \
     --data-urlencode "client_secret=$API_SECRET" --data-urlencode "token=$JWT"
   # {"active":true,"sub":"...", ...}  o  {"active":false}
   ```

| Error de `authorize-challenge` | Significado |
| --- | --- |
| `access_denied` | Credenciales incorrectas, o cuenta bloqueada o sin verificar |
| `redirect_to_web` | Contraseña fuera de vigencia: debe cambiarse en `/Cuenta/CambiarPassword` |
| `unauthorized_client` | El cliente no tiene `PrimeraParte` |

Cada token queda registrado en `OpenIddictTokens` (usuario, cliente, estado y fechas), pero el JWT no se guarda. La introspección refleja al momento revocaciones, bloqueos y cambios de contraseña. Si una API valida el JWT por su cuenta con el JWKS, no los verá hasta que caduque.

## Producción

- Son obligatorios dos certificados PFX: `Sso:CertificadoFirma:Path` y `Sso:CertificadoCifrado:Path` (con `Password` si la tienen).
- `Sso:DataProtectionPath` debe apuntar a un volumen persistente, o las sesiones se perderán al reiniciar el contenedor.
- `Sso:AplicarMigraciones` está desactivado: aplica los scripts en el despliegue o actívalo en una sola instancia.
- El límite de `Sso:PeticionesPorMinuto` es por IP. Si un servidor propio llama a `authorize-challenge` en nombre de todos sus usuarios, comparten límite: súbelo.
- No uses el nivel de log `Trace` para `OpenIddict`: escribe los tokens completos.
- Detrás de un proxy hay que configurar `ForwardedHeaders`; sin ello, la IP de la auditoría y del límite de peticiones será la del proxy.
- .NET 9 está fuera de soporte. Conviene migrar a .NET 10 antes de publicar.

## Pendiente

Envío de emails de verificación, MFA, SAML, pantallas de administración y autenticación de peticiones con el API secret (hoy se genera, se guarda como hash y se puede buscar, pero ningún endpoint lo acepta).

## Tests

`dotnet test` usa Docker. Para usar otro servidor, define `SSO_TEST_MYSQL` con una cadena de conexión sin base de datos; cada clase de tests crea la suya y la borra al terminar.
