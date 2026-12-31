# SSO-OFM

Esqueleto de SSO con ASP.NET Core 9 y OpenID Connect (OpenIddict). El dominio y el acceso a MySQL están en [ArtifacrSQL-OFM](https://github.com/OFM24/ArtifacrSQL-OFM).

## Puesta en marcha

Clona este repositorio, ArtifacrSQL-OFM y [AppConfig-OFM](https://github.com/OFM24/AppConfig-OFM) en la misma carpeta: este referencia proyectos de los otros dos por ruta relativa.

1. Copia `.env.example` a `.env`, define las contraseñas y ejecuta `docker compose up -d`. También sirve cualquier MySQL 8.
2. Guarda la configuración sensible fuera del repositorio, en variables de entorno (PowerShell):

   ```powershell
   $env:ConnectionStrings__SsoConnection = "Server=127.0.0.1;Port=3308;Database=CORE;User ID=sso;Password=<contraseña>"
   $env:SSO_ADMIN_USER = "<usuario>"
   $env:SSO_ADMIN_EMAIL = "<email>"
   $env:SSO_ADMIN_PASSWORD = "<mínimo 12 caracteres, sin el nombre de usuario>"
   ```

3. Ejecuta `dotnet run --project src/Sso.Api` y abre <https://localhost:7443>. Si el navegador no confía en el certificado, ejecuta `dotnet dev-certs https --trust`.

En Development los scripts SQL se aplican al arrancar. Las variables `SSO_ADMIN_*` solo se usan si no hay ningún administrador.

## Arquitectura

Hexagonal: las dependencias van siempre hacia el dominio.

| Proyecto | Contenido | Depende de |
| --- | --- | --- |
| `Sso.Domain` (otro repositorio) | Entidades, reglas y puertos de persistencia | Nada |
| `Sso.Application` | Casos de uso (`IniciarSesion`, `CambiarPassword`, `GestionMfa`...) y demás puertos | `Sso.Domain` |
| `Artifact.Sso.MySql` (otro repositorio) | Adaptador de persistencia | `Sso.Domain` |
| `Sso.Cliente` | Lo que usan las aplicaciones para entrar con el SSO. Se publica como paquete | Nada de lo anterior |
| `Sso.Api` | Entrada web (endpoints, páginas, OpenIddict) y `Adaptadores` (Redis, SMTP, Have I Been Pwned, cifrado) | Todos menos `Sso.Cliente` |

Unos tests fallan si el dominio o los casos de uso pasan a depender de la base de datos o de la web, o si una página, un endpoint o un servicio de la web usa un repositorio sin pasar por un caso de uso.

## Endpoints

| Ruta | Uso |
| --- | --- |
| `/Cuenta/Login`, `/Cuenta/Registro`, `/Cuenta/CambiarPassword` | Páginas de usuario |
| `/Cuenta/ActivarMfa`, `/Cuenta/Seguridad`, `/Cuenta/Sesiones` | Verificación en dos pasos, alertas y sesiones abiertas |
| `/Cuenta/Tokens` | Crear y revocar tokens de larga duración |
| `/Cuenta/Passkeys`, `/Cuenta/Aplicaciones` | Passkeys, y permisos dados a aplicaciones |
| `/Admin/Empresas`, `/Admin/Usuarios`, `/Admin/Aplicaciones`, `/Admin/Auditoria` | Panel, con MFA: cada página exige su permiso |
| `/connect/authorize`, `/connect/token`, `/connect/userinfo`, `/connect/logout` | OpenID Connect |
| `POST /connect/authorize-challenge` | Usuario y contraseña a cambio de un código (solo aplicaciones propias) |
| `POST /connect/introspect`, `POST /connect/revoke` | Validar (RFC 7662) y revocar (RFC 7009) tokens |
| `/.well-known/openid-configuration`, `/.well-known/jwks.json` | Descubrimiento y claves públicas (RS256) |
| `POST /admin/usuarios/{guid}/verificar`, `/bloquear`, `/desbloquear`, `/restablecer-mfa`, `/revocar-tokens` | Permiso `GestionarUsuarios` sobre ese usuario, y MFA; exigen la cabecera `X-Requested-With` |
| `/health`, `/health/live` | Estado con la base de datos, y solo del proceso |

Un usuario registrado no puede entrar hasta que un administrador lo verifica, ni usar ninguna aplicación hasta que le asigna una empresa.

## Empresas, roles y permisos

La base de datos se llama `CORE` y guarda el árbol de empresas, los usuarios y sus permisos. El modelo está descrito en [ArtifacrSQL-OFM](https://github.com/OFM24/ArtifacrSQL-OFM).

| Rol | Vale en | Puede |
| --- | --- | --- |
| `Admin` | Todo | Todo |
| `AdminEmpresa` | Su empresa y sus filiales | Ver y gestionar usuarios y empresas |
| `Usuario` | | Entrar en las aplicaciones de su empresa |

- **Accesos:** en la ficha de un usuario se le puede dar además un rol en otra empresa, con fecha de fin opcional.
- **Límites:** nadie puede dar un rol con permisos que no tiene ni administrar a quien tenga más que él. Lo que está fuera de su rama le aparece como inexistente.
- **Aplicaciones:** un usuario solo entra en las que tiene asignadas su empresa. **Una aplicación nueva no la tiene ninguna:** asígnala en la ficha de cada empresa. Las filiales no heredan las de su matriz.
- **Al quitar una aplicación o deshabilitar una empresa**, los usuarios ya no pueden renovar sus tokens. Si se quita la aplicación, el JWT que ya tengan sirve hasta que caduca (15 minutos como máximo).
- **En el token**, con el scope `profile`, viajan `empresa` (razón social) y `empresa_id` (GUID). Usa `empresa_id` para comparar: el nombre puede cambiar o repetirse.

El primer administrador se crea en la empresa `SSO`, o en la que indique `SSO_ADMIN_EMPRESA`.

### Pasar una base existente a `CORE`

MySQL no puede renombrar una base de datos. Con el SSO parado, copia los datos y cambia `Database` en la cadena de conexión. Guarda `sso.sql` como copia de seguridad: al arrancar, los scripts convierten los datos y la versión anterior deja de servir.

```bash
mysqldump -u root -p --single-transaction --triggers sso > sso.sql
mysql -u root -p -e "CREATE DATABASE CORE CHARACTER SET utf8mb4; GRANT ALL ON CORE.* TO 'sso'@'%'"
mysql -u root -p CORE < sso.sql
```

## Aplicaciones y permisos

Las aplicaciones se dan de alta en `/Admin/Aplicaciones` o en `Sso:Clientes`. Las de la configuración se reescriben en cada arranque y no se pueden cambiar desde el panel; con `ClientSecret` son confidenciales y pueden usar client credentials.

- **Secreto:** solo para aplicaciones con servidor propio. Se muestra una vez y se guarda como hash.
- **URL de vuelta:** se comparan carácter a carácter. Sin comodines y con `https`, salvo `http` en localhost y los esquemas propios de apps móviles (`com.empresa.app:/vuelta`). Si `Sso:Clientes` tiene una que no cumple, el SSO no arranca.
- **Scopes:** cada aplicación solo puede pedir los que tenga autorizados (`profile`, `email`, `roles`, `offline_access`).
- **Consentimiento:** con `Consentimiento`, el usuario decide si comparte sus datos y puede retirar el permiso después. Actívalo en aplicaciones de terceros.
- **Inicio:** con `InicioUri`, la aplicación aparece en «Mis aplicaciones», en el inicio del SSO, a quien puede entrar en ella. Conviene que sea la ruta que empieza el acceso (`https://app.example.com/api/sso/entrar`): así se entra con un clic.
- **Acceso persona a persona:** con `ExigeRol` no basta con que la empresa tenga la aplicación: el usuario necesita además algún rol de ella. En `Sso:Clientes`, `Roles` crea los que falten al arrancar.
- **Roles:** con el scope `roles`, el token lleva el rol del usuario en `role` y los de esa aplicación en `roles_aplicacion`. Se crean en la ficha de la aplicación y se asignan en la del usuario.

### Entrar desde una aplicación ASP.NET Core

`src/Sso.Cliente` (paquete `Ofm24.Sso.Cliente`, .NET 10) trae el acceso con OpenID Connect, la validación de los tokens y el cierre de sesión desde el SSO. La aplicación solo decide quién pasa y abre su propia sesión:

```csharp
services.AddAuthentication().AddScheme<…>("Sesion", null).AddAccesoSso(new()
{
    Authority = "https://sso.example.com/", ClientId = "miapp", ClientSecret = secreto,
    Proteccion = proteccion,        // La misma en todas las instancias.
    EsquemaSesion = "Sesion",
    AlEntrar = AbrirSesionAsync,    // Mira el rol, abre la sesión y devuelve a dónde ir.
});
app.MapEntradaSso();                // GET  /api/sso/entrar
app.MapCierreSso(CerrarAsync);      // POST /api/sso/cierre, que es su LogoutUri
```

La URL de vuelta es `/api/sso/vuelta`. FitTrack, DrinkTrack, Drop y Vault guardan el paquete en su carpeta `paquetes`. Al cambiarlo, sube `Version` en su `.csproj`, empaquétalo con `dotnet pack src/Sso.Cliente -c Release` y cópialo en cada una: las que no se actualicen siguen con el que tienen.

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
| `access_denied` | Credenciales incorrectas, cuenta bloqueada o sin verificar, o aplicación no asignada a su empresa |
| `insufficient_authorization` | El usuario tiene MFA: repite la petición añadiendo `otp` con su código |
| `redirect_to_web` | Contraseña fuera de vigencia, o administrador sin MFA: debe resolverlo en la web |
| `unauthorized_client` | El cliente no tiene `PrimeraParte` |

Cada token queda registrado en `OpenIddictTokens` (usuario, cliente, estado y fechas), pero el JWT no se guarda. La introspección refleja al momento revocaciones, bloqueos, cierres de sesión y cambios de contraseña. Si una API valida el JWT por su cuenta con el JWKS, no los verá hasta que caduque.

## Tokens de larga duración

Para scripts e integraciones que no pueden repetir el login. El usuario los crea en `/Cuenta/Tokens`: elige nombre, API y duración (1, 3 o 6 meses, 1 año o 2 años) y confirma con su contraseña y su segundo factor. El valor se muestra una sola vez.

- **No son JWT**, sino valores aleatorios de 384 bits (`ssolt_...`) de los que solo se guarda el hash. Un JWT de 2 años seguiría valiendo tras revocarlo en cualquier API que lo validase por su cuenta.
- **La API los valida en `/connect/introspect`**, igual que los demás. No sirven en otros endpoints ni en otra API. La respuesta incluye `token_larga_duracion`, para poder negarles operaciones delicadas.
- **Dejan de valer** al caducar, al revocarlos, o si un administrador bloquea la cuenta o restablece su segundo factor. En los dos últimos casos se revocan: no reviven al desbloquear.
- **Siguen valiendo** al cambiar o caducar la contraseña y al cerrar sesiones; el aviso de cambio de contraseña recuerda cuántos quedan activos.
- Cada usuario puede tener 10 y recibe una alerta por cada uno que se crea. Las APIs disponibles son los clientes con `Introspeccion` que tenga asignados su empresa.

## Seguridad

- **Verificación en dos pasos (TOTP):** opcional para usuarios y obligatoria para quien administre algo, por su rol o por un acceso a otra empresa (`Sso:MfaObligatorioAdmin`). Al activarla se entregan 10 códigos de recuperación.
- **Passkeys:** permiten entrar sin contraseña ni código, con la huella, la cara o el PIN del dispositivo. Quedan ligadas al dominio del SSO: si cambia, hay que registrarlas de nuevo.
- **Contraseñas:** Argon2id (32 MiB, 3 pasadas). Las guardadas con PBKDF2 se convierten cuando su dueño entra. Cada comprobación simultánea ocupa 32 MiB: tenlo en cuenta al ajustar `CredencialesSimultaneas`.
- **Dos factores a petición:** una aplicación que envíe `acr_values=mfa` solo recibe el código si la sesión se abrió con dos factores; a quien no los tenga se le pide activarlos. El token de identidad lleva `auth_time`, `amr` (`pwd` o `mfa`) y `acr`, para que ella lo compruebe.
- **Códigos de autorización:** duran un minuto y sirven una vez. Si llega uno ya usado, se anula lo emitido con él y se cierra la sesión.
- **Registro:** contesta lo mismo exista o no la cuenta. Si el email o el nombre ya estaban en uso, se avisa por correo a la dirección indicada; sin `Sso:Smtp`, no se entera nadie.
- **Sesiones:** cada acceso, por web o por `authorize-challenge`, es una sesión que el usuario puede cerrar. Al cerrarla, o al salir del SSO, dejan de valer también los tokens emitidos desde ella.
- **Refresh tokens:** de un solo uso. Si llega uno ya usado, se cierra la sesión entera y se avisa al usuario. No hay margen: una aplicación que lo envíe dos veces, por un reintento o en paralelo, obliga a volver a entrar.
- **Cierre en las aplicaciones:** las que tengan `LogoutUri` reciben un `logout_token` firmado al cerrarse la sesión ([Back-Channel Logout](https://openid.net/specs/openid-connect-backchannel-1_0.html)), con hasta 6 intentos en unos 15 minutos. Requiere `Sso:Issuer`. En las demás, un JWT que se valide sin `introspect` sirve hasta que caduca (15 minutos como máximo).
- **Contraseñas filtradas:** se consultan en Have I Been Pwned enviando solo 5 caracteres del hash. Necesita salida a `api.pwnedpasswords.com`; si no responde, se acepta la contraseña. Se desactiva con `Sso:ComprobarPasswordsFiltradas`.
- **Alertas:** acceso con dispositivo y red nuevos, cuenta bloqueada por fallos, cambios de contraseña o MFA, y ataque masivo. Se guardan, se muestran en `/Cuenta/Seguridad` y se envían por correo si configuras `Sso:Smtp` (`Host`, `Port`, `Remitente`, `Usuario`, `Password`). Las del sistema van a `Sso:EmailAlertas`.

### Auditoría

Accesos, fallos, cambios de contraseña, MFA y passkeys, sesiones cerradas y acciones de administración, con IP y dispositivo. Cada usuario ve su actividad en `/Cuenta/Seguridad`.

- **No se puede modificar:** dos triggers de MySQL rechazan cambiar o borrar eventos. Con el binlog activo, crearlos exige `log_bin_trust_function_creators=1` o un usuario con más permisos; si faltan, el SSO lo avisa al arrancar.
- **Si alguien los quita, se nota:** cada evento lleva un sello encadenado al anterior, con una clave que protege el certificado de cifrado. `/Admin/Auditoria` lo comprueba.
- **Si no se puede leer esa clave, el SSO no arranca.** Casi siempre es que falta el certificado de cifrado con el que se guardó: ponlo en `Sso:CertificadosCifradoAnteriores`. Si se ha perdido de verdad, copia el valor de `auditoria_cadena.Clave` en un sitio seguro y ejecuta `UPDATE auditoria_cadena SET Clave = NULL WHERE Id = 1`: al arrancar crea otra, y los eventos anteriores constarán como alterados.
- **Límite:** quien controle a la vez la base de datos y ese certificado podría rehacerla. Para evitarlo, envía además los logs a otro sistema.
- Contiene datos personales y no se borra sola: decide su retención.

### Ataques masivos

| Barrera | Ajuste (en `Sso`) |
| --- | --- |
| Peticiones por IP y minuto (IPv6 por /64) | `PeticionesGeneralesPorMinuto` (600) |
| Peticiones con credenciales por IP y minuto | `PeticionesPorMinuto` (20) |
| Fallos por minuto entre todas las IP; al superarlo, el límite anterior baja a la cuarta parte y se avisa | `UmbralAtaquePorMinuto` (200) |
| Comprobaciones de contraseña simultáneas, para no agotar la CPU | `CredencialesSimultaneas` (0 = doble de núcleos) |
| Bloqueo temporal de la cuenta | `MaximoIntentos` (5), `BloqueoMinutos` (15). Se dobla con cada bloqueo del mismo día, hasta ocho veces |

Esto frena la fuerza bruta y el abuso de la aplicación. Un ataque que sature la red o las conexiones no se puede parar desde aquí: pon delante un servicio anti-DDoS o WAF (Cloudflare, Azure Front Door...) y permite el acceso al SSO solo desde él.

## Telemetría

Trazas, métricas y logs salen por OpenTelemetry si defines `OTEL_EXPORTER_OTLP_ENDPOINT` (en desarrollo, `http://localhost:4317`; se ven en <http://localhost:18888>). Cada log lleva su `TraceId`. Métricas propias: `sso.logins`, `sso.peticiones_limitadas` y `sso.alertas`.

Los logs contienen IP e identificadores de usuario, que son datos personales: ajusta su retención. No contienen contraseñas, códigos ni tokens.

## Varias instancias

- **Redis:** define `ConnectionStrings__Redis` para compartir los límites. Si se cae, cada instancia limita por su cuenta.
- **Certificados:** usa los mismos PFX en todas. El de cifrado protege también las claves de cookies y MFA guardadas en MySQL: si lo pierdes, los usuarios tendrán que entrar con códigos de recuperación.
- **Rotar un certificado:** crea uno que caduque **después** que el actual, ponlo en `Sso:CertificadoFirma` o `Sso:CertificadoCifrado` y pasa el anterior a `Sso:CertificadosFirmaAnteriores:0:Pfx` o `Sso:CertificadosCifradoAnteriores:0:Pfx` (y su `Password`). El de firma se puede quitar a las 24 horas. El de cifrado, no: con él siguen cifradas las claves que protegen los secretos TOTP ya guardados.
- **Arranque:** varias instancias pueden arrancar a la vez; un bloqueo en MySQL evita que inicialicen la base de datos en paralelo.

## Ajustes en AppConfig

Con `APPCONFIG_URL` y `APPCONFIG_KEY` definidas, el SSO lee de AppConfig todos los demás ajustes. Mandan sobre `appsettings.json`; una variable de entorno manda sobre ellos. Sin `APPCONFIG_URL` funciona como siempre.

- **Si AppConfig no responde al arrancar, el SSO no arranca.** Si se cae después, sigue con los últimos valores.
- **Los cambios se aplican al reiniciar o desplegar**, salvo los niveles de `Logging`, que cambian al momento.

En el panel de AppConfig, crea el proyecto `sso`, publica estos valores en el entorno `prod` y crea ahí una API key:

| Clave | Tipo | Valor |
| --- | --- | --- |
| `ConnectionStrings:SsoConnection` | Secreto | `Server=mysql;Database=CORE;User ID=sso;Password=<contraseña>` |
| `ConnectionStrings:SsoMigraciones` | Secreto | Opcional. Igual, con el usuario que puede cambiar el esquema |
| `ConnectionStrings:Redis` | Secreto | `redis:6379,password=<contraseña>` |
| `Sso:Issuer` | Texto | `https://sso.example.com/` |
| `Sso:AplicarMigraciones` | Texto | `true` |
| `Sso:Proxies` | JSON | `["172.16.0.0/12"]` |
| `Sso:CertificadoFirma:Pfx`, `Sso:CertificadoCifrado:Pfx` | Secreto | Contenido de `firma.b64` y `cifrado.b64` |
| `SSO_ADMIN_USER`, `SSO_ADMIN_EMAIL`, `SSO_ADMIN_EMPRESA` | Texto | Primer administrador y su empresa |
| `SSO_ADMIN_PASSWORD` | Secreto | Mínimo 12 caracteres. Quítalo después del primer acceso |

Y los que quieras cambiar de la sección `Sso`: `Sso:Clientes` (JSON), `Sso:Smtp:Host`, `Sso:Smtp:Password` (Secreto)...

Los certificados se generan una vez. Guarda una copia: sin el de cifrado no se pueden leer los secretos TOTP.

```bash
for c in firma:digitalSignature cifrado:keyEncipherment; do n=${c%%:*}
  openssl req -x509 -newkey rsa:2048 -nodes -days 1825 -subj "/CN=sso-$n" -addext "keyUsage=critical,${c#*:}" -keyout $n.key -out $n.crt
  openssl pkcs12 -export -inkey $n.key -in $n.crt -passout pass: -out $n.pfx
  openssl base64 -A -in $n.pfx -out $n.b64
done
```

## Desplegar con ZeroDeployer

El `Dockerfile` descarga ArtifacrSQL-OFM y AppConfig-OFM en el commit que tiene escrito. **Si cambias uno de ellos, súbelo a GitHub y actualiza ese commit.** La configuración de ejemplo y el orden de los pasos están en [ZeroDeployer-OFM](https://github.com/OFM24/ZeroDeployer-OFM).

## Producción

- Define `Sso:Issuer` con la URL pública (`https://sso.tuempresa.com/`). Sin ella, el emisor de los tokens es la URL de cada petición, y una API que valide por una dirección interna los rechazaría.
- Son obligatorios dos certificados PFX: `Sso:CertificadoFirma` y `Sso:CertificadoCifrado`, con `Pfx` (el fichero en base64) o `Path`, y `Password` si la tienen.
- `Sso:AplicarMigraciones` está desactivado: aplica los scripts en el despliegue o actívalo.
- Añade a `Sso:IpsConfianza` los servidores propios que llamen a `introspect` o hagan el login de muchos usuarios: si no, comparten el límite de una sola IP.
- No uses el nivel de log `Trace` para `OpenIddict`: escribe los tokens completos.
- Detrás de un proxy, pon sus IP o redes en `Sso:Proxies`. Sin ello, todos los usuarios comparten la IP del proxy y su límite.
- **.NET:** se compila para .NET 9, porque el conector de MySQL no admite aún EF Core 10, pero la imagen lo ejecuta sobre .NET 10, que es el que recibe parches. Reconstrúyela al menos una vez al mes.
- **MySQL:** la conexión exige TLS 1.2 o 1.3; sin él, el SSO no arranca. Para comprobar además quién contesta, monta el certificado de su autoridad e indica la ruta en `Sso:MySqlCa`.
- **Dos usuarios de MySQL:** con `ConnectionStrings:SsoMigraciones` (el que cambia el esquema), al de `SsoConnection` le bastan `SELECT, INSERT, UPDATE, DELETE` sobre `CORE`: así no puede borrar tablas ni quitar los triggers de la auditoría.
- **Redis:** solo guarda contadores, pero quien pueda escribir en él anula los límites. Ponle contraseña y no lo publiques: `redis:6379,password=<contraseña>`, y `ssl=true` si sale de la máquina.

## Pendiente

Iniciar sesión con otro SSO (el modelo ya guarda sus identidades y tokens), emails de verificación y recuperación de contraseña, SAML y autenticación de peticiones con el API secret (hoy se genera en `/Cuenta/ApiSecret`, se guarda como hash y se puede buscar, pero ningún endpoint lo acepta: por eso el menú no enlaza esa página).

## Formato

CSharpier, a 140 columnas: `dotnet tool restore` y `dotnet csharpier format src tests` (`check` para comprobarlo).

## Tests

`dotnet test tests/Sso.Application.Tests` y `tests/Sso.Cliente.Tests` no necesitan nada más. El resto usa Docker. Para usar otro servidor, define `SSO_TEST_MYSQL` con una cadena de conexión sin base de datos; cada clase de tests crea la suya y la borra al terminar.
