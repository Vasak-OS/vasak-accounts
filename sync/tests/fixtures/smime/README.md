# Material de prueba S/MIME (descartable)

Certificado **autofirmado de juguete** y sus `.p12`, para las pruebas del parseo
de `store/smime_key.rs`. No es la clave de nadie, no se usa en ningún lado real y
se puede regenerar con `openssl` cuando se quiera. Vale commitearlo: es dato de
prueba, como los `.pem` de prueba de los propios crates de RustCrypto.

- `cert.pem` — el certificado X.509 (la parte pública), para cruzar contra lo que
  devuelve el parseo.
- `rsa-pbes2.p12` — exportado con el cifrado por omisión de openssl 3 (PBES2:
  PBKDF2-HMAC-SHA256 + AES-256-CBC). **Es el que tiene que parsear.**
- `rsa-legacy.p12` — exportado con `-legacy` (PBE heredado RC2/3DES). **Tiene que
  dar `SmimeError::UnsupportedPkcs12`.**

- `solo-certs.p12` — PBES2, **sólo el certificado, sin clave**. Tiene que dar
  `MalformedPkcs12` («no trae clave»).
- `solo-clave.p12` — PBES2, **sólo la clave, sin certificados**. Tiene que dar
  `MalformedPkcs12` («no trae certificados»).
- `sin-mac.p12` — PBES2 con clave y cert, **sin `MacData`** (`-nomac`). Tiene que dar
  `MalformedPkcs12` («no trae MAC»).
- `mac-sha1.p12` — PBES2 pero con el **MAC en SHA-1** (`-macalg sha1`). Tiene que dar
  `UnsupportedPkcs12`.
- `mac-sha512.p12` — PBES2 con MAC SHA-512 (`-macalg sha512`). Tiene que abrir.
- `clave-heredada-sola.p12` — sólo la clave, en un keybag con
  `pbeWithSHA1And3-KeyTripleDES-CBC` dentro de un safe en claro y MAC SHA-256
  (`-nocerts -legacy -keypbe PBE-SHA1-3DES -macalg sha256`): la forma de los `.p12`
  de CryptoAPI/keytool. Tiene que dar `UnsupportedPkcs12` con el hint «sin -legacy».

Contraseña de todos: `vasak-test`.

## Para firmar y verificar (`smime_sign`)

Generados con `openssl ecparam -name prime256v1 -genkey` + `openssl req -x509` +
`openssl pkcs12 -export` (PBES2 por omisión). Contraseña: `vasak-test`.

- `rsa-pbes2.p12` — RSA, SubjectAltName `prueba@vasak.test`.
- `ec-p256.p12` — ECDSA P-256, SubjectAltName `ec@vasak.test` (cert suelto: `ec-cert.pem`).
- `ec-email-en-subject.p12` — ECDSA P-256 **sin SubjectAltName**: el correo
  `subject@vasak.test` sólo está en el `emailAddress` del subject. Prueba la otra
  forma de ligar el firmante al `From`.
- `ec-vencido.p12` — ECDSA P-256, SubjectAltName `vencido@vasak.test`, vigencia
  2020-01-01 a 2021-01-01 (ya vencido).
- `ec-correo-vacio.p12` — ECDSA P-256 cuyo SubjectAltName trae un `rfc822Name`
  **vacío** (armado a mano con `cryptography`: `openssl` no lo emite). Prueba que
  un `From` vacío no «liga» con un correo vacío del cert.

## Para descifrar (`smime_sign::decrypt_message`)

Sobres reales de `openssl cms -encrypt`, cifrados a `rsa-pbes2.p12` (nuestro cert) con
el cuerpo `mensaje secreto …` (`enc-rsa-html.eml`: HTML con un texto largo, para
armar el ataque efail en las pruebas). Los de abajo se arman desde ellos en las
pruebas (cambiando el CEK cifrado, el relleno CBC o recortando el DER).

- `enc-rsa-aes128/192/256.eml` — RSAES-PKCS1-v1_5 + AES-CBC de 128/192/256 bits.
- `enc-rsa-oaep.eml` — RSAES-OAEP con SHA-1 (el valor por omisión de openssl).
- `enc-rsa-oaep-sha256.eml` — RSAES-OAEP con SHA-256 y MGF1-SHA-256 explícitos.
- `enc-rsa-multi.eml` — tres destinatarios: `otro-cert.pem` (RSA, `CN=A`, serie 1),
  nuestro cert y `ec-cert.pem` (ECC, `Kari`). En el orden en que el parser lo lee,
  **nosotros no somos el primero**.
- `enc-rsa-otro-destinatario.eml` — cifrado sólo a `otro-cert.pem`: bien formado,
  pero no es para nosotros.
- `enc-ecc-recipient.eml` — destinatario ECC (ECDH, `Kari`): no se abre.
- `enc-rsa-3des.eml` — contenido en 3DES-CBC: cifrado no soportado.
- `enc-rsa-gcm.eml` — AES-256-GCM (`AuthEnvelopedData`, `smime-type=authEnveloped-data`).
- `enc-rsa-firmado.eml` — sign-then-encrypt: el contenido de adentro es un
  `pkcs7-mime` firmado por `prueba@vasak.test`; el `From` sólo está en el sobre.
- `enc-rsa-manipulado.eml` — el DER del sobre alterado: no parsea.
- `otro-cert.pem` — certificado RSA de juguete; **la clave privada se descartó**.

## Confianza X.509 (`trust/`, vasak-mail#100)

Una PKI de juguete y una hoja por cada defecto que la validación de confianza no
tiene que perdonar. **Todo sale de `trust/generar.sh`** (`openssl` >= 3.4): se
regenera con `./generar.sh` y deja sólo lo público (`ca*.der`) y los `.p12`
(contraseña `vasak-test`; la hoja primero y después los certs que viajan en el
mensaje). Descartable, sin valor fuera de las pruebas. Vigencia buena: del
2026-01-01 al 2046-01-01 (las pruebas fijan «ahora» en 2026-12-21).

Cada hoja negativa sale de la **misma** raíz e intermedio que la buena y cambia UN
defecto: la prueba de la cadena buena es el control de todas.

**Anclas (`ca*.der`, el DER de un certificado):**
`ca.der` raíz RSA buena · `ca-intermedio.der` el intermedio (pathlen 0) ·
`ca-ec.der` raíz ECDSA P-256 · `ca-profundo-5.der` quinto de 12 intermedios ·
`ca-vencida.der` raíz vencida en 2021 · `ca-no-ca.der` `CA:FALSE` ·
`ca-name-constraints.der` `nameConstraints` crítica · `ca-rsa-1024.der` clave débil ·
`ca-atacante.der` / `ca-atacante-autofirmada.der` los certs del atacante (para el
control «sólo cierra si alguien lo ancla a mano»).

**Positivos:** `hoja-cadena` (raíz → intermedio → hoja, SAN `confiable@vasak.test`,
EKU emailProtection) · `hoja-directa` (sin intermedio) · `hoja-ec`,
`hoja-ec-bajo-raiz-rsa`, `hoja-rsa-bajo-raiz-ec` (ECDSA y algoritmos cruzados) ·
`hoja-firma-sha384`, `hoja-firma-sha512` · `hoja-ku-no-repudio`,
`hoja-eku-cualquiera` · `hoja-intermedio-eku-correo`.

**Negativos de la hoja:** `hoja-vencida`, `hoja-futura` · `hoja-eku-servidor`,
`hoja-sin-eku`, `hoja-solo-identificadores` · `hoja-ku-sin-firma` ·
`hoja-sin-san` (correo sólo en el `emailAddress` del subject, F-06),
`hoja-san-dns` (SAN sin rfc822), `hoja-san-multiple` (DNS + dos correos) ·
`hoja-extension-critica` (OID crítico desconocido) · `hoja-rsa-1024` ·
`hoja-firma-sha1`.

**Negativos de la cadena:** `hoja-intermedio-sha1`, `hoja-intermedio-no-ca`,
`hoja-intermedio-sin-bc`, `hoja-intermedio-sin-keycertsign`,
`hoja-intermedio-eku-servidor`, `hoja-intermedio-vencido`,
`hoja-intermedio-name-constraints`, `hoja-pathlen-excedido`,
`hoja-cadena-profunda` (12 intermedios, pasa el tope) · `hoja-raiz-vencida`,
`hoja-ancla-no-ca`, `hoja-raiz-name-constraints`, `hoja-raiz-rsa-1024` (hojas
directas bajo cada ancla defectuosa).

**El atacante:** `hoja-autofirmada-atacante` (autofirmado, `SAN ceo@victima.test`,
EKU de correo, keyUsage y `cA`: cumple todo menos el anclaje) ·
`hoja-emisor-usurpado` (mismo nombre de emisor que la raíz buena, otra clave) ·
`hoja-ca-del-atacante` (su CA viaja embebida en el mensaje).

**Sobre:** `cifrado-firmado-cadena.eml` — sign-then-encrypt: firmado por
`hoja-cadena` y cifrado a `cert.pem` (nuestro `rsa-pbes2.p12`); el `From`
`confiable@vasak.test` sólo está en el sobre.
