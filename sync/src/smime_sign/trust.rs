//! Validación de confianza X.509 para S/MIME (vasak-mail#100). Construye la cadena
//! del certificado del firmante hasta un **ancla de confianza configurada** y, sólo
//! si cierra con todos los chequeos en verde, autoriza a decir «válido». Sin anclas
//! —el caso por omisión, fail-safe— la cadena nunca cierra: la confianza se queda en
//! «firmado, no verificado» (decisión #2: nunca «válido» mintiendo). El vector que
//! cierra es el de la issue: un cert **autofirmado** con `SAN rfc822=ceo@víctima.com`
//! y `From` que coincide no tiene ningún ancla que lo haya emitido, así que falla.
//!
//! Hecho a mano sobre `x509-cert 0.2` (la generación der-0.7 está pineada por rPGP,
//! ver #188; `rustls-webpki` es web-PKI/DNS y no hace binding rfc822 ni EKU
//! `emailProtection`, así que no sirve para correo). Es código **seguridad-crítico**:
//! un `valid` falso sobre un correo falsificado es peor que el honesto `false`.
//!
//! **Qué exige para cerrar la confianza (lista cerrada, todo o nada):** cadena hasta
//! un ancla del almacén (nunca un cert del propio mensaje, nunca la hoja autofirmada
//! como su propio ancla salvo que ese cert esté en el almacén); firma de **cada**
//! eslabón verificada con la clave del emisor y con el algoritmo que el cert declara;
//! vigencia de cada cert; `basicConstraints` cA en los emisores (con `pathLen`);
//! `keyUsage` (`digitalSignature`/`nonRepudiation` en la hoja, `keyCertSign` en las
//! CAs); EKU `emailProtection` en la hoja (y encadenado si una CA trae EKU); binding
//! del `From` a un **SAN rfc822Name** de la hoja; sin algoritmos débiles (MD5/SHA-1)
//! ni claves RSA < 2048. Toda extensión **crítica** que no se entienda hace fallar
//! cerrado.
//!
//! **Name Constraints (RFC 5280 §4.2.1.10):** se procesan de verdad para las formas de
//! nombre que atan la identidad de correo —`rfc822Name` y `dNSName`—. Un emisor (ancla o
//! intermedio) con `nameConstraints` restringe a **todos** los certificados que cuelgan
//! debajo: cada `SAN rfc822Name` y cada `emailAddress` del subject DN de la hoja, y cada
//! `SAN dNSName`, tiene que caer dentro de algún `permittedSubtree` de su tipo (si hay
//! alguno de ese tipo) y fuera de todo `excludedSubtree`. Así una CA acotada a su dominio
//! emite correo «válido» dentro de su espacio y nada afuera. Las formas que el motor no
//! sabe casar con certeza —`directoryName`, `iPAddress`, `uniformResourceIdentifier`,
//! cualquier `minimum`≠0 o `maximum` presente, y las `nameConstraints` malformadas (con un
//! subtree vacío o con los dos campos ausentes), que RFC 5280 prohíbe— **hacen fallar
//! cerrado** la cadena, igual que antes: de lo que no se sabe procesar nunca sale un
//! «válido». `directoryName` se deja deliberadamente como forma no soportada —fail closed—
//! (vasak-accounts#203: el porqué, en el bloque de Name Constraints de más abajo). Tanto el
//! nombre presentado como la base del subtree aceptan un único punto final de FQDN canónico.
//!
//! **Qué NO cubre esta etapa, a propósito y documentado:** revocación (OCSP/CRL) —
//! `valid` no promete «no revocado»—. Firmas de certificado soportadas: RSA PKCS#1 v1.5
//! con SHA-256/384/512 y ECDSA P-256 con SHA-256; cualquier otra (SHA-1, MD5, RSASSA-PSS,
//! ECDSA P-384/512) cae a «no confiable», nunca a «válido». Follow-up: revocación y más
//! algoritmos.
//!
//! **Construcción de la cadena:** el `pathLenConstraint` cuenta sólo los intermedios
//! **no** self-issued que cuelgan debajo de cada emisor, como exige RFC 5280
//! §4.2.1.9 (un rollover de clave de una CA, que viaja como intermedio self-issued, no
//! consume cupo). Y ante varios emisores con el mismo `subject` —un ancla vencida junto
//! a su renovada con la misma clave, o intermedios cross-signed— se prueban **todos**
//! con backtracking, no sólo el primero que casa nombre+firma: si un candidato no lleva
//! a un ancla válida, se reintenta con los otros. La búsqueda está acotada por la
//! profundidad máxima de la cadena y por un presupuesto de verificaciones de firma, para
//! no recorrer sin fin un `SignedData` hostil que traiga muchos certs del mismo nombre
//! firmándose entre sí; agotar cualquiera de las dos cotas corta en «no confiable»
//! (fail-safe: de más nunca sale un «válido» falso).

use const_oid::db::rfc5280::{
    ANY_EXTENDED_KEY_USAGE, ID_CE_BASIC_CONSTRAINTS, ID_CE_EXT_KEY_USAGE, ID_CE_KEY_USAGE,
    ID_CE_NAME_CONSTRAINTS, ID_CE_SUBJECT_ALT_NAME, ID_KP_EMAIL_PROTECTION,
};
use const_oid::db::rfc5912::{
    ECDSA_WITH_SHA_256, SHA_256_WITH_RSA_ENCRYPTION, SHA_384_WITH_RSA_ENCRYPTION,
    SHA_512_WITH_RSA_ENCRYPTION,
};
use der::asn1::ObjectIdentifier;
use der::{Decode, Encode};
use rsa::traits::PublicKeyParts;
use sha2::{Sha256, Sha384, Sha512};
use signature::Verifier;
use x509_cert::ext::pkix::constraints::name::GeneralSubtree;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{
    BasicConstraints, ExtendedKeyUsage, KeyUsage, NameConstraints, SubjectAltName,
};
use x509_cert::ext::Extension;
use x509_cert::Certificate;

/// RSA por debajo de 2048 bits no es ancla ni eslabón aceptable.
const RSA_MIN_BITS: usize = 2048;
/// Tope de profundidad de la cadena, para no recorrer sin fin un bag hostil.
const MAX_CHAIN_DEPTH: usize = 8;
/// Presupuesto de verificaciones de firma para toda la búsqueda de cadena. El
/// backtracking entre emisores con el mismo `subject` (#196) abre la puerta a que un
/// `SignedData` hostil traiga muchos certs del mismo nombre firmándose entre sí para
/// forzar una explosión combinatoria de caminos; agotar el presupuesto corta la búsqueda
/// en «no confiable» (fail-safe). Holgado frente a cualquier cadena legítima (hoja + unos
/// pocos candidatos de rollover por nivel, profundidad ≤ `MAX_CHAIN_DEPTH`).
const MAX_SIGNATURE_VERIFICATIONS: usize = 256;

/// Un ancla de confianza: un certificado que la persona u organización marcó como
/// raíz S/MIME de confianza (almacén `smime_trust_anchors`, migración V22). La
/// confianza SÓLO termina acá, nunca en un cert que vino en el mensaje.
#[derive(Clone)]
pub struct TrustAnchor {
    cert: Certificate,
    /// `subject` en DER, precomputado, para casar contra el `issuer` del eslabón tope.
    subject_der: Vec<u8>,
}

impl TrustAnchor {
    /// Parsea un ancla desde el DER del certificado. `None` si no es un cert legible
    /// (se descarta en silencio: un ancla ilegible no puede autorizar nada).
    pub fn from_der(der: &[u8]) -> Option<Self> {
        let cert = Certificate::from_der(der).ok()?;
        let subject_der = cert.tbs_certificate.subject.to_der().ok()?;
        Some(Self { cert, subject_der })
    }

    /// Parsea un conjunto de anclas desde sus DER (lo que entrega el almacén),
    /// descartando las ilegibles.
    pub fn from_ders(ders: &[Vec<u8>]) -> Vec<Self> {
        ders.iter().filter_map(|d| Self::from_der(d)).collect()
    }
}

/// ¿La cadena del `leaf` cierra hasta un ancla de confianza, con **todos** los
/// chequeos en verde? `embedded` son los certs que el `SignedData` trajo (posibles
/// intermedios; NUNCA anclas). `now_unix` es el instante de evaluación en segundos
/// epoch (inyectable para pruebas deterministas). Devuelve `true` sólo cuando la
/// confianza cierra; en cualquier otro caso `false` (el llamador se queda en
/// «firmado, no verificado», honesto).
pub(crate) fn is_trusted<'a>(
    leaf: &'a Certificate,
    embedded: &'a [Certificate],
    anchors: &[TrustAnchor],
    now_unix: u64,
) -> bool {
    trust_path(leaf, embedded, anchors, now_unix).0
}

/// Como [`is_trusted`], pero cuando la confianza cierra devuelve además el **emisor
/// directo de la hoja** (el certificado inmediatamente arriba de la hoja en el camino de
/// confianza que de verdad se validó: un intermedio embebido o un ancla). Es la única
/// fuente de verdad del emisor —no se re-deriva por fuera, para no elegir un emisor
/// distinto al que usó la cadena ante cross-signs— y la consume la verificación de
/// revocación (vasak-accounts#193): la CRL sólo se honra si está firmada por **este**
/// emisor. `None` si la confianza no cierra (mismo contrato fail-safe que `is_trusted`).
pub(super) fn trusted_leaf_issuer<'a>(
    leaf: &'a Certificate,
    embedded: &'a [Certificate],
    anchors: &[TrustAnchor],
    now_unix: u64,
) -> Option<Certificate> {
    trust_path(leaf, embedded, anchors, now_unix).1
}

/// Núcleo compartido por [`is_trusted`] y [`trusted_leaf_issuer`]. El `bool` es idéntico
/// al que `is_trusted` devolvía siempre (depende sólo de si el camino cerró); el
/// `Option<Certificate>` es el emisor directo de la hoja, presente **si y sólo si** el
/// camino cerró. Mantenerlos atados a un único recorrido garantiza que el emisor sea el
/// del camino validado, no uno re-derivado.
fn trust_path<'a>(
    leaf: &'a Certificate,
    embedded: &'a [Certificate],
    anchors: &[TrustAnchor],
    now_unix: u64,
) -> (bool, Option<Certificate>) {
    // Fail-safe: sin anclas configuradas, nunca «válido». Es el caso por omisión.
    if anchors.is_empty() {
        return (false, None);
    }
    // La hoja tiene que ser una entidad final aceptable para correo (EKU
    // emailProtection, keyUsage, vigencia, clave sólida, sin críticas desconocidas).
    if !leaf_is_acceptable(leaf, now_unix) {
        return (false, None);
    }
    // Buscar un camino de confianza hoja → intermedios embebidos → ancla, probando
    // TODOS los emisores que casan en cada eslabón (backtracking, #196) y sin contar los
    // intermedios self-issued para el `pathLen` (#195). La profundidad máxima y un
    // presupuesto de verificaciones de firma acotan la búsqueda ante un bag hostil.
    let mut chain: Vec<&'a Certificate> = vec![leaf];
    let mut budget = MAX_SIGNATURE_VERIFICATIONS;
    // Precomputar el DER del `subject` de cada embebido una sola vez (igual que
    // `TrustAnchor::subject_der`): la búsqueda lo compara en cada nodo sin re-codificar.
    // `None` si no codifica → ese cert nunca casa como emisor (se descarta, fail-safe).
    let candidates: Vec<(&'a Certificate, Option<Vec<u8>>)> = embedded
        .iter()
        .map(|cert| (cert, cert.tbs_certificate.subject.to_der().ok()))
        .collect();
    // El emisor directo de la hoja: lo setea `find_trust_path` **sólo** en el nivel de la
    // hoja (cuando la cadena es sólo la hoja) al cerrar un camino, con el cert que la emitió.
    let mut leaf_issuer: Option<Certificate> = None;
    let closed = find_trust_path(
        &mut chain,
        0,
        &candidates,
        anchors,
        now_unix,
        &mut budget,
        &mut leaf_issuer,
    );
    if closed {
        (true, leaf_issuer)
    } else {
        (false, None)
    }
}

/// Búsqueda con backtracking de un camino de confianza desde el tope de `chain` hasta un
/// ancla. Prueba **todos** los emisores con el `subject` que casa el `issuer` del
/// eslabón —no sólo el primero—, de modo que un primer candidato que no cierra (un ancla
/// vencida junto a su renovada con la misma clave, o intermedios cross-signed) no descarte
/// un camino válido por los otros (#196). `intermediates_below` es la cantidad de
/// intermedios **no** self-issued ya colocados debajo del eslabón actual, la cuenta que
/// gobierna el `pathLenConstraint` (RFC 5280 §4.2.1.9, #195). La profundidad de la cadena
/// (`chain.len()`) acota su largo y `budget` el total de verificaciones de firma: agotar
/// cualquiera de los dos corta en «no confiable» (fail-safe, nunca un «válido» de más).
fn find_trust_path<'a>(
    chain: &mut Vec<&'a Certificate>,
    intermediates_below: usize,
    candidates: &[(&'a Certificate, Option<Vec<u8>>)],
    anchors: &[TrustAnchor],
    now_unix: u64,
    budget: &mut usize,
    leaf_issuer: &mut Option<Certificate>,
) -> bool {
    // La profundidad es el largo de la cadena menos la hoja: `chain` arranca con sólo la
    // hoja (profundidad 0) y cada recursión apila un eslabón antes de llamar.
    if chain.len() - 1 > MAX_CHAIN_DEPTH {
        return false;
    }
    let current = *chain.last().expect("la cadena arranca con la hoja");
    let issuer_der = match current.tbs_certificate.issuer.to_der() {
        Ok(der) => der,
        Err(_) => return false,
    };

    // ¿Algún ancla del almacén emitió a `current`? La confianza termina SÓLO acá: casa el
    // `subject` del ancla con el `issuer` del eslabón y la firma del eslabón cierra con la
    // clave del ancla. Se prueban TODAS las anclas que casan el nombre, no sólo la
    // primera: una vencida y su renovada comparten `subject` (y a veces clave), y basta
    // con que CUALQUIERA sea una CA vigente, bien formada y con `pathLen` suficiente. Un
    // autofirmado sólo cierra si ese mismo cert está anclado (y aun así se le exige
    // `ca_is_acceptable`, así que pinnear una entidad final no la vuelve «válida»); el
    // vector de la issue —un autofirmado NO anclado— nunca llega acá.
    for anchor in anchors.iter().filter(|a| a.subject_der == issuer_der) {
        if *budget == 0 {
            return false;
        }
        *budget -= 1;
        if verify_cert_signature(current, &anchor.cert)
            && ca_is_acceptable(&anchor.cert, now_unix, intermediates_below)
            && name_constraints_allow(&anchor.cert, chain.as_slice())
        {
            // Si `current` es la hoja, el ancla la emitió directamente: es su emisor
            // directo (ver [`record_leaf_issuer`]). vasak-accounts#193.
            record_leaf_issuer(chain, leaf_issuer, &anchor.cert);
            return true;
        }
    }

    // Si ningún ancla cerró, subir por un intermedio embebido y recurrir. Se prueban TODOS
    // los emisores embebidos que casan nombre+firma y son CA aceptable: si el primero no
    // lleva a un ancla, el backtracking reintenta con los demás (#196). El corte de ciclos
    // (`already_in_chain`) evita volver sobre un cert ya usado en este camino.
    for &(parent, ref parent_subject) in candidates {
        if parent_subject.as_deref() != Some(issuer_der.as_slice()) {
            continue;
        }
        if already_in_chain(chain.as_slice(), parent) {
            continue;
        }
        if *budget == 0 {
            return false;
        }
        *budget -= 1;
        if !verify_cert_signature(current, parent) {
            continue;
        }
        if !ca_is_acceptable(parent, now_unix, intermediates_below) {
            continue;
        }
        // RFC 5280 §4.2.1.10: si este emisor trae `nameConstraints`, todo lo que cuelga
        // debajo (la cadena actual, hoja incluida) tiene que caer dentro de su espacio de
        // nombres; si no, no es un camino de confianza por este emisor. `chain` todavía no
        // incluye a `parent`, así que es exactamente «los subordinados» del emisor.
        if !name_constraints_allow(parent, chain.as_slice()) {
            continue;
        }
        // RFC 5280 §4.2.1.9: un intermedio self-issued (subject == issuer) no consume cupo
        // de `pathLen` de los emisores que tiene encima; sí cuenta para la profundidad, que
        // acota el largo real de la cadena.
        let next_below = if is_self_issued(parent) {
            intermediates_below
        } else {
            intermediates_below + 1
        };
        chain.push(parent);
        let closed = find_trust_path(
            chain,
            next_below,
            candidates,
            anchors,
            now_unix,
            budget,
            leaf_issuer,
        );
        chain.pop();
        if closed {
            // Si `parent` es el emisor de la hoja (lo apilamos sobre ella, así que tras el
            // `pop` la cadena vuelve a ser sólo la hoja) y el camino cerró más arriba,
            // `parent` es su emisor directo (ver [`record_leaf_issuer`]). vasak-accounts#193.
            record_leaf_issuer(chain, leaf_issuer, parent);
            return true;
        }
    }

    // Ni un ancla ni un intermedio llevaron a un camino de confianza.
    false
}

/// Registra el **emisor directo de la hoja** (`issuer`) cuando el eslabón al que se le
/// buscó emisor es la hoja misma: la cadena tiene sólo a la hoja (`chain.len() == 1`),
/// porque la hoja arranca la cadena y el `find_trust_path` del nivel de la hoja ya hizo
/// `pop` de cualquier intermedio que hubiera apilado. En niveles más arriba no hace nada:
/// el emisor de la hoja ya quedó fijado en el nivel de la hoja. vasak-accounts#193.
fn record_leaf_issuer(
    chain: &[&Certificate],
    leaf_issuer: &mut Option<Certificate>,
    issuer: &Certificate,
) {
    if chain.len() == 1 {
        *leaf_issuer = Some(issuer.clone());
    }
}

/// ¿El cert es **self-issued** (RFC 5280 §4.2.1.9): su `subject` igual a su `issuer` por
/// DER del `Name`? Un intermedio self-issued —p. ej. el certificado de transición de un
/// rollover de clave de una CA— no consume cupo de `pathLenConstraint`. Si algún `Name` no
/// codifica, se trata como **no** self-issued (cuenta para `pathLen`: de más, nunca de
/// menos).
fn is_self_issued(cert: &Certificate) -> bool {
    let subject = cert.tbs_certificate.subject.to_der();
    let issuer = cert.tbs_certificate.issuer.to_der();
    matches!((subject, issuer), (Ok(s), Ok(i)) if s == i)
}

/// ¿El `From` liga a la hoja por un **SAN rfc822Name** (no por el `emailAddress`
/// legado del subject)? Para la decisión de confianza, S/MIME exige el SAN
/// (RFC 8398 / S/MIME BR). La comparación es ASCII sin distinguir mayúsculas, con los
/// dos lados no vacíos. El `emailAddress` del subject se sigue aceptando para el
/// display «firmado, no verificado», pero no para afirmar «válido».
///
/// Nota: esta comparación es insensible a mayúsculas también en la parte local, a
/// propósito, porque los receptores de correo tratan la parte local sin distinguir
/// mayúsculas (RFC 5321 §2.4) y así ligamos el `From` real del mensaje. Es una
/// comparación distinta de la de los *name constraints*, que sí distingue
/// mayúsculas en la parte local (RFC 5280 §7.5) porque compara contra la política
/// del emisor, no contra el `From`. Las dos reglas sólo podrían discrepar con una
/// restricción `rfc822Name` de forma *mailbox* con parte local sensible a
/// mayúsculas (`Admin@host`), inexistente en la práctica; aun ahí el constraint se
/// evalúa sobre los nombres del cert, nunca se confía de más por esta función.
pub(crate) fn binds_via_san_rfc822(leaf: &Certificate, from: &str) -> bool {
    let from = from.trim();
    if from.is_empty() {
        return false;
    }
    let Some(extensions) = &leaf.tbs_certificate.extensions else {
        return false;
    };
    for ext in extensions {
        if ext.extn_id != ID_CE_SUBJECT_ALT_NAME {
            continue;
        }
        let Ok(san) = SubjectAltName::from_der(ext.extn_value.as_bytes()) else {
            return false;
        };
        for name in san.0 {
            if let GeneralName::Rfc822Name(email) = name {
                let email = email.as_str().trim();
                if !email.is_empty() && email.eq_ignore_ascii_case(from) {
                    return true;
                }
            }
        }
    }
    false
}

/// Chequeos de la hoja como **entidad final** de correo. Una hoja no es CA, y RFC 5280
/// §4.2.1.10 reserva `nameConstraints` a los certificados de CA: una hoja que lo traiga es
/// malformada y se rechaza (sin esto, una hoja con la extensión bien formada la daría por
/// «entendida» y nunca se evaluaría, porque la hoja no emite a nadie).
fn leaf_is_acceptable(leaf: &Certificate, now_unix: u64) -> bool {
    no_duplicate_extensions(leaf)
        && find_extension(leaf, ID_CE_NAME_CONSTRAINTS).is_none()
        && is_within_validity(leaf, now_unix)
        && critical_extensions_understood(leaf)
        && key_is_strong(leaf)
        && leaf_key_usage_ok(leaf)
        && leaf_has_email_protection(leaf)
}

/// Chequeos de una CA (ancla o intermedio): vigente, sin críticas desconocidas, clave
/// sólida, `cA=TRUE`, `keyCertSign` si declara `keyUsage`, EKU encadenado si trae EKU,
/// y `pathLen` que admita los `intermediates_below` que cuelgan debajo.
fn ca_is_acceptable(ca: &Certificate, now_unix: u64, intermediates_below: usize) -> bool {
    no_duplicate_extensions(ca)
        && is_within_validity(ca, now_unix)
        && critical_extensions_understood(ca)
        && key_is_strong(ca)
        && ca_basic_constraints_ok(ca, intermediates_below)
        && ca_key_usage_ok(ca)
        && ca_eku_chaining_ok(ca)
}

/// `notBefore ≤ now ≤ notAfter`.
fn is_within_validity(cert: &Certificate, now_unix: u64) -> bool {
    let validity = &cert.tbs_certificate.validity;
    let not_before = validity.not_before.to_unix_duration().as_secs();
    let not_after = validity.not_after.to_unix_duration().as_secs();
    not_before <= now_unix && now_unix <= not_after
}

/// `basicConstraints` presente con `cA=TRUE`; si trae `pathLenConstraint`, tiene que
/// admitir los intermedios que cuelgan debajo. Sin `basicConstraints` no es CA.
fn ca_basic_constraints_ok(ca: &Certificate, intermediates_below: usize) -> bool {
    // Ausente o ilegible: no es una CA utilizable (fallar cerrado en los dos casos).
    let Ok(Some(bc)) = read_extension::<BasicConstraints>(ca, ID_CE_BASIC_CONSTRAINTS) else {
        return false;
    };
    if !bc.ca {
        return false;
    }
    match bc.path_len_constraint {
        Some(max) => intermediates_below <= max as usize,
        None => true,
    }
}

/// Si la CA declara `keyUsage`, tiene que asertar `keyCertSign`. Una `keyUsage`
/// presente pero ilegible falla cerrado (no se confunde con ausente).
fn ca_key_usage_ok(ca: &Certificate) -> bool {
    match read_extension::<KeyUsage>(ca, ID_CE_KEY_USAGE) {
        Ok(None) => true,
        Ok(Some(ku)) => ku.key_cert_sign(),
        Err(()) => false,
    }
}

/// ¿El emisor está autorizado a **firmar CRLs**? Si declara `keyUsage`, tiene que asertar
/// `cRLSign` (RFC 5280 §4.2.1.3, §6.3.3(f)); una `keyUsage` presente pero ilegible falla
/// cerrado, y ausente es permisivo (legacy), mismo criterio que [`ca_key_usage_ok`]. Es una
/// pregunta **distinta** de la confianza de cadena: firmar certificados (`keyCertSign`) y
/// publicar CRLs (`cRLSign`) son autorizaciones separadas, así que un intermedio puede cerrar
/// el camino y aun así no estar habilitado a degradar por CRL. La usa la etapa de revocación
/// ([`super::revocation`]). vasak-accounts#193.
pub(super) fn issuer_may_sign_crls(issuer: &Certificate) -> bool {
    match read_extension::<KeyUsage>(issuer, ID_CE_KEY_USAGE) {
        Ok(None) => true,
        Ok(Some(ku)) => ku.crl_sign(),
        Err(()) => false,
    }
}

/// Si la CA trae EKU, la cadena de EKU tiene que incluir `emailProtection` o
/// `anyExtendedKeyUsage` (encadenado de EKU, RFC 5280).
fn ca_eku_chaining_ok(ca: &Certificate) -> bool {
    match read_extension::<ExtendedKeyUsage>(ca, ID_CE_EXT_KEY_USAGE) {
        Ok(None) => true,
        Ok(Some(eku)) => eku_allows_email(&eku),
        Err(()) => false,
    }
}

/// La hoja, si declara `keyUsage`, tiene que servir para firmar
/// (`digitalSignature` o `nonRepudiation`).
fn leaf_key_usage_ok(leaf: &Certificate) -> bool {
    match read_extension::<KeyUsage>(leaf, ID_CE_KEY_USAGE) {
        Ok(None) => true,
        Ok(Some(ku)) => ku.digital_signature() || ku.non_repudiation(),
        Err(()) => false,
    }
}

/// La hoja **tiene** que traer EKU con `emailProtection` (o `anyExtendedKeyUsage`).
/// Sin EKU de correo no se afirma «válido» (S/MIME BR): un cert de TLS-server o
/// code-signing no autoriza identidad de correo.
fn leaf_has_email_protection(leaf: &Certificate) -> bool {
    match read_extension::<ExtendedKeyUsage>(leaf, ID_CE_EXT_KEY_USAGE) {
        Ok(Some(eku)) => eku_allows_email(&eku),
        // Ausente o ilegible: sin un EKU de correo legible no se afirma «válido».
        Ok(None) | Err(()) => false,
    }
}

fn eku_allows_email(eku: &ExtendedKeyUsage) -> bool {
    eku.0
        .iter()
        .any(|oid| *oid == ID_KP_EMAIL_PROTECTION || *oid == ANY_EXTENDED_KEY_USAGE)
}

/// Toda extensión marcada **crítica** tiene que ser una que esta etapa sepa
/// **procesar** de verdad: reconocer el OID **y** poder decodificar su valor al tipo
/// correspondiente. Reconocer el nombre no basta (RFC 5280 §4.2: hay que rechazar una
/// crítica «that contains information that it cannot process»). Validar el valor acá,
/// y no sólo el OID, cierra el hueco de una crítica **ilegible** en una posición que
/// el predicado de rol no lee (p. ej. `basicConstraints` en la hoja, o `subjectAltName`
/// en una CA): la crítica se evalúa igual, sea cual sea el rol del cert.
fn critical_extensions_understood(cert: &Certificate) -> bool {
    let Some(extensions) = &cert.tbs_certificate.extensions else {
        return true;
    };
    extensions
        .iter()
        .filter(|ext| ext.critical)
        .all(critical_extension_is_processable)
}

/// ¿Esta extensión crítica es una que el motor sabe procesar **y** cuyo valor
/// decodifica a su tipo? Los tipos que esta etapa procesa son `basicConstraints`,
/// `keyUsage`, `extendedKeyUsage`, `subjectAltName` y `nameConstraints` (esta última sólo
/// cuando todos sus subtrees usan formas de nombre que el motor sabe casar; ver
/// `processable_name_constraints`). Cualquier otro OID crítico —`policyConstraints`,
/// `authorityKeyIdentifier`/`subjectKeyIdentifier` (que el motor no procesa: encadena por
/// igualdad del `Name`, nunca por key-id, y que RFC 5280 §4.2.1.1/§4.2.1.2 exige
/// non-critical)—, o un valor que no decodifica, hace fallar cerrado.
fn critical_extension_is_processable(ext: &Extension) -> bool {
    let value = ext.extn_value.as_bytes();
    match ext.extn_id {
        ID_CE_BASIC_CONSTRAINTS => BasicConstraints::from_der(value).is_ok(),
        ID_CE_KEY_USAGE => KeyUsage::from_der(value).is_ok(),
        ID_CE_EXT_KEY_USAGE => ExtendedKeyUsage::from_der(value).is_ok(),
        ID_CE_SUBJECT_ALT_NAME => SubjectAltName::from_der(value).is_ok(),
        // `nameConstraints` crítica se honra sólo si el motor puede procesarla por entero;
        // una forma de nombre no soportada (`directoryName`, `iPAddress`…) o un `minimum`/
        // `maximum` fuera del perfil hace fallar cerrado, igual que cualquier otra crítica
        // no entendida.
        ID_CE_NAME_CONSTRAINTS => name_constraints_from_value(value).is_ok(),
        _ => false,
    }
}

// ── Name Constraints (RFC 5280 §4.2.1.10) ──────────────────────────────────────────
//
// Un emisor con `nameConstraints` acota el espacio de nombres de todos los certificados
// que cuelgan debajo. El motor procesa las dos formas que atan identidad de correo en
// S/MIME —`rfc822Name` y `dNSName`, incluida la forma de OpenSSL con punto inicial y un único
// punto final de FQDN normalizado en el host (simétrico con el lado presentado)— y
// **falla cerrado** ante cualquier otra forma (`directoryName`, `iPAddress`, URI…), ante un
// `minimum`/`maximum` fuera del perfil, ante una base o un nombre del cert malformados, y si
// la extensión aparece en una hoja (RFC 5280 §4.2.1.10 la reserva a las CAs).
//
// `directoryName` se trata como forma no soportada y hace fallar cerrado la `nameConstraints`
// ENTERA (igual que `iPAddress`, URI, OtherName). Decisión deliberada (vasak-accounts#203):
// este motor liga identidad S/MIME por `rfc822Name`/`dNSName`, no por el subject DN, así que una
// constraint sobre el DN es ortogonal a lo que decide; y una comparación de DN conforme
// (RFC 5280 §7.1: prefijo de RDNs, RDN multivaluados, StringPrep RFC 4518, múltiples
// codificaciones de cadena) es una superficie frágil con historial de bypass que no se justifica
// en un camino de confianza mínimo. El fail-closed sólo puede sobre-rechazar (una firma se
// muestra no verificada, decisión #2: nunca «válido» mintiendo), nunca confiar de más. Toda
// forma no soportada DEBE abortar la `nameConstraints` completa y jamás saltarse en silencio:
// omitir un `excludedSubtree` `directoryName` sería dejar pasar lo que la CA excluyó.
//
// El `rfc822Name`
// mailbox casa la parte local exacta y el host sin distinguir mayúsculas (RFC 5280 §7.5);
// los certs self-issued intermedios quedan exentos de las constraints de sus ancestros. La
// cantidad de subtrees y de nombres está acotada para que una sola firma no habilite un
// producto cartesiano enorme de comparaciones. La dirección de error es segura en los dos
// sentidos: un `permittedSubtree` que no casa (demasiado estricto) rechaza una cadena
// legítima —honesto, nunca de más—, y un `excludedSubtree` que casa de más rechaza también
// —nunca deja pasar lo que debía excluir—; de lo que no sabe casar con certeza no sale nunca
// un «válido» de más.

/// Una restricción de subtree ya normalizada: la forma de nombre reducida, y pasada a
/// minúsculas en la parte sin distinción de mayúsculas (host o dominio), para que el casado
/// no asigne memoria por comparación (ver `is_strict_subdomain`).
enum NameConstraint {
    /// `rfc822Name` mailbox completo: parte local exacta (RFC 5280 §7.5), host sin distinguir
    /// mayúsculas (ya en minúsculas en `host_lower`).
    Rfc822Mailbox { local: String, host_lower: String },
    /// `rfc822Name` host: casa el host del correo (ya en minúsculas).
    Rfc822Host(String),
    /// `rfc822Name` con punto inicial (`.host`): subdominio estricto del host del correo.
    Rfc822Domain(String),
    /// `dNSName`: el dominio y todos sus subdominios.
    Dns(String),
    /// `dNSName` con punto inicial (`.host`, forma de OpenSSL): subdominio estricto, sin el
    /// apex.
    DnsDomain(String),
}

fn is_rfc822_constraint(c: &NameConstraint) -> bool {
    matches!(
        c,
        NameConstraint::Rfc822Mailbox { .. }
            | NameConstraint::Rfc822Host(_)
            | NameConstraint::Rfc822Domain(_)
    )
}

fn is_dns_constraint(c: &NameConstraint) -> bool {
    matches!(c, NameConstraint::Dns(_) | NameConstraint::DnsDomain(_))
}

/// Tope de subtrees por lado de un `nameConstraints`, y de nombres restringibles por
/// certificado. Un `nameConstraints` o un `subjectAltName` que los exceda hace fallar
/// cerrado. Una sola verificación de firma no debe habilitar un producto cartesiano enorme
/// de comparaciones (cada nombre del cert contra cada subtree): los valores reales están en
/// el orden de la unidad, así que el tope holgado acota el trabajo sin rechazar nada
/// legítimo.
const MAX_SUBTREES: usize = 128;
const MAX_CONSTRAINED_NAMES: usize = 128;

/// Los subtrees permitidos y excluidos de un `nameConstraints`, ya reducidos a las formas
/// que el motor sabe casar. Construirlo es en sí la prueba de que la extensión es
/// procesable: si una forma no se soporta, no se construye (ver `name_constraints_from_value`).
struct NameConstraintSet {
    permitted: Vec<NameConstraint>,
    excluded: Vec<NameConstraint>,
}

/// Parsea y reduce un `nameConstraints` desde el valor DER de la extensión. `Err(())` si
/// no decodifica como `NameConstraints`, si algún subtree usa una forma de nombre que el
/// motor no sabe casar (`directoryName`, `iPAddress`, URI, OtherName…), o si trae un
/// `minimum`≠0 o un `maximum` (RFC 5280 §4.2.1.10 los prohíbe en este perfil). En
/// cualquiera de esos casos el llamador falla cerrado.
fn name_constraints_from_value(value: &[u8]) -> Result<NameConstraintSet, ()> {
    let nc = NameConstraints::from_der(value).map_err(|_| ())?;
    // RFC 5280 §4.2.1.10: «Conforming CAs MUST NOT issue certificates where name constraints
    // is an empty sequence. That is, either the permittedSubtrees field or the
    // excludedSubtrees field MUST be present». Una NC con los dos campos ausentes no
    // restringe nada pero está marcada como que sí: es malformada, se falla cerrado (de lo
    // que no se sabe procesar nunca sale un «válido»).
    if nc.permitted_subtrees.is_none() && nc.excluded_subtrees.is_none() {
        return Err(());
    }
    Ok(NameConstraintSet {
        permitted: convert_subtrees(nc.permitted_subtrees.as_deref())?,
        excluded: convert_subtrees(nc.excluded_subtrees.as_deref())?,
    })
}

/// Convierte una lista de `GeneralSubtree` a las restricciones que el motor sabe casar, o
/// `Err(())` si alguna usa una forma no soportada, un `minimum`/`maximum` fuera del perfil,
/// una base sintácticamente inválida, o si la lista excede `MAX_SUBTREES`. Un campo presente
/// pero con la lista vacía también falla cerrado: `GeneralSubtrees` es `SIZE (1..MAX)`, pero
/// der 0.7 decodifica un `SEQUENCE OF` vacío a un `Vec` vacío en vez de a un error, así que
/// el chequeo lo hace esta etapa.
fn convert_subtrees(subtrees: Option<&[GeneralSubtree]>) -> Result<Vec<NameConstraint>, ()> {
    let Some(subtrees) = subtrees else {
        return Ok(Vec::new()); // campo ausente: no hay restricción de este lado.
    };
    if subtrees.is_empty() || subtrees.len() > MAX_SUBTREES {
        return Err(()); // vacío (malformado, RFC 5280 §4.2.1.10) o desmesurado (fail closed).
    }
    let mut out = Vec::new();
    for subtree in subtrees {
        // RFC 5280 §4.2.1.10: «the minimum and maximum fields are not used with any name
        // forms, thus, the minimum MUST be zero, and maximum MUST be absent». Un valor
        // distinto es un subtree que no sabemos interpretar → fallar cerrado.
        if subtree.minimum != 0 || subtree.maximum.is_some() {
            return Err(());
        }
        // Decodificar como IA5 no prueba que la base sea un mailbox/host/dominio bien formado:
        // una base basura (`"."`, `""`) casaría nada y volvería la restricción inofensiva en
        // vez de fallar cerrado. Se valida y se reduce acá, o se rechaza.
        let constraint = match &subtree.base {
            GeneralName::Rfc822Name(name) => parse_rfc822_constraint(name.as_str()).ok_or(())?,
            GeneralName::DnsName(name) => parse_dns_constraint(name.as_str()).ok_or(())?,
            // Toda otra forma (directoryName, iPAddress, URI, OtherName…) aborta la
            // nameConstraints ENTERA (`Err` all-or-nothing): nunca se salta en silencio, porque
            // omitir un `excludedSubtree` de una forma no soportada dejaría pasar lo que la CA
            // excluyó (fail-open). `directoryName` queda deliberadamente afuera, ver el bloque de
            // Name Constraints de más arriba y vasak-accounts#203.
            _ => return Err(()),
        };
        out.push(constraint);
    }
    Ok(out)
}

/// ¿Los `nameConstraints` de `issuer` (si trae) admiten a sus subordinados —la porción de
/// cadena que cuelga debajo de él, hoja incluida—? Sin `nameConstraints`, `true` (no
/// restringe). Presente pero no procesable por entero, `false` (fallar cerrado). Un cert
/// self-issued que no es el final de la cadena queda exento de las constraints de sus
/// ancestros (RFC 5280 §4.2.1.10): se chequean la hoja y los no self-issued.
fn name_constraints_allow(issuer: &Certificate, subordinates: &[&Certificate]) -> bool {
    let Some(ext) = find_extension(issuer, ID_CE_NAME_CONSTRAINTS) else {
        return true;
    };
    let Ok(set) = name_constraints_from_value(ext.extn_value.as_bytes()) else {
        return false;
    };
    subordinates.iter().enumerate().all(|(idx, cert)| {
        // La hoja es `subordinates[0]` (la cadena arranca con ella). Un intermedio
        // self-issued (rollover) puede llevar un nombre viejo fuera del subtree del ancestro
        // mientras emite hacia adentro: a ese cert no se lo chequea contra las constraints de
        // arriba, pero sus propias constraints (si trae) sí aplican a sus descendientes al
        // evaluarlo a él como emisor.
        if idx != 0 && is_self_issued(cert) {
            return true;
        }
        cert_within_name_constraints(&set, cert)
    })
}

/// ¿Los nombres de `cert` caen dentro del espacio que define `set`? Rechaza si algún
/// nombre cae dentro de un `excludedSubtree`, o si —habiendo al menos un `permittedSubtree`
/// de su tipo— no cae dentro de ninguno. Los tipos se evalúan por separado: un
/// `permittedSubtree` de `rfc822Name` no restringe un `dNSName`, y viceversa (RFC 5280).
fn cert_within_name_constraints(set: &NameConstraintSet, cert: &Certificate) -> bool {
    let Ok((emails, dns_names)) = collect_constrained_names(cert) else {
        // Un nombre de un tipo restringible presente pero ilegible: fallar cerrado.
        return false;
    };

    // Un correo que no sabemos interpretar (malformado: espacios, parte local entre comillas,
    // `@` de más…) bajo CUALQUIER restricción `rfc822Name` hace fallar cerrado: si no, se lo
    // daría por fuera de un excluido o se lo trataría como permitido sin serlo.
    let has_rfc822 = set
        .permitted
        .iter()
        .chain(&set.excluded)
        .any(is_rfc822_constraint);
    if has_rfc822 && emails.iter().any(|m| matches!(m, Mailbox::Malformed)) {
        return false;
    }
    // Lo mismo para un `dNSName` del cert con estructura no plausible bajo una restricción
    // `dNSName`: fallar cerrado, para que no evada un excluido casando de menos.
    let has_dns = set
        .permitted
        .iter()
        .chain(&set.excluded)
        .any(is_dns_constraint);
    if has_dns && dns_names.iter().any(|d| matches!(d, DnsName::Malformed)) {
        return false;
    }

    // Excluidos: cae uno solo dentro de un excluido y la cadena se corta. Los nombres
    // malformados ya hicieron fallar cerrado arriba (si había una restricción de su tipo);
    // acá se casan sólo los bien formados.
    for constraint in &set.excluded {
        let hit = if is_rfc822_constraint(constraint) {
            emails.iter().any(|e| rfc822_within(constraint, e))
        } else {
            dns_names
                .iter()
                .any(|d| matches!(d, DnsName::Valid(name) if dns_within(constraint, name)))
        };
        if hit {
            return false;
        }
    }

    // Permitidos: sólo restringen los tipos que aparecen en `permitted`. Si hay permitidos
    // de un tipo, cada nombre del cert de ese tipo tiene que caer dentro de alguno.
    if set.permitted.iter().any(is_rfc822_constraint)
        && !emails.iter().all(|email| {
            set.permitted
                .iter()
                .any(|c| is_rfc822_constraint(c) && rfc822_within(c, email))
        })
    {
        return false;
    }
    if set.permitted.iter().any(is_dns_constraint)
        && !dns_names.iter().all(|dns| {
            matches!(dns, DnsName::Valid(name)
                if set.permitted.iter().any(|c| is_dns_constraint(c) && dns_within(c, name)))
        })
    {
        return false;
    }
    true
}

/// Reúne los nombres de `cert` que los `nameConstraints` de tipo `rfc822Name`/`dNSName`
/// restringen: los `rfc822Name`/`dNSName` del `subjectAltName` y los `emailAddress` del
/// subject DN (legado PKCS#9; se tratan como `rfc822Name`, igual que hace RFC 5280 y
/// OpenSSL, para no dejar un correo del DN fuera del alcance de la restricción). `Err(())`
/// si el `subjectAltName` o un `emailAddress` del DN está presente pero no decodifica: un
/// nombre restringible ilegible hace fallar cerrado, nunca se pasa por alto.
fn collect_constrained_names(cert: &Certificate) -> Result<(Vec<Mailbox>, Vec<DnsName>), ()> {
    let mut emails = Vec::new();
    let mut dns_names = Vec::new();

    if let Some(ext) = find_extension(cert, ID_CE_SUBJECT_ALT_NAME) {
        let san = SubjectAltName::from_der(ext.extn_value.as_bytes()).map_err(|_| ())?;
        for name in san.0 {
            match name {
                GeneralName::Rfc822Name(email) => emails.push(parse_mailbox(email.as_str())),
                GeneralName::DnsName(dns) => dns_names.push(parse_dns_name(dns.as_str())),
                // Otras formas del SAN no las restringe lo que el motor sabe casar.
                _ => {}
            }
            if emails.len() + dns_names.len() > MAX_CONSTRAINED_NAMES {
                return Err(()); // desmesurado: fallar cerrado (ver `MAX_CONSTRAINED_NAMES`).
            }
        }
    }

    // `emailAddress` (1.2.840.113549.1.9.1) embebido en el subject DN (RFC 5280 §4.1.2.6).
    const EMAIL_ADDRESS: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.1");
    for rdn in cert.tbs_certificate.subject.0.iter() {
        for atv in rdn.0.iter() {
            if atv.oid == EMAIL_ADDRESS {
                emails.push(parse_mailbox(
                    &attribute_value_as_string(&atv.value).ok_or(())?,
                ));
                if emails.len() + dns_names.len() > MAX_CONSTRAINED_NAMES {
                    return Err(());
                }
            }
        }
    }

    Ok((emails, dns_names))
}

/// Lee el valor de un atributo de nombre como texto, probando las codificaciones de cadena
/// que un `emailAddress` puede traer (IA5 por PKCS#9; UTF-8 o Printable por holgura de
/// emisores). `None` si no es ninguna.
fn attribute_value_as_string(value: &der::Any) -> Option<String> {
    use der::asn1::{Ia5StringRef, PrintableStringRef, Utf8StringRef};
    if let Ok(s) = value.decode_as::<Ia5StringRef<'_>>() {
        return Some(s.as_str().to_owned());
    }
    if let Ok(s) = value.decode_as::<Utf8StringRef<'_>>() {
        return Some(s.as_str().to_owned());
    }
    if let Ok(s) = value.decode_as::<PrintableStringRef<'_>>() {
        return Some(s.as_str().to_owned());
    }
    None
}

/// Un `rfc822Name` ya separado en parte local y host (en minúsculas), o la marca de que no se
/// pudo interpretar. Un correo que no es exactamente `local@host` —espacios alrededor, parte
/// local entre comillas (que puede contener `@`), cero o más de una `@` sin comillas, parte
/// local o host vacíos— se marca `Malformed`: bajo una restricción `rfc822Name` hace fallar
/// cerrado, para que un nombre que no sabemos interpretar nunca evada un `excludedSubtree` ni
/// se dé por permitido.
enum Mailbox {
    Parsed { local: String, host_lower: String },
    Malformed,
}

/// Parsea un `rfc822Name` del cert a `Mailbox`. Exige la forma simple `dot-atom@host`: parte
/// local `dot-atom` (RFC 5321) y host estructuralmente plausible, con un único punto final de
/// FQDN normalizado. Todo lo demás es `Malformed` → falla cerrado bajo una restricción
/// `rfc822Name`, para que un nombre que no sabemos casar con certeza no evada un
/// `excludedSubtree` casando de menos. **Deliberadamente no se soportan** la parte local entre
/// comillas (`"a@b"@host`) ni el host como literal de IP entre corchetes (`user@[192.0.2.1]`):
/// son formas prácticamente inexistentes en S/MIME y su parseo agregaría superficie en un
/// camino de confianza; fallar cerrado ante ellas sólo puede rechazar de más (honesto, nunca
/// confía de más), no dejar pasar nada.
fn parse_mailbox(raw: &str) -> Mailbox {
    if raw.trim() != raw || raw.contains('"') {
        return Mailbox::Malformed;
    }
    let mut parts = raw.split('@');
    let (Some(local), Some(host), None) = (parts.next(), parts.next(), parts.next()) else {
        return Mailbox::Malformed;
    };
    let host = host.strip_suffix('.').unwrap_or(host);
    if !is_plausible_local_part(local) || !is_plausible_hostname(host) {
        return Mailbox::Malformed;
    }
    Mailbox::Parsed {
        local: local.to_owned(),
        host_lower: host.to_ascii_lowercase(),
    }
}

/// Un `dNSName` del cert ya normalizado (minúsculas, sin el punto final de FQDN), o la marca
/// de que su estructura de host no es plausible. Igual que con `Mailbox`, un `Malformed` bajo
/// una restricción `dNSName` hace fallar cerrado, para que no evada un `excludedSubtree`.
enum DnsName {
    Valid(String),
    Malformed,
}

/// Normaliza y valida un `dNSName` del cert. Quita un único punto final de FQDN y exige un
/// host estructuralmente plausible; si no, `Malformed`.
fn parse_dns_name(name: &str) -> DnsName {
    let name = name.strip_suffix('.').unwrap_or(name);
    if is_plausible_hostname(name) {
        DnsName::Valid(name.to_ascii_lowercase())
    } else {
        DnsName::Malformed
    }
}

/// Valida y reduce una base `rfc822Name` de subtree a su `NameConstraint`, o `None` si es
/// sintácticamente inválida (vacía, espacios alrededor, parte local no `dot-atom` o entre
/// comillas, host no plausible). Se llama al construir el `NameConstraintSet`, no al casar.
/// Un único punto final de FQDN en la porción HOST se normaliza (se quita), simétrico con el
/// lado presentado (`parse_mailbox`/`parse_dns_name`): una base en forma canónica FQDN
/// (`host.example.com.`, `.host.example.com.`, `user@host.example.com.`) casa igual que sin el
/// punto, en vez de fallar cerrado por sobre-rechazo (vasak-accounts#203). Se quita exactamente
/// uno: un doble punto final (`host..`) deja `host.`, que `is_plausible_hostname` rechaza →
/// `None` → falla cerrado, igual que el lado presentado. La parte local no se toca (un punto
/// final en ella —`user.@h`— lo sigue rechazando `is_plausible_local_part`).
fn parse_rfc822_constraint(base: &str) -> Option<NameConstraint> {
    if base.is_empty() || base.trim() != base || base.contains('"') {
        return None;
    }
    if let Some(domain) = base.strip_prefix('.') {
        let domain = domain.strip_suffix('.').unwrap_or(domain);
        return is_plausible_hostname(domain)
            .then(|| NameConstraint::Rfc822Domain(domain.to_ascii_lowercase()));
    }
    if let Some(at) = base.find('@') {
        let (local, host) = (&base[..at], &base[at + 1..]);
        let host = host.strip_suffix('.').unwrap_or(host);
        return (is_plausible_local_part(local) && is_plausible_hostname(host)).then(|| {
            NameConstraint::Rfc822Mailbox {
                local: local.to_owned(),
                host_lower: host.to_ascii_lowercase(),
            }
        });
    }
    let host = base.strip_suffix('.').unwrap_or(base);
    is_plausible_hostname(host).then(|| NameConstraint::Rfc822Host(host.to_ascii_lowercase()))
}

/// Valida y reduce una base `dNSName` de subtree a su `NameConstraint`, o `None` si es
/// inválida. Soporta la forma de OpenSSL con punto inicial (`.host`, subdominio estricto) y
/// normaliza un único punto final de FQDN en el host, igual que `parse_rfc822_constraint` y el
/// lado presentado (vasak-accounts#203): una base `host.example.com.` casa como
/// `host.example.com`; un doble punto final (`host..`) sigue fallando cerrado.
fn parse_dns_constraint(base: &str) -> Option<NameConstraint> {
    if base.trim() != base {
        return None;
    }
    if let Some(domain) = base.strip_prefix('.') {
        let domain = domain.strip_suffix('.').unwrap_or(domain);
        return is_plausible_hostname(domain)
            .then(|| NameConstraint::DnsDomain(domain.to_ascii_lowercase()));
    }
    let base = base.strip_suffix('.').unwrap_or(base);
    is_plausible_hostname(base).then(|| NameConstraint::Dns(base.to_ascii_lowercase()))
}

/// ¿`host` tiene forma de dominio plausible? Estricto en estructura (no vacío, ≤253 octetos,
/// sin punto inicial ni final, cada etiqueta separada por `.` no vacía, ≤63 octetos, sin guion
/// al borde, y sólo alfanumérico ASCII o `-`, con lo que incluye punycode `xn--…`) y laxo en
/// nada más: es lo justo para casar sufijos sin ambigüedad (RFC 1034/1123). Las formas con
/// punto inicial las maneja quien llama.
fn is_plausible_hostname(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && !host.starts_with('.')
        && !host.ends_with('.')
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// ¿`local` es una parte local `dot-atom` (RFC 5321)? No vacía, sin punto inicial/final ni
/// doble punto, y cada carácter es `atext` (alfanumérico ASCII o uno de ``!#$%&'*+-/=?^_`{|}~``)
/// o el punto separador. No se soporta la forma entre comillas (quien llama la rechaza antes):
/// de las formas raras se sale fallando cerrado, nunca dándolas por válidas de más.
fn is_plausible_local_part(local: &str) -> bool {
    const ATEXT_SYMBOLS: &[u8] = b"!#$%&'*+-/=?^_`{|}~";
    !local.is_empty()
        && !local.starts_with('.')
        && !local.ends_with('.')
        && !local.contains("..")
        && local
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || ATEXT_SYMBOLS.contains(&b))
}

/// ¿El mailbox `mb` cae dentro del subtree `rfc822Name` `constraint`? Parte local exacta,
/// host sin distinguir mayúsculas (RFC 5280 §7.5). Un `Mailbox::Malformed` no cae en ninguno
/// (y además fuerza el fallo cerrado en `cert_within_name_constraints`).
fn rfc822_within(constraint: &NameConstraint, mb: &Mailbox) -> bool {
    let Mailbox::Parsed { local, host_lower } = mb else {
        return false;
    };
    match constraint {
        NameConstraint::Rfc822Mailbox {
            local: base_local,
            host_lower: base_host,
        } => local == base_local && host_lower == base_host,
        NameConstraint::Rfc822Host(base_host) => host_lower == base_host,
        NameConstraint::Rfc822Domain(base_domain) => is_strict_subdomain(base_domain, host_lower),
        _ => false,
    }
}

/// ¿El nombre DNS `name` (ya normalizado, en minúsculas) cae dentro del subtree `constraint`?
/// `Dns` casa el apex y los subdominios; `DnsDomain` (punto inicial) sólo subdominios
/// estrictos.
fn dns_within(constraint: &NameConstraint, name: &str) -> bool {
    match constraint {
        NameConstraint::Dns(base) => name == base || is_strict_subdomain(base, name),
        NameConstraint::DnsDomain(base) => is_strict_subdomain(base, name),
        _ => false,
    }
}

/// ¿`host` es un subdominio ESTRICTO de `domain` (termina en `.domain` y es más largo)? Los
/// dos ya en minúsculas, así que la comparación distingue mayúsculas sin dejar de ser
/// insensible. No incluye el dominio pelado. Sin asignar memoria y seguro en UTF-8.
fn is_strict_subdomain(domain: &str, host: &str) -> bool {
    host.len() > domain.len()
        && host.ends_with(domain)
        && host[..host.len() - domain.len()].ends_with('.')
}

/// La clave pública del cert es sólida: RSA ≥ 2048 bits, o una curva que sepamos
/// verificar (P-256; otras no se verifican, así que no llegan a «válido» igual).
fn key_is_strong(cert: &Certificate) -> bool {
    let spki = &cert.tbs_certificate.subject_public_key_info;
    let Ok(spki_der) = spki.to_der() else {
        return false;
    };
    // Si es RSA, exigir el tamaño mínimo. Si no es RSA, no se juzga el tamaño acá: un
    // algoritmo que no verificamos falla en la verificación de firma, no acá.
    if let Some(key) = rsa_public_key(&spki_der) {
        return key.n().bits() >= RSA_MIN_BITS;
    }
    true
}

/// Verifica la firma de `child` con la clave pública de `issuer`, usando el algoritmo
/// que **el propio `child` declara** en `signatureAlgorithm`, y exigiendo que coincida
/// con `tbsCertificate.signature` (RFC 5280 §4.1.1.2/§4.1.2.3). Rechaza algoritmos
/// débiles o no soportados (SHA-1, MD5, RSASSA-PSS, ECDSA P-384/512) devolviendo
/// `false` —nunca cae a SHA-256 por omisión—. Éste es el punto donde un error
/// silencioso sería más peligroso: el dispatch es estricto por OID.
fn verify_cert_signature(child: &Certificate, issuer: &Certificate) -> bool {
    let alg = child.signature_algorithm.oid;
    // Consistencia: el algoritmo de afuera y el de dentro del tbs tienen que ser el
    // mismo, o es un cert mal formado / manipulado.
    if alg != child.tbs_certificate.signature.oid {
        return false;
    }
    let Ok(tbs_der) = child.tbs_certificate.to_der() else {
        return false;
    };
    let Some(signature) = child.signature.as_bytes() else {
        return false; // firma no alineada a byte: no S/MIME válido.
    };
    let Ok(spki_der) = issuer.tbs_certificate.subject_public_key_info.to_der() else {
        return false;
    };
    verify_der_signature(&spki_der, &tbs_der, alg, signature)
}

/// Verifica una firma DER (`signature`) sobre `tbs_der` con la clave pública del emisor
/// (`spki_der`, un `SubjectPublicKeyInfo` en DER) según el OID de algoritmo `alg`. Es el
/// **único** punto de verificación criptográfica del motor: lo comparten la firma de un
/// certificado ([`verify_cert_signature`]) y la de una CRL (módulo [`super::revocation`],
/// vasak-accounts#193), para que haya un solo dispatch auditado por OID. Rechaza algoritmos
/// débiles o no soportados (SHA-1, MD5, RSASSA-PSS, ECDSA P-384/512) devolviendo `false`
/// —nunca cae a SHA-256 por omisión—. El llamador es responsable de exigir que el OID de
/// afuera coincida con el de adentro de la estructura firmada (consistencia), antes de llamar.
pub(super) fn verify_der_signature(
    spki_der: &[u8],
    tbs_der: &[u8],
    alg: ObjectIdentifier,
    signature: &[u8],
) -> bool {
    match alg {
        SHA_256_WITH_RSA_ENCRYPTION => rsa_pkcs1_verify::<Sha256>(spki_der, tbs_der, signature),
        SHA_384_WITH_RSA_ENCRYPTION => rsa_pkcs1_verify::<Sha384>(spki_der, tbs_der, signature),
        SHA_512_WITH_RSA_ENCRYPTION => rsa_pkcs1_verify::<Sha512>(spki_der, tbs_der, signature),
        ECDSA_WITH_SHA_256 => ecdsa_p256_verify(spki_der, tbs_der, signature),
        // SHA-1, MD5, RSASSA-PSS, ECDSA P-384/512 y demás: no soportados → no confiable.
        _ => false,
    }
}

fn rsa_public_key(spki_der: &[u8]) -> Option<rsa::RsaPublicKey> {
    use rsa::pkcs8::DecodePublicKey;
    rsa::RsaPublicKey::from_public_key_der(spki_der).ok()
}

fn rsa_pkcs1_verify<D>(spki_der: &[u8], message: &[u8], signature: &[u8]) -> bool
where
    D: sha2::Digest + const_oid::AssociatedOid,
{
    use rsa::pkcs1v15::{Signature, VerifyingKey};
    let Some(key) = rsa_public_key(spki_der) else {
        return false;
    };
    if key.n().bits() < RSA_MIN_BITS {
        return false;
    }
    let Ok(sig) = Signature::try_from(signature) else {
        return false;
    };
    VerifyingKey::<D>::new(key).verify(message, &sig).is_ok()
}

fn ecdsa_p256_verify(spki_der: &[u8], message: &[u8], signature: &[u8]) -> bool {
    use p256::ecdsa::{DerSignature, VerifyingKey};
    use p256::pkcs8::DecodePublicKey;
    let Ok(key) = VerifyingKey::from_public_key_der(spki_der) else {
        return false;
    };
    let Ok(sig) = DerSignature::try_from(signature) else {
        return false;
    };
    key.verify(message, &sig).is_ok()
}

/// Lee una extensión tipada por su OID distinguiendo **ausente** de **presente pero
/// ilegible**: `Ok(None)` si falta, `Ok(Some(v))` si está y decodifica, `Err(())` si
/// está presente pero su valor no decodifica. Una extensión reconocida por OID cuyo
/// valor es ilegible es, a los fines de la confianza, una que **no se entiende**: el
/// llamador la trata como fallo cerrado, nunca como ausente (RFC 5280 §4.2 y el
/// contrato de este módulo: toda crítica no entendida hace fallar cerrado).
fn read_extension<T>(cert: &Certificate, oid: ObjectIdentifier) -> Result<Option<T>, ()>
where
    T: for<'a> der::Decode<'a>,
{
    match find_extension(cert, oid) {
        None => Ok(None),
        Some(ext) => match T::from_der(ext.extn_value.as_bytes()) {
            Ok(value) => Ok(Some(value)),
            Err(_) => Err(()),
        },
    }
}

/// RFC 5280 §4.2: «A certificate MUST NOT include more than one instance of a
/// particular extension». Un OID de extensión repetido es un cert malformado y se
/// rechaza antes de evaluar nada más: si no, el `find_extension` de primer-match
/// podría pasar por alto un segundo valor hostil (p. ej. una segunda `keyUsage`).
fn no_duplicate_extensions(cert: &Certificate) -> bool {
    let Some(extensions) = &cert.tbs_certificate.extensions else {
        return true;
    };
    // El emisor controla la cantidad de extensiones y un cert hostil puede traer
    // decenas de miles dentro del límite de 1 MiB del mensaje. Un barrido O(n²) las
    // convertiría en un freno de la sincronización, así que ordenamos los OID y
    // buscamos adyacentes iguales: O(n log n), con una sola asignación acotada.
    let mut oids: Vec<ObjectIdentifier> = extensions.iter().map(|ext| ext.extn_id).collect();
    oids.sort_unstable();
    oids.windows(2).all(|pair| pair[0] != pair[1])
}

fn find_extension(cert: &Certificate, oid: ObjectIdentifier) -> Option<&Extension> {
    cert.tbs_certificate
        .extensions
        .as_ref()?
        .iter()
        .find(|ext| ext.extn_id == oid)
}

/// ¿Este cert ya está en la cadena? Corta ciclos (pares que se emiten mutuamente, o
/// un cert que es su propio emisor por nombre) comparando por DER completo.
fn already_in_chain(chain: &[&Certificate], cert: &Certificate) -> bool {
    let Ok(der) = cert.to_der() else {
        return true; // ilegible: tratarlo como visto, para no colgarse.
    };
    chain
        .iter()
        .any(|c| c.to_der().map(|d| d == der).unwrap_or(false))
}

/// Pruebas del endurecimiento de extensiones (hallazgos de revisión del PR de la
/// validación X.509): viven acá porque ejercitan predicados privados. Pasan por el
/// punto de entrada estable (`leaf_is_acceptable` / `ca_is_acceptable`), que no mira
/// la firma, así que se puede mutar el cert sin volver a firmarlo.
#[cfg(test)]
mod fix_tests {
    use super::super::test_support::PASSWORD;
    use super::*;
    use crate::store::smime_key::parse_pkcs12;
    use const_oid::db::rfc5280::{
        ID_CE_AUTHORITY_KEY_IDENTIFIER, ID_CE_BASIC_CONSTRAINTS, ID_CE_KEY_USAGE,
        ID_CE_SUBJECT_ALT_NAME, ID_CE_SUBJECT_KEY_IDENTIFIER,
    };
    use der::asn1::OctetString;

    /// Dentro de la vigencia de los certs de prueba (2026-12-21 00:00 UTC).
    const NOW: u64 = 1_797_811_200;
    const LEAF_P12: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/smime/trust/hoja-cadena.p12"
    ));
    const INTERMEDIATE: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/smime/trust/ca-intermedio.der"
    ));

    /// Basura que no decodifica como `KeyUsage` (no es un BIT STRING).
    const GARBAGE: &[u8] = &[0xFF, 0x00, 0xAB, 0xCD];

    fn good_leaf() -> Certificate {
        let identity = parse_pkcs12(LEAF_P12, PASSWORD).expect("el .p12 de prueba parsea");
        Certificate::from_der(&identity.certs[0]).expect("cert X.509")
    }

    fn good_ca() -> Certificate {
        Certificate::from_der(INTERMEDIATE).expect("cert X.509")
    }

    fn extensions_mut(cert: &mut Certificate) -> &mut Vec<Extension> {
        cert.tbs_certificate
            .extensions
            .as_mut()
            .expect("el cert de prueba trae extensiones")
    }

    /// Reemplaza el valor de `keyUsage` por basura crítica (o la agrega si no había).
    fn with_unreadable_critical_key_usage(mut cert: Certificate) -> Certificate {
        let garbage = OctetString::new(GARBAGE).unwrap();
        let exts = extensions_mut(&mut cert);
        match exts.iter_mut().find(|e| e.extn_id == ID_CE_KEY_USAGE) {
            Some(ext) => {
                ext.critical = true;
                ext.extn_value = garbage;
            }
            None => exts.push(Extension {
                extn_id: ID_CE_KEY_USAGE,
                critical: true,
                extn_value: garbage,
            }),
        }
        cert
    }

    /// Repite una extensión ya presente (la primera que haya), dejando dos con el mismo OID.
    fn with_duplicated_extension(mut cert: Certificate) -> Certificate {
        let exts = extensions_mut(&mut cert);
        let copy = exts[0].clone();
        exts.push(copy);
        cert
    }

    /// Un key-id de 20 bytes (el largo de un SHA-1), el contenido típico de AKI/SKI.
    const KEY_ID: [u8; 20] = [0xA5; 20];

    /// `SubjectKeyIdentifier ::= OCTET STRING`, DER bien formado (`04 14 <20 bytes>`).
    fn well_formed_ski() -> OctetString {
        let mut der = vec![0x04, 0x14];
        der.extend_from_slice(&KEY_ID);
        OctetString::new(der).unwrap()
    }

    /// `AuthorityKeyIdentifier ::= SEQUENCE { keyIdentifier [0] ... }`, DER bien formado.
    fn well_formed_aki() -> OctetString {
        let mut der = vec![0x30, 0x16, 0x80, 0x14];
        der.extend_from_slice(&KEY_ID);
        OctetString::new(der).unwrap()
    }

    /// Deja una única extensión `oid` con valor bien formado y la criticidad dada
    /// (quita antes la que ya hubiera, para no disparar el rechazo por OID duplicado:
    /// la prueba debe aislar la criticidad, no otra causa).
    fn with_key_identifier(
        mut cert: Certificate,
        oid: ObjectIdentifier,
        value: OctetString,
        critical: bool,
    ) -> Certificate {
        let exts = extensions_mut(&mut cert);
        exts.retain(|e| e.extn_id != oid);
        exts.push(Extension {
            extn_id: oid,
            critical,
            extn_value: value,
        });
        cert
    }

    #[test]
    fn una_ski_critica_bien_formada_en_la_hoja_se_rechaza() {
        // El motor no procesa SKI (encadena por Name): una crítica no se puede honrar (RFC 5280 §4.2).
        let leaf = with_key_identifier(
            good_leaf(),
            ID_CE_SUBJECT_KEY_IDENTIFIER,
            well_formed_ski(),
            true,
        );
        assert!(!leaf_is_acceptable(&leaf, NOW));
    }

    #[test]
    fn una_ski_critica_bien_formada_en_la_ca_se_rechaza() {
        let ca = with_key_identifier(
            good_ca(),
            ID_CE_SUBJECT_KEY_IDENTIFIER,
            well_formed_ski(),
            true,
        );
        assert!(!ca_is_acceptable(&ca, NOW, 0));
    }

    #[test]
    fn una_aki_critica_bien_formada_en_la_hoja_se_rechaza() {
        let leaf = with_key_identifier(
            good_leaf(),
            ID_CE_AUTHORITY_KEY_IDENTIFIER,
            well_formed_aki(),
            true,
        );
        assert!(!leaf_is_acceptable(&leaf, NOW));
    }

    #[test]
    fn una_aki_critica_bien_formada_en_la_ca_se_rechaza() {
        let ca = with_key_identifier(
            good_ca(),
            ID_CE_AUTHORITY_KEY_IDENTIFIER,
            well_formed_aki(),
            true,
        );
        assert!(!ca_is_acceptable(&ca, NOW, 0));
    }

    #[test]
    fn una_ski_y_una_aki_non_critical_bien_formadas_siguen_aceptadas() {
        // Control: el fix sólo cierra la variante crítica; las non-critical no cambian.
        let leaf = with_key_identifier(
            good_leaf(),
            ID_CE_SUBJECT_KEY_IDENTIFIER,
            well_formed_ski(),
            false,
        );
        let leaf = with_key_identifier(
            leaf,
            ID_CE_AUTHORITY_KEY_IDENTIFIER,
            well_formed_aki(),
            false,
        );
        assert!(leaf_is_acceptable(&leaf, NOW));
        let ca = with_key_identifier(
            good_ca(),
            ID_CE_SUBJECT_KEY_IDENTIFIER,
            well_formed_ski(),
            false,
        );
        assert!(ca_is_acceptable(&ca, NOW, 0));
    }

    #[test]
    fn la_hoja_buena_es_aceptable_control_positivo() {
        assert!(leaf_is_acceptable(&good_leaf(), NOW));
    }

    #[test]
    fn la_ca_buena_es_aceptable_control_positivo() {
        assert!(ca_is_acceptable(&good_ca(), NOW, 0));
    }

    #[test]
    fn una_key_usage_critica_ilegible_en_la_hoja_no_se_perdona_como_ausente() {
        // Antes: presente-ilegible colapsaba con ausente y `None => true` la perdonaba.
        let leaf = with_unreadable_critical_key_usage(good_leaf());
        assert!(!leaf_is_acceptable(&leaf, NOW));
    }

    #[test]
    fn una_key_usage_critica_ilegible_en_la_ca_no_se_perdona_como_ausente() {
        let ca = with_unreadable_critical_key_usage(good_ca());
        assert!(!ca_is_acceptable(&ca, NOW, 0));
    }

    #[test]
    fn un_oid_de_extension_duplicado_en_la_hoja_se_rechaza() {
        // RFC 5280 §4.2: antes pasaba porque `find_extension` toma sólo la primera.
        let leaf = with_duplicated_extension(good_leaf());
        assert!(!leaf_is_acceptable(&leaf, NOW));
    }

    #[test]
    fn un_oid_de_extension_duplicado_en_la_ca_se_rechaza() {
        let ca = with_duplicated_extension(good_ca());
        assert!(!ca_is_acceptable(&ca, NOW, 0));
    }

    /// `BasicConstraints ::= SEQUENCE {}` (cA = FALSE por omisión), DER bien formado.
    fn well_formed_basic_constraints() -> OctetString {
        OctetString::new(vec![0x30, 0x00]).unwrap()
    }

    /// `SubjectAltName ::= SEQUENCE OF GeneralName` vacío, DER bien formado.
    fn well_formed_subject_alt_name() -> OctetString {
        OctetString::new(vec![0x30, 0x00]).unwrap()
    }

    #[test]
    fn una_basic_constraints_critica_ilegible_en_la_hoja_se_rechaza() {
        // El predicado de la hoja no lee basicConstraints: antes bastaba con que el OID
        // estuviera en la lista de entendidas y la crítica ilegible se colaba.
        let leaf = with_key_identifier(
            good_leaf(),
            ID_CE_BASIC_CONSTRAINTS,
            OctetString::new(GARBAGE).unwrap(),
            true,
        );
        assert!(!leaf_is_acceptable(&leaf, NOW));
    }

    #[test]
    fn una_subject_alt_name_critica_ilegible_en_la_ca_se_rechaza() {
        // El predicado de la CA no lee subjectAltName: mismo hueco que arriba.
        let ca = with_key_identifier(
            good_ca(),
            ID_CE_SUBJECT_ALT_NAME,
            OctetString::new(GARBAGE).unwrap(),
            true,
        );
        assert!(!ca_is_acceptable(&ca, NOW, 0));
    }

    #[test]
    fn una_basic_constraints_critica_bien_formada_en_la_hoja_sigue_aceptada() {
        // Control: se rechaza por ilegible, no por crítica-presente.
        let leaf = with_key_identifier(
            good_leaf(),
            ID_CE_BASIC_CONSTRAINTS,
            well_formed_basic_constraints(),
            true,
        );
        assert!(leaf_is_acceptable(&leaf, NOW));
    }

    #[test]
    fn una_subject_alt_name_critica_bien_formada_en_la_ca_sigue_aceptada() {
        let ca = with_key_identifier(
            good_ca(),
            ID_CE_SUBJECT_ALT_NAME,
            well_formed_subject_alt_name(),
            true,
        );
        assert!(ca_is_acceptable(&ca, NOW, 0));
    }

    /// Cantidad de extensiones de las pruebas de escala: más de lo que un cert real
    /// trae, pero chica frente a lo que cabe en el límite de 1 MiB del mensaje.
    const MANY_EXTENSIONS: u64 = 8_000;

    /// Deja la hoja con `MANY_EXTENSIONS` extensiones de OID distinto (arco
    /// 1.3.6.1.4.1.<i>); el valor es irrelevante para la detección de duplicados.
    fn with_many_distinct_extensions(mut cert: Certificate) -> Certificate {
        let exts = extensions_mut(&mut cert);
        exts.clear();
        for i in 0..MANY_EXTENSIONS {
            exts.push(Extension {
                extn_id: ObjectIdentifier::new(&format!("1.3.6.1.4.1.{i}")).unwrap(),
                critical: false,
                extn_value: OctetString::new(GARBAGE).unwrap(),
            });
        }
        cert
    }

    #[test]
    fn miles_de_extensiones_de_oid_distinto_no_cuentan_como_duplicadas() {
        // Regresión de escala: el camino de muchas extensiones debe seguir aceptando únicos.
        let cert = with_many_distinct_extensions(good_leaf());
        assert_eq!(
            cert.tbs_certificate.extensions.as_ref().unwrap().len(),
            MANY_EXTENSIONS as usize
        );
        assert!(no_duplicate_extensions(&cert));
    }

    #[test]
    fn un_duplicado_se_detecta_entre_miles_de_extensiones_sin_importar_su_posicion() {
        for position in [
            0,
            MANY_EXTENSIONS as usize / 2,
            MANY_EXTENSIONS as usize - 1,
        ] {
            let mut cert = with_many_distinct_extensions(good_leaf());
            let exts = extensions_mut(&mut cert);
            let copy = exts[position].clone();
            // Al final y en el medio: el orden de aparición no puede esconder el repetido.
            exts.push(copy.clone());
            exts.insert(MANY_EXTENSIONS as usize / 3, copy);
            assert!(
                !no_duplicate_extensions(&cert),
                "no detectó el duplicado de la posición {position}"
            );
        }
    }

    /// `NameConstraints` bien formada: `permittedSubtrees` con un `rfc822Name` `example.com`.
    /// `30 11 A0 0F 30 0D 81 0B "example.com"`.
    fn well_formed_name_constraints_der() -> Vec<u8> {
        let mut der = vec![0x30, 0x11, 0xA0, 0x0F, 0x30, 0x0D, 0x81, 0x0B];
        der.extend_from_slice(b"example.com");
        der
    }

    #[test]
    fn unas_name_constraints_bien_formadas_se_procesan_y_conservan_su_subtree() {
        // Control positivo: el endurecimiento no puede romper el caso legítimo.
        let set = name_constraints_from_value(&well_formed_name_constraints_der())
            .expect("una NC con un permitted rfc822 es procesable");
        assert_eq!(set.permitted.len(), 1);
        assert!(set.excluded.is_empty());
    }

    #[test]
    fn unas_name_constraints_con_permitted_subtrees_vacio_no_son_procesables() {
        // `30 02 A0 00`: [0] presente pero sin ningún GeneralSubtree (SIZE 1..MAX).
        assert!(name_constraints_from_value(&[0x30, 0x02, 0xA0, 0x00]).is_err());
    }

    #[test]
    fn unas_name_constraints_con_excluded_subtrees_vacio_no_son_procesables() {
        // `30 02 A1 00`: [1] presente pero vacío.
        assert!(name_constraints_from_value(&[0x30, 0x02, 0xA1, 0x00]).is_err());
    }

    #[test]
    fn unas_name_constraints_con_los_dos_campos_ausentes_no_son_procesables() {
        // `30 00`: RFC 5280 §4.2.1.10 prohíbe la secuencia vacía.
        assert!(name_constraints_from_value(&[0x30, 0x00]).is_err());
    }

    #[test]
    fn un_subtree_vacio_en_un_lado_invalida_las_name_constraints_aunque_el_otro_lado_sea_valido() {
        // permitted válido + excluded vacío: `30 13 A0 0F <subtree> A1 00`.
        let mut der = vec![0x30, 0x13, 0xA0, 0x0F, 0x30, 0x0D, 0x81, 0x0B];
        der.extend_from_slice(b"example.com");
        der.extend_from_slice(&[0xA1, 0x00]);
        assert!(name_constraints_from_value(&der).is_err());
    }

    // ── Hallazgos de la revisión del PR #202 (matcher de Name Constraints) ──

    /// Longitud DER (corta o larga) de `len` bytes.
    fn der_len(len: usize) -> Vec<u8> {
        if len < 0x80 {
            vec![len as u8]
        } else if len <= 0xFF {
            vec![0x81, len as u8]
        } else {
            vec![0x82, (len >> 8) as u8, len as u8]
        }
    }

    /// Envuelve `content` en un TLV de la etiqueta dada.
    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        out.extend(der_len(content.len()));
        out.extend_from_slice(content);
        out
    }

    /// `GeneralSubtree { base: <tag> text }` con `minimum` por omisión.
    fn subtree(tag: u8, text: &str) -> Vec<u8> {
        tlv(0x30, &tlv(tag, text.as_bytes()))
    }

    /// `NameConstraints` con los subtrees dados en `permitted` ([0]) y/o `excluded` ([1]).
    fn name_constraints_der(permitted: &[Vec<u8>], excluded: &[Vec<u8>]) -> Vec<u8> {
        let mut body = Vec::new();
        if !permitted.is_empty() {
            body.extend(tlv(0xA0, &permitted.concat()));
        }
        if !excluded.is_empty() {
            body.extend(tlv(0xA1, &excluded.concat()));
        }
        tlv(0x30, &body)
    }

    #[test]
    fn un_correo_con_la_parte_local_entre_comillas_y_arroba_adentro_es_malformado() {
        // `"a@b"@vasak.test` es un mailbox válido que no soportamos: nunca debe leerse
        // partido por la `@` de adentro (con lo que evadiría un excluido).
        assert!(matches!(
            parse_mailbox("\"a@b\"@vasak.test"),
            Mailbox::Malformed
        ));
    }

    #[test]
    fn un_correo_con_espacio_final_o_inicial_es_malformado() {
        assert!(matches!(
            parse_mailbox("confiable@vasak.test "),
            Mailbox::Malformed
        ));
        assert!(matches!(
            parse_mailbox(" confiable@vasak.test"),
            Mailbox::Malformed
        ));
    }

    #[test]
    fn un_correo_bien_formado_se_parsea_con_la_parte_local_intacta_y_el_host_en_minusculas() {
        // Control positivo de las dos pruebas de arriba.
        match parse_mailbox("Admin@Vasak.TEST") {
            Mailbox::Parsed { local, host_lower } => {
                assert_eq!(local, "Admin");
                assert_eq!(host_lower, "vasak.test");
            }
            Mailbox::Malformed => panic!("un mailbox simple tiene que parsear"),
        }
    }

    #[test]
    fn una_base_de_subtree_rfc822_que_es_solo_un_punto_no_es_procesable() {
        // Antes se guardaba la base basura `"."` y la exclusión no casaba con nada.
        let der = name_constraints_der(&[], &[subtree(0x81, ".")]);
        assert!(name_constraints_from_value(&der).is_err());
    }

    #[test]
    fn una_base_de_subtree_rfc822_valida_si_es_procesable_control_positivo() {
        let der = name_constraints_der(&[], &[subtree(0x81, "vasak.test")]);
        let set = name_constraints_from_value(&der).expect("una base válida se procesa");
        assert_eq!(set.excluded.len(), 1);
    }

    /// El tope de subtrees (`MAX_SUBTREES`) fijado como literal para que la prueba no
    /// dependa de la constante: 128.
    const SUBTREE_CAP: usize = 128;

    #[test]
    fn mas_subtrees_que_el_tope_no_son_procesables() {
        let many: Vec<Vec<u8>> = (0..=SUBTREE_CAP)
            .map(|i| subtree(0x82, &format!("h{i}.vasak.test")))
            .collect();
        assert_eq!(many.len(), SUBTREE_CAP + 1);
        assert!(name_constraints_from_value(&name_constraints_der(&many, &[])).is_err());
        assert!(name_constraints_from_value(&name_constraints_der(&[], &many)).is_err());
    }

    #[test]
    fn justo_el_tope_de_subtrees_si_es_procesable_control_positivo() {
        let at_cap: Vec<Vec<u8>> = (0..SUBTREE_CAP)
            .map(|i| subtree(0x82, &format!("h{i}.vasak.test")))
            .collect();
        let set = name_constraints_from_value(&name_constraints_der(&at_cap, &[]))
            .expect("el tope exacto se admite");
        assert_eq!(set.permitted.len(), SUBTREE_CAP);
    }

    #[test]
    fn un_correo_con_doble_punto_final_en_el_host_es_malformado() {
        // Antes se quitaba un solo punto y el host `vasak.test.` no casaba un excluido.
        assert!(matches!(
            parse_mailbox("confiable@vasak.test.."),
            Mailbox::Malformed
        ));
    }

    #[test]
    fn un_correo_con_un_solo_punto_final_en_el_host_sigue_siendo_valido() {
        // Control: el FQDN con un punto final se normaliza, no se rechaza.
        match parse_mailbox("confiable@vasak.test.") {
            Mailbox::Parsed { host_lower, .. } => assert_eq!(host_lower, "vasak.test"),
            Mailbox::Malformed => panic!("un único punto final es un FQDN válido"),
        }
    }

    #[test]
    fn un_dns_con_doble_punto_final_es_malformado_y_con_uno_se_normaliza() {
        assert!(matches!(
            parse_dns_name("host.vasak.test.."),
            DnsName::Malformed
        ));
        match parse_dns_name("Host.Vasak.Test.") {
            DnsName::Valid(name) => assert_eq!(name, "host.vasak.test"),
            DnsName::Malformed => panic!("un único punto final es un FQDN válido"),
        }
    }

    #[test]
    fn una_parte_local_con_espacio_en_un_correo_del_cert_es_malformada() {
        // Antes sólo se miraba el espacio en los bordes del correo entero.
        assert!(matches!(
            parse_mailbox("a b@vasak.test"),
            Mailbox::Malformed
        ));
    }

    #[test]
    fn una_parte_local_dot_atom_normal_sigue_valida() {
        match parse_mailbox("john.doe+tag@vasak.test") {
            Mailbox::Parsed { local, .. } => assert_eq!(local, "john.doe+tag"),
            Mailbox::Malformed => panic!("una parte local dot-atom tiene que parsear"),
        }
    }

    #[test]
    fn una_base_rfc822_con_parte_local_con_espacio_no_es_procesable() {
        assert!(parse_rfc822_constraint("foo bar@vasak.test").is_none());
    }

    #[test]
    fn una_base_rfc822_con_parte_local_dot_atom_si_es_procesable_control_positivo() {
        assert!(parse_rfc822_constraint("foo.bar@vasak.test").is_some());
    }

    #[test]
    fn una_etiqueta_de_host_con_guion_al_borde_no_es_plausible() {
        assert!(!is_plausible_hostname("-host.example"));
        assert!(!is_plausible_hostname("host-.example"));
    }

    #[test]
    fn un_host_con_guion_interno_o_punycode_sigue_plausible() {
        assert!(is_plausible_hostname("xn--80ak6aa92e.com"));
        assert!(is_plausible_hostname("a-b.example"));
    }

    #[test]
    fn un_host_con_etiqueta_o_nombre_demasiado_largos_no_es_plausible() {
        // RFC 1034/1123: etiqueta de hasta 63 octetos, nombre de hasta 253.
        assert!(!is_plausible_hostname(&format!(
            "{}.vasak.test",
            "a".repeat(64)
        )));
        // Cuatro etiquetas de 63 más `.vasak.test`: 4*63 + 3 puntos + 11 = 266 > 253.
        let label = "a".repeat(63);
        let long = format!("{label}.{label}.{label}.{label}.vasak.test");
        assert!(long.len() > 253);
        assert!(!is_plausible_hostname(&long));
    }

    #[test]
    fn un_host_con_etiqueta_de_63_y_nombre_corto_sigue_plausible() {
        assert!(is_plausible_hostname(&format!(
            "{}.vasak.test",
            "a".repeat(63)
        )));
    }

    #[test]
    fn un_dns_con_etiqueta_de_64_caracteres_es_malformado() {
        assert!(matches!(
            parse_dns_name(&format!("{}.vasak.test", "a".repeat(64))),
            DnsName::Malformed
        ));
    }

    // ── Residuos de Name Constraints (vasak-accounts#203) ──

    /// Las cinco ramas reducidas deben ser idénticas con y sin un único punto final.
    #[test]
    fn una_base_rfc822_con_punto_final_se_reduce_igual_que_sin_el() {
        let con = parse_rfc822_constraint("vasak.test.");
        assert!(matches!(&con, Some(NameConstraint::Rfc822Host(h)) if h == "vasak.test"));
        let con = parse_rfc822_constraint(".Vasak.Test.");
        assert!(matches!(&con, Some(NameConstraint::Rfc822Domain(d)) if d == "vasak.test"));
        let con = parse_rfc822_constraint("user@Vasak.Test.");
        assert!(matches!(&con,
            Some(NameConstraint::Rfc822Mailbox { local, host_lower })
                if local == "user" && host_lower == "vasak.test"));
    }

    #[test]
    fn una_base_dns_con_punto_final_se_reduce_igual_que_sin_el() {
        let con = parse_dns_constraint("vasak.test.");
        assert!(matches!(&con, Some(NameConstraint::Dns(h)) if h == "vasak.test"));
        let con = parse_dns_constraint(".vasak.test.");
        assert!(matches!(&con, Some(NameConstraint::DnsDomain(d)) if d == "vasak.test"));
    }

    #[test]
    fn la_parte_local_de_una_base_mailbox_no_se_normaliza() {
        // Un punto final en la parte local sigue siendo inválido (dot-atom).
        assert!(parse_rfc822_constraint("user.@vasak.test").is_none());
        assert!(parse_rfc822_constraint("user.@vasak.test.").is_none());
    }

    #[test]
    fn una_base_con_doble_punto_final_o_vacia_tras_el_strip_falla_cerrado() {
        for base in [
            "vasak.test..",
            ".vasak.test..",
            "user@vasak.test..",
            ".",
            "..",
        ] {
            assert!(parse_rfc822_constraint(base).is_none(), "rfc822 {base:?}");
        }
        for base in ["vasak.test..", ".vasak.test..", ".", "..", ""] {
            assert!(parse_dns_constraint(base).is_none(), "dns {base:?}");
        }
        // Host vacío tras quitar el punto final.
        assert!(parse_rfc822_constraint("user@.").is_none());
    }

    #[test]
    fn un_excluido_con_punto_final_se_construye_y_conserva_su_exclusion() {
        let der = name_constraints_der(
            &[],
            &[subtree(0x81, "evil.test."), subtree(0x82, ".evil.test.")],
        );
        let set = name_constraints_from_value(&der).expect("bases con un punto final procesan");
        assert!(matches!(&set.excluded[0], NameConstraint::Rfc822Host(h) if h == "evil.test"));
        assert!(matches!(&set.excluded[1], NameConstraint::DnsDomain(d) if d == "evil.test"));
    }

    #[test]
    fn una_base_con_doble_punto_final_en_un_subtree_hace_fallar_las_name_constraints() {
        let der = name_constraints_der(&[subtree(0x81, "vasak.test..")], &[]);
        assert!(name_constraints_from_value(&der).is_err());
        let der = name_constraints_der(&[], &[subtree(0x82, "vasak.test..")]);
        assert!(name_constraints_from_value(&der).is_err());
    }

    #[test]
    fn un_subtree_directoryname_hace_fallar_las_name_constraints_enteras() {
        // `directoryName` ([4], Name) con un RDN C=XX, como base de un GeneralSubtree.
        // Name = SEQUENCE { SET { SEQUENCE { OID 2.5.4.6, PrintableString "XX" } } }
        let rdn = tlv(
            0x31,
            &tlv(
                0x30,
                &[tlv(0x06, &[0x55, 0x04, 0x06]), tlv(0x13, b"XX")].concat(),
            ),
        );
        let dir_name = tlv(0xA4, &tlv(0x30, &rdn));
        let dir_subtree = tlv(0x30, &dir_name);
        // Solo excluido, solo permitido, y junto a un subtree rfc822 perfectamente válido:
        // all-or-nothing, nunca se salta en silencio.
        let valid = subtree(0x81, "vasak.test");
        assert!(
            name_constraints_from_value(&name_constraints_der(&[], &[dir_subtree.clone()]))
                .is_err()
        );
        assert!(
            name_constraints_from_value(&name_constraints_der(&[dir_subtree.clone()], &[]))
                .is_err()
        );
        assert!(name_constraints_from_value(&name_constraints_der(
            &[valid.clone()],
            &[dir_subtree.clone()]
        ))
        .is_err());
        assert!(
            name_constraints_from_value(&name_constraints_der(&[dir_subtree], &[valid])).is_err()
        );
    }
}
