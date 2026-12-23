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
//! **Qué NO cubre esta etapa, a propósito y documentado:** revocación (OCSP/CRL) —
//! `valid` no promete «no revocado»— y Name Constraints (una `nameConstraints`
//! marcada crítica cae por «extensión crítica no entendida», nunca pasa). Firmas de
//! certificado soportadas: RSA PKCS#1 v1.5 con SHA-256/384/512 y ECDSA P-256 con
//! SHA-256; cualquier otra (SHA-1, MD5, RSASSA-PSS, ECDSA P-384/512) cae a «no
//! confiable», nunca a «válido». Follow-up: revocación y más algoritmos.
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
    ID_CE_SUBJECT_ALT_NAME, ID_KP_EMAIL_PROTECTION,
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
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAltName};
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
    // Fail-safe: sin anclas configuradas, nunca «válido». Es el caso por omisión.
    if anchors.is_empty() {
        return false;
    }
    // La hoja tiene que ser una entidad final aceptable para correo (EKU
    // emailProtection, keyUsage, vigencia, clave sólida, sin críticas desconocidas).
    if !leaf_is_acceptable(leaf, now_unix) {
        return false;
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
    let embedded_subjects: Vec<Option<Vec<u8>>> = embedded
        .iter()
        .map(|c| c.tbs_certificate.subject.to_der().ok())
        .collect();
    find_trust_path(
        &mut chain,
        0,
        embedded,
        &embedded_subjects,
        anchors,
        now_unix,
        0,
        &mut budget,
    )
}

/// Búsqueda con backtracking de un camino de confianza desde el tope de `chain` hasta un
/// ancla. Prueba **todos** los emisores con el `subject` que casa el `issuer` del
/// eslabón —no sólo el primero—, de modo que un primer candidato que no cierra (un ancla
/// vencida junto a su renovada con la misma clave, o intermedios cross-signed) no descarte
/// un camino válido por los otros (#196). `intermediates_below` es la cantidad de
/// intermedios **no** self-issued ya colocados debajo del eslabón actual, la cuenta que
/// gobierna el `pathLenConstraint` (RFC 5280 §4.2.1.9, #195). `depth` acota el largo de la
/// cadena y `budget` el total de verificaciones de firma: agotar cualquiera de los dos
/// corta en «no confiable» (fail-safe, nunca un «válido» de más).
fn find_trust_path<'a>(
    chain: &mut Vec<&'a Certificate>,
    intermediates_below: usize,
    embedded: &'a [Certificate],
    embedded_subjects: &[Option<Vec<u8>>],
    anchors: &[TrustAnchor],
    now_unix: u64,
    depth: usize,
    budget: &mut usize,
) -> bool {
    if depth > MAX_CHAIN_DEPTH {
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
        {
            return true;
        }
    }

    // Si ningún ancla cerró, subir por un intermedio embebido y recurrir. Se prueban TODOS
    // los emisores embebidos que casan nombre+firma y son CA aceptable: si el primero no
    // lleva a un ancla, el backtracking reintenta con los demás (#196). El corte de ciclos
    // (`already_in_chain`) evita volver sobre un cert ya usado en este camino.
    for (parent, parent_subject) in embedded.iter().zip(embedded_subjects) {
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
        // RFC 5280 §4.2.1.9: un intermedio self-issued (subject == issuer) no consume cupo
        // de `pathLen` de los emisores que tiene encima; sí cuenta para `depth`, que acota
        // el largo real de la cadena.
        let next_below = if is_self_issued(parent) {
            intermediates_below
        } else {
            intermediates_below + 1
        };
        chain.push(parent);
        let closed = find_trust_path(
            chain,
            next_below,
            embedded,
            embedded_subjects,
            anchors,
            now_unix,
            depth + 1,
            budget,
        );
        chain.pop();
        if closed {
            return true;
        }
    }

    // Ni un ancla ni un intermedio llevaron a un camino de confianza.
    false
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

/// Chequeos de la hoja como **entidad final** de correo.
fn leaf_is_acceptable(leaf: &Certificate, now_unix: u64) -> bool {
    no_duplicate_extensions(leaf)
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
/// decodifica a su tipo? Los cuatro tipos que esta etapa procesa son `basicConstraints`,
/// `keyUsage`, `extendedKeyUsage` y `subjectAltName`. Cualquier otro OID crítico
/// —`nameConstraints`, `policyConstraints`, `authorityKeyIdentifier`/`subjectKeyIdentifier`
/// (que el motor no procesa: encadena por igualdad del `Name`, nunca por key-id, y que
/// RFC 5280 §4.2.1.1/§4.2.1.2 exige non-critical)—, o un valor que no decodifica, hace
/// fallar cerrado.
fn critical_extension_is_processable(ext: &Extension) -> bool {
    let value = ext.extn_value.as_bytes();
    match ext.extn_id {
        ID_CE_BASIC_CONSTRAINTS => BasicConstraints::from_der(value).is_ok(),
        ID_CE_KEY_USAGE => KeyUsage::from_der(value).is_ok(),
        ID_CE_EXT_KEY_USAGE => ExtendedKeyUsage::from_der(value).is_ok(),
        ID_CE_SUBJECT_ALT_NAME => SubjectAltName::from_der(value).is_ok(),
        _ => false,
    }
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

    match alg {
        SHA_256_WITH_RSA_ENCRYPTION => rsa_pkcs1_verify::<Sha256>(&spki_der, &tbs_der, signature),
        SHA_384_WITH_RSA_ENCRYPTION => rsa_pkcs1_verify::<Sha384>(&spki_der, &tbs_der, signature),
        SHA_512_WITH_RSA_ENCRYPTION => rsa_pkcs1_verify::<Sha512>(&spki_der, &tbs_der, signature),
        ECDSA_WITH_SHA_256 => ecdsa_p256_verify(&spki_der, &tbs_der, signature),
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
}
