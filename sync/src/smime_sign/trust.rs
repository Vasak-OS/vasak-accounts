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

use const_oid::db::rfc5280::{
    ANY_EXTENDED_KEY_USAGE, ID_CE_AUTHORITY_KEY_IDENTIFIER, ID_CE_BASIC_CONSTRAINTS,
    ID_CE_EXT_KEY_USAGE, ID_CE_KEY_USAGE, ID_CE_SUBJECT_ALT_NAME, ID_CE_SUBJECT_KEY_IDENTIFIER,
    ID_KP_EMAIL_PROTECTION,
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

/// Las extensiones **críticas** que esta etapa sabe procesar. Una extensión crítica
/// con cualquier otro OID (p. ej. `nameConstraints`, `policyConstraints`) hace fallar
/// cerrado: no se puede honrar lo que no se entiende (RFC 5280 §4.2).
const UNDERSTOOD_CRITICAL: [ObjectIdentifier; 6] = [
    ID_CE_BASIC_CONSTRAINTS,
    ID_CE_KEY_USAGE,
    ID_CE_EXT_KEY_USAGE,
    ID_CE_SUBJECT_ALT_NAME,
    ID_CE_AUTHORITY_KEY_IDENTIFIER,
    ID_CE_SUBJECT_KEY_IDENTIFIER,
];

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
pub(crate) fn is_trusted(
    leaf: &Certificate,
    embedded: &[Certificate],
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
    // Construir la cadena hoja → intermedios embebidos → ancla. `intermediates_used`
    // cuenta los intermedios ya colocados debajo del eslabón actual (para `pathLen`).
    let mut chain: Vec<&Certificate> = vec![leaf];
    let mut intermediates_used: usize = 0;

    for _ in 0..=MAX_CHAIN_DEPTH {
        let current = *chain.last().expect("la cadena arranca con la hoja");
        let issuer_der = match current.tbs_certificate.issuer.to_der() {
            Ok(der) => der,
            Err(_) => return false,
        };

        // ¿Un ancla del almacén emitió a `current`? La confianza termina SÓLO acá:
        // casa el `subject` del ancla con el `issuer` del eslabón y la firma del
        // eslabón cierra con la clave del ancla. Un cert autofirmado sólo puede
        // cerrar si ese mismo cert está en el almacén (su `issuer` == su `subject` ==
        // un ancla y su firma cierra con su propia clave); y aun así, como a todo
        // ancla se le exige `ca_is_acceptable` (CA con cA=TRUE), pinnear a mano un
        // autofirmado de **entidad final** NO lo vuelve «válido» (queda honesto). El
        // vector de la issue —un autofirmado NO anclado— nunca llega acá.
        if let Some(anchor) = anchors
            .iter()
            .find(|a| a.subject_der == issuer_der && verify_cert_signature(current, &a.cert))
        {
            // El ancla también tiene que ser una CA vigente y bien formada, y su
            // `pathLen` tiene que admitir los intermedios que quedaron debajo.
            return ca_is_acceptable(&anchor.cert, now_unix, intermediates_used);
        }

        // Si no, buscar entre los certs embebidos uno que haya emitido a `current`,
        // sin revisitar (corte de ciclos) y verificando la firma de verdad.
        let parent = embedded.iter().find(|p| {
            !already_in_chain(&chain, p)
                && subject_equals(p, &issuer_der)
                && verify_cert_signature(current, p)
        });
        match parent {
            Some(parent) => {
                if !ca_is_acceptable(parent, now_unix, intermediates_used) {
                    return false;
                }
                intermediates_used += 1;
                chain.push(parent);
            }
            // No hay cómo subir ni se llegó a un ancla: no hay camino de confianza.
            None => return false,
        }
    }
    // Se pasó el tope de profundidad sin cerrar: no confiable.
    false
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
    is_within_validity(leaf, now_unix)
        && critical_extensions_understood(leaf)
        && key_is_strong(leaf)
        && leaf_key_usage_ok(leaf)
        && leaf_has_email_protection(leaf)
}

/// Chequeos de una CA (ancla o intermedio): vigente, sin críticas desconocidas, clave
/// sólida, `cA=TRUE`, `keyCertSign` si declara `keyUsage`, EKU encadenado si trae EKU,
/// y `pathLen` que admita los `intermediates_below` que cuelgan debajo.
fn ca_is_acceptable(ca: &Certificate, now_unix: u64, intermediates_below: usize) -> bool {
    is_within_validity(ca, now_unix)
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
    let Some(bc) = decode_extension::<BasicConstraints>(ca, ID_CE_BASIC_CONSTRAINTS) else {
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

/// Si la CA declara `keyUsage`, tiene que asertar `keyCertSign`.
fn ca_key_usage_ok(ca: &Certificate) -> bool {
    match decode_extension::<KeyUsage>(ca, ID_CE_KEY_USAGE) {
        Some(ku) => ku.key_cert_sign(),
        None => true,
    }
}

/// Si la CA trae EKU, la cadena de EKU tiene que incluir `emailProtection` o
/// `anyExtendedKeyUsage` (encadenado de EKU, RFC 5280).
fn ca_eku_chaining_ok(ca: &Certificate) -> bool {
    match decode_extension::<ExtendedKeyUsage>(ca, ID_CE_EXT_KEY_USAGE) {
        Some(eku) => eku_allows_email(&eku),
        None => true,
    }
}

/// La hoja, si declara `keyUsage`, tiene que servir para firmar
/// (`digitalSignature` o `nonRepudiation`).
fn leaf_key_usage_ok(leaf: &Certificate) -> bool {
    match decode_extension::<KeyUsage>(leaf, ID_CE_KEY_USAGE) {
        Some(ku) => ku.digital_signature() || ku.non_repudiation(),
        None => true,
    }
}

/// La hoja **tiene** que traer EKU con `emailProtection` (o `anyExtendedKeyUsage`).
/// Sin EKU de correo no se afirma «válido» (S/MIME BR): un cert de TLS-server o
/// code-signing no autoriza identidad de correo.
fn leaf_has_email_protection(leaf: &Certificate) -> bool {
    match decode_extension::<ExtendedKeyUsage>(leaf, ID_CE_EXT_KEY_USAGE) {
        Some(eku) => eku_allows_email(&eku),
        None => false,
    }
}

fn eku_allows_email(eku: &ExtendedKeyUsage) -> bool {
    eku.0
        .iter()
        .any(|oid| *oid == ID_KP_EMAIL_PROTECTION || *oid == ANY_EXTENDED_KEY_USAGE)
}

/// Toda extensión marcada **crítica** tiene que ser una que esta etapa sepa procesar.
/// Una crítica desconocida (p. ej. `nameConstraints`) hace fallar cerrado.
fn critical_extensions_understood(cert: &Certificate) -> bool {
    let Some(extensions) = &cert.tbs_certificate.extensions else {
        return true;
    };
    extensions
        .iter()
        .filter(|ext| ext.critical)
        .all(|ext| UNDERSTOOD_CRITICAL.contains(&ext.extn_id))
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

/// Decodifica una extensión tipada por su OID, o `None` si falta o no decodifica.
fn decode_extension<T>(cert: &Certificate, oid: ObjectIdentifier) -> Option<T>
where
    T: for<'a> der::Decode<'a>,
{
    let ext = find_extension(cert, oid)?;
    T::from_der(ext.extn_value.as_bytes()).ok()
}

fn find_extension(cert: &Certificate, oid: ObjectIdentifier) -> Option<&Extension> {
    cert.tbs_certificate
        .extensions
        .as_ref()?
        .iter()
        .find(|ext| ext.extn_id == oid)
}

/// ¿El `subject` de `cert` (en DER) es igual a este `issuer` (en DER)? El encadenado
/// de nombres es por igualdad del DER del `Name` (RFC 5280). Diferencias de
/// codificación rompen la cadena (falla cerrado), que es lo preferible.
fn subject_equals(cert: &Certificate, issuer_der: &[u8]) -> bool {
    cert.tbs_certificate
        .subject
        .to_der()
        .map(|der| der == issuer_der)
        .unwrap_or(false)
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
