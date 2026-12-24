//! Revocación por CRL del certificado del firmante S/MIME (vasak-accounts#193).
//!
//! Última etapa de la verificación: corre **sólo después** de que la confianza X.509
//! cerró ([`super::trust`]) y de que se conoce el **emisor directo de la hoja** sacado de
//! ese mismo camino validado ([`super::trust::trusted_leaf_issuer`]). Su único poder es
//! **restar** confianza: si una CRL válidamente firmada por ese emisor, y en alcance,
//! lista el serial de la hoja, el veredicto baja de «válido» a «firmado, no verificado».
//! Nunca sube confianza, nunca marca «roto» (decisión #2). Todo lo que no sea una
//! revocación demostrada —sin CRL, caché vacía, CRL vieja sin el serial, fuera de alcance,
//! firma que no cierra, emisor no autorizado a firmar CRLs (`cRLSign`), algoritmo no
//! soportado, delta, extensión crítica que no entendemos— deja el veredicto como estaba:
//! **best-effort, no una garantía**, igual que
//! el soft-fail de CRL de un navegador.
//!
//! **Lógica pura, sin red.** Esta etapa decide a partir de bytes de CRL que ya están en
//! mano (de una caché o de un fixture de prueba): parsea, verifica la firma con el emisor,
//! chequea alcance y frescura, compara seriales. El `fetch` de red de las CRLs y su
//! escritura a caché son una frontera de I/O aparte (follow-up): mientras nada pueble la
//! caché, `crls` llega vacío y la revocación es **inerte** —no degrada ningún veredicto—,
//! que es el aterrizaje más seguro posible.
//!
//! **Modelo de atacante.** El atacante controla el mensaje, los certs embebidos y las
//! respuestas CRL. No tiene la clave del emisor legítimo, así que no puede forjar la firma
//! de una CRL. Lo que sí puede: suprimir la red, replayar una CRL vieja (acotado a su
//! ventana de frescura), servir basura/gigante (acotado por el tope de bytes) o confundir
//! seriales entre emisores (cerrado atando la CRL al emisor directo de la hoja). El
//! residuo aceptado —un atacante que corta la red hace que un cert revocado siga viéndose
//! «válido»— es tolerable sólo porque la revocación jamás sube confianza.
//!
//! **Monotonía.** Una revocación no se deshace: `Revoked` se honra desde **cualquier** CRL
//! válidamente firmada y en alcance, fresca o no. La **ausencia** del serial, en cambio,
//! sólo se cree desde una CRL fresca (`thisUpdate ≤ now < nextUpdate`) y en alcance
//! completo para entidades finales; si no, el resultado es «no sé» y no se degrada nada.

use const_oid::db::rfc5280::{
    ID_CE_AUTHORITY_KEY_IDENTIFIER, ID_CE_CRL_DISTRIBUTION_POINTS, ID_CE_DELTA_CRL_INDICATOR,
    ID_CE_ISSUING_DISTRIBUTION_POINT, ID_CE_SUBJECT_KEY_IDENTIFIER,
};
use der::asn1::ObjectIdentifier;
use der::{Decode, Encode};
use x509_cert::crl::{CertificateList, RevokedCert, TbsCertList};
use x509_cert::ext::pkix::crl::dp::IssuingDistributionPoint;
use x509_cert::ext::pkix::name::DistributionPointName;
use x509_cert::ext::pkix::{AuthorityKeyIdentifier, CrlDistributionPoints, SubjectKeyIdentifier};
use x509_cert::ext::Extension;
use x509_cert::Certificate;

use super::trust::{issuer_may_sign_crls, verify_der_signature};

/// Tope de bytes de una CRL **antes** de parsearla. Una caché corrupta o una CRL hostil
/// replayada puede venir enorme; parsear sin límite sería un freno de la sincronización.
/// Las CRLs de emisores S/MIME de persona son chicas; una CRL que lo exceda se trata como
/// «no sé» (soft, nunca «roto»): a lo sumo esa hoja se queda sin chequeo de revocación.
const MAX_CRL_BYTES: usize = 4 * 1024 * 1024;

/// Veredicto de revocación para **una** CRL frente a la hoja.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CrlVerdict {
    /// El serial de la hoja está en una CRL en alcance y válidamente firmada por el emisor.
    /// Monótono: se honra sin importar la frescura de la CRL.
    Revoked,
    /// La hoja **no** está en una CRL fresca, en alcance completo para entidades finales y
    /// firmada por el emisor: ausencia confiable.
    NotRevoked,
    /// No se puede afirmar nada (firma que no cierra, fuera de alcance, stale, delta,
    /// indirecta, parse que falla, tamaño excedido, extensión crítica no entendida…).
    Unknown,
}

/// ¿Alguna de las CRLs disponibles declara **revocada** la hoja? Es lo único que la
/// verificación consume: la revocación SÓLO resta. `NotRevoked` y `Unknown` dejan el
/// veredicto como está (se mantiene `SignedTrusted`). `crls` son los DER de las CRLs
/// cacheadas para el emisor directo de la hoja; vacío → inerte, nunca degrada.
pub(super) fn leaf_is_revoked(
    leaf: &Certificate,
    issuer: &Certificate,
    crls: &[&[u8]],
    now_unix: u64,
) -> bool {
    crls.iter()
        .any(|der| evaluate_crl(leaf, issuer, der, now_unix) == CrlVerdict::Revoked)
}

/// Decisión pura (sin red) para **una** CRL dada en DER, frente a la hoja y su emisor
/// directo. `now_unix` es el instante de evaluación en segundos epoch (inyectable, para
/// pruebas deterministas). Ver el contrato de monotonía en el encabezado del módulo.
pub(super) fn evaluate_crl(
    leaf: &Certificate,
    issuer: &Certificate,
    crl_der: &[u8],
    now_unix: u64,
) -> CrlVerdict {
    // 1) Tope de tamaño ANTES de parsear: la caché puede venir corrupta o enorme.
    if crl_der.len() > MAX_CRL_BYTES {
        return CrlVerdict::Unknown;
    }
    // 2) Parseo. Ilegible → no sé.
    let Ok(crl) = CertificateList::from_der(crl_der) else {
        return CrlVerdict::Unknown;
    };
    let tbs = &crl.tbs_cert_list;

    // 3) La CRL tiene que estar emitida y FIRMADA por el emisor directo de la hoja. Sin
    //    esto, un atacante replayaría una CRL legítima de OTRO emisor (los seriales sólo
    //    son únicos por-emisor) para degradar, o aplicaría una CRL de otro alcance.
    if !crl_signed_by_issuer(&crl, issuer) {
        return CrlVerdict::Unknown;
    }

    // 4) CRLs cuyo significado no sostenemos → no sé (ni REVOKED ni ausencia desde ellas).
    //    OJO: el `AssociatedOid` de `IssuingDistributionPoint` está mal en x509-cert 0.2.5
    //    (apunta a id-pe-subjectInfoAccess); por eso se lee por el OID correcto a mano.
    let idp = match read_ext::<IssuingDistributionPoint>(
        tbs.crl_extensions.as_deref(),
        ID_CE_ISSUING_DISTRIBUTION_POINT,
    ) {
        Ok(idp) => idp,
        // Presente pero ilegible: fallo cerrado, no sabemos su alcance.
        Err(()) => return CrlVerdict::Unknown,
    };
    if let Some(idp) = &idp {
        // Alcance por TIPO de certificado: una CRL que no cubre entidades finales no puede
        // determinar el estado de la hoja, para NINGÚN fin (Revoked incluido), RFC 5280
        // §6.3.3. Indirecta: la emisión se delega a un tercero con su propio camino de
        // validación, superficie que no sostenemos en S/MIME. Sólo-attribute-certs: no son
        // PKCs. Sólo-CA: no cubre entidades finales como la hoja. (El alcance por motivo o
        // por distributionPoint es partición, no exclusión de tipo: no corta acá, sólo la
        // ausencia, porque un serial listado identifica igual a un cert revocado auténtico.)
        if idp.indirect_crl || idp.only_contains_attribute_certs || idp.only_contains_ca_certs {
            return CrlVerdict::Unknown;
        }
    }
    // Delta CRL: sólo entendemos CRLs base completas.
    if has_ext(tbs.crl_extensions.as_deref(), ID_CE_DELTA_CRL_INDICATOR) {
        return CrlVerdict::Unknown;
    }

    // Una extensión crítica a nivel-CRL que no entendemos invalida la CRL para CUALQUIER fin,
    // el camino Revoked incluido (RFC 5280 §5.2). Corre acá, antes de mirar seriales, no sólo
    // en el camino de ausencia: una CRL cuya semántica no sostenemos no degrada.
    if !crl_critical_exts_understood(tbs.crl_extensions.as_deref()) {
        return CrlVerdict::Unknown;
    }
    // Lo mismo para una extensión crítica de ENTRADA que no entendemos, en CUALQUIER entrada
    // (no sólo la de la hoja): RFC 5280 §5.3 inutiliza la CRL entera para el estado de
    // cualquier certificado. Una crítica de entrada podría cambiar la atribución de entradas a
    // certificados (p. ej. un `certificateIssuer` crítico), así que ni Revoked ni la ausencia
    // son confiables desde esta CRL.
    if !crl_entry_critical_exts_understood(tbs) {
        return CrlVerdict::Unknown;
    }

    // 5) REVOKED es monótono: si el serial de la hoja está listado, se honra sin importar
    //    frescura ni partición. La firma del emisor, el alcance por tipo, el no-delta y la
    //    ausencia de extensiones críticas que no entendemos (de CRL y de entrada) ya se
    //    verificaron, así que esa presencia es una revocación auténtica del emisor.
    if serial_listed(tbs, leaf) {
        return CrlVerdict::Revoked;
    }

    // 6) AUSENCIA: sólo es confiable desde una CRL fresca y en alcance COMPLETO para la hoja
    //    (entidad final). Las extensiones críticas ya se validaron arriba. Si no, «no sé».
    if absence_is_trustworthy(&crl, &idp, leaf, now_unix) {
        CrlVerdict::NotRevoked
    } else {
        CrlVerdict::Unknown
    }
}

/// ¿La CRL está emitida y firmada por el **emisor directo de la hoja**? Nombre del emisor
/// de la CRL igual (por DER) al `subject` del emisor, consistencia de algoritmo
/// outer==inner (mismo criterio que para los certs), autorización `cRLSign` del emisor,
/// compuerta AKI/SKI si ambos están, y la firma cierra con la clave del emisor usando un
/// algoritmo soportado.
fn crl_signed_by_issuer(crl: &CertificateList, issuer: &Certificate) -> bool {
    let tbs = &crl.tbs_cert_list;
    // (a) issuer Name de la CRL == subject Name del emisor, por DER.
    let (Ok(crl_issuer_der), Ok(issuer_subject_der)) =
        (tbs.issuer.to_der(), issuer.tbs_certificate.subject.to_der())
    else {
        return false;
    };
    if crl_issuer_der != issuer_subject_der {
        return false;
    }
    // (b) Consistencia: el algoritmo de afuera y el del tbs tienen que ser el mismo, o es
    //     una CRL mal formada / manipulada (igual que en `verify_cert_signature`).
    if crl.signature_algorithm.oid != tbs.signature.oid {
        return false;
    }
    // (b.5) El emisor tiene que estar autorizado a firmar CRLs: si declara keyUsage, exige
    //       `cRLSign` (RFC 5280 §4.2.1.3, §6.3.3(f)). Un intermedio con `keyCertSign` pero sin
    //       `cRLSign` cierra la confianza de cadena pero NO autoriza a degradar por CRL; es una
    //       pregunta distinta de `ca_is_acceptable` (firmar certs). vasak-accounts#193.
    if !issuer_may_sign_crls(issuer) {
        return false;
    }
    // (c) AKI(CRL) vs SKI(emisor): si ambos están y difieren, esta CRL es de otra clave del
    //     mismo nombre (un rollover del emisor) → no es la CRL de NUESTRO emisor. No se
    //     exige presente (muchas CRLs la omiten); la firma sigue siendo la prueba final.
    if let (Some(aki), Some(ski)) = (crl_authority_key_id(crl), issuer_subject_key_id(issuer)) {
        if aki != ski {
            return false;
        }
    }
    // (d) La firma de la CRL cierra con la clave pública del emisor y un algoritmo soportado
    //     (RSA-PKCS1 SHA-256/384/512 ≥2048, ECDSA P-256; SHA-1/PSS no → false → soft).
    let (Ok(spki_der), Ok(tbs_der)) = (
        issuer.tbs_certificate.subject_public_key_info.to_der(),
        tbs.to_der(),
    ) else {
        return false;
    };
    let Some(sig) = crl.signature.as_bytes() else {
        return false; // firma no alineada a byte.
    };
    verify_der_signature(&spki_der, &tbs_der, crl.signature_algorithm.oid, sig)
}

/// El `keyIdentifier` del AuthorityKeyIdentifier de la CRL, si está y decodifica.
/// Best-effort: ausente o ilegible → `None` (la compuerta AKI/SKI simplemente no aplica).
fn crl_authority_key_id(crl: &CertificateList) -> Option<Vec<u8>> {
    let aki: AuthorityKeyIdentifier = read_ext(
        crl.tbs_cert_list.crl_extensions.as_deref(),
        ID_CE_AUTHORITY_KEY_IDENTIFIER,
    )
    .ok()
    .flatten()?;
    aki.key_identifier.map(|k| k.as_bytes().to_vec())
}

/// El `SubjectKeyIdentifier` del emisor, si está y decodifica. Best-effort → `None`.
fn issuer_subject_key_id(issuer: &Certificate) -> Option<Vec<u8>> {
    let ski: SubjectKeyIdentifier = read_ext(
        issuer.tbs_certificate.extensions.as_deref(),
        ID_CE_SUBJECT_KEY_IDENTIFIER,
    )
    .ok()
    .flatten()?;
    Some(ski.0.as_bytes().to_vec())
}

/// ¿El serial de la hoja está entre los revocados de la CRL? Compara por la magnitud del
/// serial. `x509-cert` ya acota el serial a ≤ 20 octetos al decodificar, así que no hay
/// seriales desmesurados que alojar. Barrido O(n), con el `n` acotado por el tope de bytes
/// de la CRL. Las extensiones críticas de entrada que no entendemos las ataja antes
/// [`crl_entry_critical_exts_understood`] (RFC 5280 §5.3), así que acá sólo importa si el
/// serial figura.
fn serial_listed(tbs: &TbsCertList, leaf: &Certificate) -> bool {
    let Some(revoked) = &tbs.revoked_certificates else {
        return false;
    };
    let target = normalized_serial(leaf.tbs_certificate.serial_number.as_bytes());
    revoked
        .iter()
        .any(|rc| normalized_serial(rc.serial_number.as_bytes()) == target)
}

/// ¿Toda extensión **crítica** de ENTRADA de la CRL es una que entendemos? RFC 5280 §5.3: si
/// **cualquier** entrada (cualquier serial, no sólo la de la hoja) trae una `crlEntryExtension`
/// crítica que no podemos procesar, la CRL entera queda inutilizable para determinar el estado
/// de **cualquier** certificado —podría cambiar la atribución de entradas a certificados—, así
/// que no se degrada ni se cree la ausencia desde ella. Hoy no procesamos ninguna entry-ext,
/// de modo que cualquier crítica de entrada cuenta como no entendida; las no-críticas (motivo
/// de revocación, fecha de invalidez) no cuentan.
fn crl_entry_critical_exts_understood(tbs: &TbsCertList) -> bool {
    let Some(revoked) = &tbs.revoked_certificates else {
        return true;
    };
    !revoked.iter().any(entry_has_unknown_critical)
}

/// ¿La entrada de revocación trae alguna extensión **crítica**? Hoy no procesamos ninguna
/// `crlEntryExtension`, así que cualquier crítica cuenta como no entendida (RFC 5280 §5.3).
fn entry_has_unknown_critical(entry: &RevokedCert) -> bool {
    entry
        .crl_entry_extensions
        .as_deref()
        .is_some_and(|exts| exts.iter().any(|e| e.critical))
}

/// La magnitud de un serial DER INTEGER, sin su `0x00` de padding de signo. Es
/// **redundante**, no una defensa: `x509-cert` decodifica los seriales a su forma canónica
/// mínima en los **dos** lados (el de la hoja y el de la entrada revocada son del mismo
/// tipo y decoder, y una codificación no mínima ni siquiera decodifica), así que para un
/// mismo valor ambos ya son byte-idénticos con o sin este paso. Se deja como normalización
/// defensiva, barata, por si en el futuro un serial llegara por una vía que no pase por el
/// decoder de `x509-cert`. Deja al menos un byte (el serial cero es `[0]`).
fn normalized_serial(bytes: &[u8]) -> &[u8] {
    let mut b = bytes;
    while b.len() > 1 && b[0] == 0x00 {
        b = &b[1..];
    }
    b
}

/// ¿Se puede creer la **ausencia** del serial en esta CRL? Exige frescura
/// (`thisUpdate ≤ now < nextUpdate`, con `nextUpdate` presente) y alcance completo para
/// entidades finales (ni sólo-CA ni sólo-attribute, ni particionada por motivos, y si la
/// CRL nombra su partición por `distributionPoint`, que sea una de las de la hoja). Las
/// extensiones críticas a nivel-CRL ya las validó `evaluate_crl` antes de llegar acá.
fn absence_is_trustworthy(
    crl: &CertificateList,
    idp: &Option<IssuingDistributionPoint>,
    leaf: &Certificate,
    now_unix: u64,
) -> bool {
    let tbs = &crl.tbs_cert_list;

    // Frescura: nextUpdate es OPTIONAL; sin él no hay ventana → no se cree la ausencia.
    let this_update = tbs.this_update.to_unix_duration().as_secs();
    let Some(next_update) = tbs.next_update else {
        return false;
    };
    let next_update = next_update.to_unix_duration().as_secs();
    if this_update > now_unix || now_unix >= next_update {
        return false;
    }

    // Alcance: la CRL tiene que cubrir entidades finales por completo.
    if let Some(idp) = idp {
        if idp.only_contains_ca_certs || idp.only_contains_attribute_certs {
            return false; // no cubre la hoja (entidad final).
        }
        if idp.only_some_reasons.is_some() {
            return false; // particionada por motivos: la ausencia no es completa.
        }
        if let Some(idp_dp) = &idp.distribution_point {
            // La CRL nombra su partición: tiene que casar con un DistributionPoint de la
            // hoja, o la ausencia es de otra partición y no aplica.
            if !leaf_distribution_point_matches(leaf, idp_dp) {
                return false;
            }
        }
    }

    // Las extensiones críticas a nivel-CRL ya se validaron en `evaluate_crl` antes de este
    // punto (RFC 5280 §5.2), así que si llegamos acá la ausencia es confiable.
    true
}

/// ¿El `distributionPoint` que nombra el IDP de la CRL coincide (por DER) con alguno de los
/// `DistributionPoint` de la `CrlDistributionPoints` de la hoja? Si la hoja no trae una
/// CRL-DP legible, no se puede confirmar la partición → `false` (ausencia no confiable).
fn leaf_distribution_point_matches(leaf: &Certificate, idp_dp: &DistributionPointName) -> bool {
    let Ok(Some(dps)) = read_ext::<CrlDistributionPoints>(
        leaf.tbs_certificate.extensions.as_deref(),
        ID_CE_CRL_DISTRIBUTION_POINTS,
    ) else {
        return false;
    };
    let Ok(idp_dp_der) = idp_dp.to_der() else {
        return false;
    };
    dps.0.iter().any(|dp| {
        dp.distribution_point
            .as_ref()
            .and_then(|name| name.to_der().ok())
            .is_some_and(|der| der == idp_dp_der)
    })
}

/// ¿Toda extensión **crítica** del CRL es una que entendemos? Hoy la única crítica que
/// procesamos es el IssuingDistributionPoint; cualquier otra crítica desconocida hace que
/// no se crea la ausencia (fallo cerrado, mismo criterio que para las críticas del cert).
fn crl_critical_exts_understood(exts: Option<&[Extension]>) -> bool {
    let Some(exts) = exts else {
        return true;
    };
    exts.iter()
        .filter(|e| e.critical)
        .all(|e| e.extn_id == ID_CE_ISSUING_DISTRIBUTION_POINT)
}

/// Busca una extensión por OID en una lista opcional de extensiones (las de un cert o las
/// `crlExtensions` de una CRL).
fn find_ext<'a>(exts: Option<&'a [Extension]>, oid: ObjectIdentifier) -> Option<&'a Extension> {
    exts?.iter().find(|e| e.extn_id == oid)
}

/// ¿Está presente la extensión con ese OID?
fn has_ext(exts: Option<&[Extension]>, oid: ObjectIdentifier) -> bool {
    find_ext(exts, oid).is_some()
}

/// Lee una extensión tipada por su OID distinguiendo **ausente** (`Ok(None)`) de
/// **presente pero ilegible** (`Err(())`): el llamador decide si lo ilegible es fallo
/// cerrado (IDP) o simplemente «no usable» (AKI/SKI). Espejo de `trust::read_extension`,
/// pero sobre una lista de extensiones cualquiera (la CRL no es un `Certificate`).
fn read_ext<T>(exts: Option<&[Extension]>, oid: ObjectIdentifier) -> Result<Option<T>, ()>
where
    T: for<'a> Decode<'a>,
{
    match find_ext(exts, oid) {
        None => Ok(None),
        Some(ext) => T::from_der(ext.extn_value.as_bytes())
            .map(Some)
            .map_err(|_| ()),
    }
}
