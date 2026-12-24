//! La validación de confianza X.509 de S/MIME (vasak-mail#100), escrita por `qa`
//! aparte de la implementación. Los fixtures salen de `tests/fixtures/smime/trust/`
//! (ver `generar.sh` y el README de fixtures): una PKI de juguete raíz → intermedio
//! (pathlen 0) → hoja, y una hoja por cada defecto que la cadena no tiene que
//! perdonar.
//!
//! **Cómo se prueba que falla por el motivo correcto.** Todas las hojas negativas
//! se emiten desde la misma raíz e intermedio que la hoja buena (`hoja-cadena`),
//! cambiando UN solo defecto. La prueba del positivo es el control: si la cadena
//! buena cierra y la defectuosa no, el defecto es lo único que las separa.
//!
//! **Por qué fallan sin el fix.** Antes de #100 la verificación no tenía etapa de
//! confianza: `verify_message*` terminaba SIEMPRE en `SignedUntrusted` y ningún
//! camino llegaba a «válido» (`SmimeStatus.valid` era siempre `false`). El positivo
//! es imposible sin el fix; el ataque de la issue pasa a ser un riesgo recién con
//! el fix (un motor que «valida» mal es el que fabrica un `valid=true` falso), así
//! que su prueba es la que impide esa regresión.

use super::test_support::*;
use super::trust::{binds_via_san_rfc822, is_trusted, TrustAnchor};
use super::*;
use crate::store::smime_key::parse_pkcs12;
use der::asn1::{BitString, OctetString};

/// Un instante dentro de la vigencia de todo lo bueno (2026-12-21 00:00 UTC): los
/// certs buenos valen del 2026-01-01 al 2046-01-01.
pub(super) const NOW: u64 = 1_797_811_200;
const GOOD_FROM: &str = "confiable@vasak.test";

macro_rules! fixture {
    ($name:literal) => {
        include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/smime/trust/",
            $name
        ))
    };
}

const CA: &[u8] = fixture!("ca.der");
const CA_INTERMEDIATE: &[u8] = fixture!("ca-intermedio.der");

/// La hoja (primero) y los certs que viajan con ella en el `.p12` (el resto).
pub(super) fn chain_of(p12: &[u8]) -> (Certificate, Vec<Certificate>) {
    let identity = parse_pkcs12(p12, PASSWORD).expect("el .p12 de prueba parsea");
    let mut certs = identity
        .certs
        .iter()
        .map(|der| Certificate::from_der(der).expect("cert X.509"));
    let leaf = certs.next().expect("trae la hoja");
    (leaf, certs.collect())
}

pub(super) fn anchors(ders: &[&[u8]]) -> Vec<TrustAnchor> {
    ders.iter()
        .map(|der| TrustAnchor::from_der(der).expect("el ancla de prueba parsea"))
        .collect()
}

/// ¿Cierra la confianza de esta hoja contra estas anclas, a este instante?
fn closes_at(p12: &[u8], ders: &[&[u8]], now: u64) -> bool {
    let (leaf, embedded) = chain_of(p12);
    is_trusted(&leaf, &embedded, &anchors(ders), now)
}

fn closes(p12: &[u8], ders: &[&[u8]]) -> bool {
    closes_at(p12, ders, NOW)
}

/// Lo mismo contra la raíz buena, que es el caso de casi todas las pruebas.
fn closes_under_root(p12: &[u8]) -> bool {
    closes(p12, &[CA])
}

// ── El positivo: lo que antes del fix no existía ───────────────────────

#[test]
fn la_cadena_raiz_intermedio_hoja_cierra_con_la_raiz_como_ancla() {
    // Control de todos los negativos de abajo: una cadena sana cierra.
    assert!(closes_under_root(fixture!("hoja-cadena.p12")));
}

#[test]
fn la_hoja_emitida_directo_por_la_raiz_cierra() {
    assert!(closes_under_root(fixture!("hoja-directa.p12")));
}

#[test]
fn un_intermedio_anclado_basta_aunque_la_raiz_no_este() {
    // «Raíz o intermedia anclada»: la confianza termina en el ancla que se puso.
    assert!(closes(fixture!("hoja-cadena.p12"), &[CA_INTERMEDIATE]));
}

#[test]
fn la_cadena_ecdsa_p256_cierra() {
    assert!(closes(fixture!("hoja-ec.p12"), &[fixture!("ca-ec.der")]));
}

#[test]
fn las_firmas_rsa_sha384_y_sha512_de_la_hoja_se_aceptan() {
    assert!(closes_under_root(fixture!("hoja-firma-sha384.p12")));
    assert!(closes_under_root(fixture!("hoja-firma-sha512.p12")));
}

#[test]
fn el_emisor_puede_firmar_con_otro_algoritmo_que_la_clave_de_la_hoja() {
    // Raíz RSA que emite una hoja EC, y raíz EC que emite una hoja RSA: el
    // algoritmo es el de la firma del hijo, no el de la clave del hijo.
    assert!(closes_under_root(fixture!("hoja-ec-bajo-raiz-rsa.p12")));
    assert!(closes(
        fixture!("hoja-rsa-bajo-raiz-ec.p12"),
        &[fixture!("ca-ec.der")]
    ));
}

#[test]
fn la_hoja_con_nonrepudiation_o_eku_cualquiera_se_acepta() {
    assert!(closes_under_root(fixture!("hoja-ku-no-repudio.p12")));
    assert!(closes_under_root(fixture!("hoja-eku-cualquiera.p12")));
}

#[test]
fn un_intermedio_con_eku_de_correo_encadena() {
    assert!(closes_under_root(fixture!(
        "hoja-intermedio-eku-correo.p12"
    )));
}

// ── El ataque de la issue ──────────────────────────────────────────────

/// El vector exacto de vasak-mail#100: un cert **autofirmado** con
/// `SAN rfc822 = ceo@victima.test` y un `From` que coincide. Trae TODO lo demás en
/// regla (EKU de correo, keyUsage, SAN, cA): lo único que le falta es un ancla que
/// lo haya emitido. Con un conjunto de anclas sin ese cert, NUNCA es de confianza.
#[test]
fn el_autofirmado_con_el_san_del_ceo_no_cierra_sin_su_ancla() {
    let attacker = fixture!("hoja-autofirmada-atacante.p12");
    assert!(!closes(attacker, &[CA]));
    assert!(!closes(
        attacker,
        &[CA, CA_INTERMEDIATE, fixture!("ca-ec.der")]
    ));
}

/// El control del ataque: lo único que impide la confianza es que el cert no esté
/// en el almacén. Si alguien lo ancla a mano, sí cierra (es el pin explícito). Sin
/// este control, el «false» de arriba podría ser por otro defecto del cert.
#[test]
fn el_mismo_autofirmado_cierra_solo_si_alguien_lo_ancla_a_mano() {
    let attacker = fixture!("hoja-autofirmada-atacante.p12");
    assert!(closes(attacker, &[fixture!("ca-atacante-autofirmada.der")]));
}

#[test]
fn el_certificado_autofirmado_de_prueba_clasico_no_cierra() {
    // `rsa-pbes2.p12` es el autofirmado histórico de los fixtures de S/MIME.
    assert!(!closes_under_root(RSA_P12));
}

#[test]
fn una_ca_del_atacante_embebida_en_el_mensaje_no_es_ancla() {
    // La cadena propia viaja DENTRO del mensaje (hoja + su CA): la confianza no
    // puede terminar en un cert que puso quien manda.
    assert!(!closes_under_root(fixture!("hoja-ca-del-atacante.p12")));
    // Y con su CA como ancla (alguien la puso), sí.
    assert!(closes(
        fixture!("hoja-ca-del-atacante.p12"),
        &[fixture!("ca-atacante.der")]
    ));
}

#[test]
fn usurpar_el_nombre_de_la_raiz_con_otra_clave_no_engana() {
    // El `issuer` de la hoja es idéntico al `subject` de la raíz buena, pero la
    // firma es de otra clave: el nombre casa y la firma no.
    assert!(!closes_under_root(fixture!("hoja-emisor-usurpado.p12")));
}

// ── Anclas ─────────────────────────────────────────────────────────────

#[test]
fn sin_anclas_nunca_cierra_ni_con_una_cadena_perfecta() {
    assert!(!closes(fixture!("hoja-cadena.p12"), &[]));
    assert!(!closes(fixture!("hoja-directa.p12"), &[]));
}

#[test]
fn una_ancla_de_otra_pki_no_cierra_la_cadena() {
    assert!(!closes(
        fixture!("hoja-cadena.p12"),
        &[fixture!("ca-ec.der")]
    ));
}

#[test]
fn una_ancla_vencida_no_cierra_aunque_la_hoja_este_vigente() {
    assert!(!closes(
        fixture!("hoja-raiz-vencida.p12"),
        &[fixture!("ca-vencida.der")]
    ));
}

#[test]
fn una_ancla_que_no_es_ca_no_cierra() {
    assert!(!closes(
        fixture!("hoja-ancla-no-ca.p12"),
        &[fixture!("ca-no-ca.der")]
    ));
}

#[test]
fn una_hoja_fuera_del_subtree_rfc822_permitido_del_ancla_no_cierra() {
    // El ancla restringe a `.vasak.test` (subdominios); la hoja es `vasak.test`,
    // el host pelado, que NO cae bajo `.vasak.test` (RFC 5280 §4.2.1.10).
    assert!(!closes(
        fixture!("hoja-raiz-name-constraints.p12"),
        &[fixture!("ca-name-constraints.der")]
    ));
}

#[test]
fn una_ancla_rsa_de_1024_bits_no_cierra() {
    assert!(!closes(
        fixture!("hoja-raiz-rsa-1024.p12"),
        &[fixture!("ca-rsa-1024.der")]
    ));
}

#[test]
fn un_ancla_ilegible_se_descarta_y_no_autoriza_nada() {
    assert!(TrustAnchor::from_der(b"no soy un certificado").is_none());
    assert!(TrustAnchor::from_der(&[]).is_none());
    let parsed = TrustAnchor::from_ders(&[b"basura".to_vec(), CA.to_vec(), Vec::new()]);
    assert_eq!(parsed.len(), 1, "sólo el cert legible queda");
    let (leaf, embedded) = chain_of(fixture!("hoja-cadena.p12"));
    assert!(is_trusted(&leaf, &embedded, &parsed, NOW));
    assert!(!is_trusted(
        &leaf,
        &embedded,
        &TrustAnchor::from_ders(&[b"basura".to_vec()]),
        NOW
    ));
}

// ── Vigencia ───────────────────────────────────────────────────────────

#[test]
fn la_hoja_vencida_no_cierra() {
    assert!(!closes_under_root(fixture!("hoja-vencida.p12")));
}

#[test]
fn la_hoja_que_todavia_no_rige_no_cierra() {
    assert!(!closes_under_root(fixture!("hoja-futura.p12")));
}

#[test]
fn la_cadena_buena_no_cierra_antes_de_su_inicio_ni_despues_de_su_fin() {
    let good = fixture!("hoja-cadena.p12");
    // 2020-06-01 (antes de 2026-01-01) y 2100-01-01 (después de 2046-01-01).
    assert!(!closes_at(good, &[CA], 1_590_969_600));
    assert!(!closes_at(good, &[CA], 4_102_444_800));
}

#[test]
fn el_intermedio_vencido_rompe_la_cadena() {
    assert!(!closes_under_root(fixture!("hoja-intermedio-vencido.p12")));
}

// ── Uso de la hoja ─────────────────────────────────────────────────────

#[test]
fn la_hoja_con_eku_de_servidor_no_cierra() {
    assert!(!closes_under_root(fixture!("hoja-eku-servidor.p12")));
}

#[test]
fn la_hoja_sin_eku_no_cierra() {
    assert!(!closes_under_root(fixture!("hoja-sin-eku.p12")));
    assert!(!closes_under_root(fixture!(
        "hoja-solo-identificadores.p12"
    )));
}

#[test]
fn la_hoja_con_keyusage_sin_firma_no_cierra() {
    assert!(!closes_under_root(fixture!("hoja-ku-sin-firma.p12")));
}

#[test]
fn la_hoja_con_una_extension_critica_desconocida_no_cierra() {
    assert!(!closes_under_root(fixture!("hoja-extension-critica.p12")));
}

#[test]
fn la_hoja_con_rsa_de_1024_bits_no_cierra() {
    assert!(!closes_under_root(fixture!("hoja-rsa-1024.p12")));
}

// ── La cadena ──────────────────────────────────────────────────────────

#[test]
fn la_cadena_rota_por_falta_del_intermedio_no_cierra() {
    let (leaf, _embedded) = chain_of(fixture!("hoja-cadena.p12"));
    // El mensaje no trajo el intermedio y la raíz no emitió la hoja.
    assert!(!is_trusted(&leaf, &[], &anchors(&[CA]), NOW));
    // Control: con el intermedio embebido, sí.
    let (_, with_intermediate) = chain_of(fixture!("hoja-cadena.p12"));
    assert!(is_trusted(&leaf, &with_intermediate, &anchors(&[CA]), NOW));
}

#[test]
fn la_firma_de_un_eslabon_alterada_no_cierra() {
    let (leaf, embedded) = chain_of(fixture!("hoja-cadena.p12"));
    let mut forged = leaf.clone();
    let mut bytes = forged.signature.raw_bytes().to_vec();
    bytes[10] ^= 0x01;
    forged.signature = BitString::from_bytes(&bytes).unwrap();
    assert!(!is_trusted(&forged, &embedded, &anchors(&[CA]), NOW));

    // La del intermedio (firmada por la raíz), también.
    let mut forged_intermediate = embedded[0].clone();
    let mut bytes = forged_intermediate.signature.raw_bytes().to_vec();
    bytes[10] ^= 0x01;
    forged_intermediate.signature = BitString::from_bytes(&bytes).unwrap();
    assert!(!is_trusted(
        &leaf,
        &[forged_intermediate],
        &anchors(&[CA]),
        NOW
    ));
}

#[test]
fn el_contenido_firmado_del_eslabon_alterado_no_cierra() {
    // Cambiar el número de serie después de firmar: la firma ya no cubre el tbs.
    let (mut leaf, embedded) = chain_of(fixture!("hoja-cadena.p12"));
    leaf.tbs_certificate.serial_number =
        x509_cert::serial_number::SerialNumber::new(&[0x42]).unwrap();
    assert!(!is_trusted(&leaf, &embedded, &anchors(&[CA]), NOW));
}

#[test]
fn el_algoritmo_de_afuera_distinto_del_del_tbs_no_cierra() {
    let (mut leaf, embedded) = chain_of(fixture!("hoja-cadena.p12"));
    leaf.signature_algorithm.oid = const_oid::db::rfc5912::SHA_384_WITH_RSA_ENCRYPTION;
    assert!(!is_trusted(&leaf, &embedded, &anchors(&[CA]), NOW));
}

#[test]
fn la_firma_con_sha1_de_la_hoja_no_cierra() {
    assert!(!closes_under_root(fixture!("hoja-firma-sha1.p12")));
}

#[test]
fn la_firma_con_sha1_de_un_intermedio_no_cierra() {
    assert!(!closes_under_root(fixture!("hoja-intermedio-sha1.p12")));
}

#[test]
fn el_intermedio_sin_ca_true_no_cierra() {
    // Una hoja que firma a otra: `basicConstraints cA=FALSE`.
    assert!(!closes_under_root(fixture!("hoja-intermedio-no-ca.p12")));
}

#[test]
fn el_intermedio_sin_basic_constraints_no_cierra() {
    assert!(!closes_under_root(fixture!("hoja-intermedio-sin-bc.p12")));
}

#[test]
fn el_intermedio_sin_keycertsign_no_cierra() {
    assert!(!closes_under_root(fixture!(
        "hoja-intermedio-sin-keycertsign.p12"
    )));
}

#[test]
fn el_intermedio_con_eku_de_servidor_no_cierra() {
    assert!(!closes_under_root(fixture!(
        "hoja-intermedio-eku-servidor.p12"
    )));
}

#[test]
fn una_hoja_fuera_del_subtree_rfc822_permitido_del_intermedio_no_cierra() {
    // Mismo `.vasak.test` y misma hoja, pero la restricción vive en el intermedio.
    assert!(!closes_under_root(fixture!(
        "hoja-intermedio-name-constraints.p12"
    )));
}

#[test]
fn el_pathlen_excedido_no_cierra() {
    // raíz → A (pathlen 0) → B (CA) → hoja: A no admite ningún intermedio debajo.
    assert!(!closes_under_root(fixture!("hoja-pathlen-excedido.p12")));
}

#[test]
fn la_cadena_que_pasa_el_tope_de_profundidad_no_cierra() {
    let deep = fixture!("hoja-cadena-profunda.p12");
    assert!(!closes_under_root(deep));
    // Control: la misma cadena anclada en el quinto intermedio (7 debajo) cierra,
    // así que lo que la corta es la profundidad y no un cert defectuoso.
    assert!(closes(deep, &[fixture!("ca-profundo-5.der")]));
}

// ── El binding del From (sólo por SAN) ─────────────────────────────────

fn leaf_of(p12: &[u8]) -> Certificate {
    chain_of(p12).0
}

#[test]
fn el_from_liga_por_el_san_rfc822_sin_distinguir_mayusculas() {
    let leaf = leaf_of(fixture!("hoja-cadena.p12"));
    assert!(binds_via_san_rfc822(&leaf, GOOD_FROM));
    assert!(binds_via_san_rfc822(&leaf, "CONFIABLE@Vasak.Test"));
    assert!(binds_via_san_rfc822(&leaf, "  confiable@vasak.test  "));
}

#[test]
fn el_from_que_no_esta_en_el_san_no_liga() {
    let leaf = leaf_of(fixture!("hoja-cadena.p12"));
    assert!(!binds_via_san_rfc822(&leaf, "otro@vasak.test"));
    assert!(!binds_via_san_rfc822(&leaf, "confiable@vasak.test.evil"));
    assert!(!binds_via_san_rfc822(&leaf, "xconfiable@vasak.test"));
}

#[test]
fn el_from_vacio_no_liga() {
    let leaf = leaf_of(fixture!("hoja-cadena.p12"));
    assert!(!binds_via_san_rfc822(&leaf, ""));
    assert!(!binds_via_san_rfc822(&leaf, "   "));
}

#[test]
fn el_correo_solo_en_el_subject_no_liga_para_valido() {
    // F-06: el `emailAddress` del subject sirve para mostrar «firmado», no para
    // afirmar «válido». Sin SAN no hay binding.
    let leaf = leaf_of(fixture!("hoja-sin-san.p12"));
    assert!(!binds_via_san_rfc822(&leaf, GOOD_FROM));
}

#[test]
fn el_san_solo_dns_o_sin_san_no_liga() {
    assert!(!binds_via_san_rfc822(
        &leaf_of(fixture!("hoja-san-dns.p12")),
        "confiable.vasak.test"
    ));
    assert!(!binds_via_san_rfc822(
        &leaf_of(fixture!("hoja-solo-identificadores.p12")),
        GOOD_FROM
    ));
}

#[test]
fn el_san_con_varios_nombres_liga_con_cualquier_rfc822() {
    let leaf = leaf_of(fixture!("hoja-san-multiple.p12"));
    assert!(binds_via_san_rfc822(&leaf, "primero@vasak.test"));
    assert!(binds_via_san_rfc822(&leaf, "segundo@vasak.test"));
    assert!(!binds_via_san_rfc822(&leaf, "x.vasak.test"));
}

#[test]
fn el_cert_sin_ninguna_extension_no_liga() {
    let mut leaf = leaf_of(fixture!("hoja-cadena.p12"));
    leaf.tbs_certificate.extensions = None;
    assert!(!binds_via_san_rfc822(&leaf, GOOD_FROM));
}

#[test]
fn el_san_ilegible_no_liga() {
    let mut leaf = leaf_of(fixture!("hoja-cadena.p12"));
    for ext in leaf.tbs_certificate.extensions.as_mut().unwrap() {
        if ext.extn_id == const_oid::db::rfc5280::ID_CE_SUBJECT_ALT_NAME {
            ext.extn_value = OctetString::new(vec![0xff, 0x00]).unwrap();
        }
    }
    assert!(!binds_via_san_rfc822(&leaf, GOOD_FROM));
}

// ── De punta a punta: verify_message_with_from_trusted ─────────────────

fn signed_with(p12: &[u8], from: &str) -> String {
    sign(p12, &draft(from, "Hola, soy yo.")).message
}

fn root() -> Vec<TrustAnchor> {
    anchors(&[CA])
}

/// El ataque de la issue, de punta a punta: la firma es criptográficamente
/// correcta y liga al `From`, pero no hay ancla → «firmado, no verificado», NUNCA
/// «válido». Es lo que impide un `valid=true` sobre un correo falsificado.
#[test]
fn el_correo_del_ceo_falso_queda_firmado_no_verificado_y_nunca_valido() {
    let message = signed_with(
        fixture!("hoja-autofirmada-atacante.p12"),
        "ceo@victima.test",
    );
    let result = verify_message_with_from_trusted(message.as_bytes(), "ceo@victima.test", &root());
    assert_eq!(
        result,
        Verification::SignedUntrusted("ceo@victima.test".into())
    );
    // Por la entrada que toma el From del propio mensaje, igual.
    assert_eq!(
        verify_message_trusted(message.as_bytes(), &root()),
        Verification::SignedUntrusted("ceo@victima.test".into())
    );
    // Y sin anclas, el caso por omisión, también.
    assert_eq!(
        verify_message(message.as_bytes()),
        Verification::SignedUntrusted("ceo@victima.test".into())
    );
}

/// El positivo de punta a punta: antes del fix no había ningún camino a «válido»;
/// `verify_message*` devolvía SIEMPRE `SignedUntrusted`, incluso con esta cadena
/// perfecta (la última aserción lo deja escrito).
#[test]
fn la_cadena_buena_da_signed_trusted_con_el_firmante() {
    let message = signed_with(fixture!("hoja-cadena.p12"), GOOD_FROM);
    assert_eq!(
        verify_message_with_from_trusted(message.as_bytes(), GOOD_FROM, &root()),
        Verification::SignedTrusted(GOOD_FROM.into())
    );
    assert_eq!(
        verify_message_trusted(message.as_bytes(), &root()),
        Verification::SignedTrusted(GOOD_FROM.into())
    );
    // El contrato sin anclas no cambió: la misma firma, sin ancla, no es «válida».
    assert_eq!(
        verify_message(message.as_bytes()),
        Verification::SignedUntrusted(GOOD_FROM.into())
    );
    assert_eq!(
        verify_message_with_from(message.as_bytes(), GOOD_FROM),
        Verification::SignedUntrusted(GOOD_FROM.into())
    );
}

#[test]
fn la_forma_opaca_tambien_da_signed_trusted() {
    let signed = sign(
        fixture!("hoja-cadena.p12"),
        &draft(GOOD_FROM, "Cuerpo firmado opaco."),
    );
    let opaque = opaque(&signed, "application/pkcs7-mime");
    assert_eq!(
        verify_message_with_from_trusted(opaque.as_bytes(), GOOD_FROM, &root()),
        Verification::SignedTrusted(GOOD_FROM.into())
    );
    assert_eq!(
        verify_message_with_from_trusted(opaque.as_bytes(), GOOD_FROM, &[]),
        Verification::SignedUntrusted(GOOD_FROM.into())
    );
}

#[test]
fn la_hoja_directa_y_la_ecdsa_dan_signed_trusted() {
    let direct = signed_with(fixture!("hoja-directa.p12"), GOOD_FROM);
    assert_eq!(
        verify_message_with_from_trusted(direct.as_bytes(), GOOD_FROM, &root()),
        Verification::SignedTrusted(GOOD_FROM.into())
    );
    let ec = signed_with(fixture!("hoja-ec.p12"), GOOD_FROM);
    assert_eq!(
        verify_message_with_from_trusted(
            ec.as_bytes(),
            GOOD_FROM,
            &anchors(&[fixture!("ca-ec.der")])
        ),
        Verification::SignedTrusted(GOOD_FROM.into())
    );
}

#[test]
fn el_san_que_no_coincide_con_el_from_no_da_signed_trusted() {
    // La cadena cierra, pero el From pedido no es el del SAN: ni siquiera liga.
    let message = signed_with(fixture!("hoja-cadena.p12"), GOOD_FROM);
    let result = verify_message_with_from_trusted(message.as_bytes(), "otro@vasak.test", &root());
    assert!(
        matches!(result, Verification::Unverified(_)),
        "dio {result:?}"
    );
}

#[test]
fn el_correo_solo_en_el_subject_se_queda_firmado_no_verificado_aunque_la_cadena_cierre() {
    // F-06 de punta a punta: la firma liga al From por el emailAddress del
    // subject, la cadena cierra, pero sin SAN rfc822 NO es «válido».
    let message = signed_with(fixture!("hoja-sin-san.p12"), GOOD_FROM);
    assert_eq!(
        verify_message_with_from_trusted(message.as_bytes(), GOOD_FROM, &root()),
        Verification::SignedUntrusted(GOOD_FROM.into())
    );
}

#[test]
fn una_hoja_con_un_defecto_de_confianza_nunca_da_signed_trusted() {
    for (name, p12) in [
        ("vencida", fixture!("hoja-vencida.p12").as_slice()),
        ("eku de servidor", fixture!("hoja-eku-servidor.p12")),
        ("keyusage sin firma", fixture!("hoja-ku-sin-firma.p12")),
        ("firma sha1", fixture!("hoja-firma-sha1.p12")),
        ("intermedio no ca", fixture!("hoja-intermedio-no-ca.p12")),
        ("pathlen excedido", fixture!("hoja-pathlen-excedido.p12")),
        ("extensión crítica", fixture!("hoja-extension-critica.p12")),
        ("emisor usurpado", fixture!("hoja-emisor-usurpado.p12")),
        ("ca del atacante", fixture!("hoja-ca-del-atacante.p12")),
    ] {
        let message = signed_with(p12, GOOD_FROM);
        let result = verify_message_with_from_trusted(message.as_bytes(), GOOD_FROM, &root());
        assert!(
            !matches!(result, Verification::SignedTrusted(_)),
            "{name}: nunca «válido», dio {result:?}"
        );
    }
}

#[test]
fn las_anclas_vacias_y_la_cadena_buena_dan_signed_untrusted() {
    let message = signed_with(fixture!("hoja-cadena.p12"), GOOD_FROM);
    assert_eq!(
        verify_message_with_from_trusted(message.as_bytes(), GOOD_FROM, &[]),
        Verification::SignedUntrusted(GOOD_FROM.into())
    );
}

// ── #195: el pathLen no descuenta los intermedios self-issued ──────────

#[test]
fn un_intermedio_self_issued_no_consume_el_pathlen_de_la_raiz() {
    // Raíz con pathlen:0 → cert de transición self-issued (subject == issuer) → hoja.
    assert!(closes(
        fixture!("hoja-self-issued-intermedio.p12"),
        &[fixture!("ca-rollover-root.der")]
    ));
}

#[test]
fn un_intermedio_normal_si_consume_el_pathlen_de_la_misma_raiz() {
    // Control: el positivo cierra por ser self-issued, no porque la raíz admita
    // cualquier intermedio.
    assert!(!closes(
        fixture!("hoja-rollover-intermedio-normal.p12"),
        &[fixture!("ca-rollover-root.der")]
    ));
}

// ── #196: backtracking entre emisores con el mismo subject ─────────────

#[test]
fn una_ancla_vencida_antes_que_la_renovada_no_tapa_a_la_renovada() {
    let expired = fixture!("ca-raiz-vencida-mismo-nombre.der");
    assert!(closes(fixture!("hoja-cadena.p12"), &[expired, CA])); // la vencida primero
    assert!(closes(fixture!("hoja-cadena.p12"), &[CA, expired])); // el orden no importa
    assert!(!closes(fixture!("hoja-cadena.p12"), &[expired])); // control: sola, no cierra
}

#[test]
fn un_intermedio_vencido_antes_que_su_renovado_no_tapa_al_renovado() {
    let leaf = chain_of(fixture!("hoja-rollover-intermedio.p12")).0;
    let expired = Certificate::from_der(fixture!("int-rollover-exp.der")).unwrap();
    let good = Certificate::from_der(fixture!("int-rollover-good.der")).unwrap();
    // El vencido va primero en `embedded`: el recorrido codicioso viejo lo elegía y fallaba.
    assert!(is_trusted(
        &leaf,
        &[expired.clone(), good],
        &anchors(&[CA]),
        NOW
    ));
    // Control: sin el renovado no hay cadena.
    assert!(!is_trusted(&leaf, &[expired], &anchors(&[CA]), NOW));
}

// ── #196: la cota de DoS del backtracking ──────────────────────────────

#[test]
fn un_bag_hostil_de_emisores_del_mismo_subject_no_cuelga_y_no_cierra() {
    // 8 certs self-signed distintos con el mismo subject y la misma clave: cualquier par
    // verifica firma, así que sin el presupuesto de verificaciones la búsqueda recorrería
    // ~8! caminos. Nunca cierra (el subject no está anclado) y termina en tiempo acotado.
    let leaf = chain_of(fixture!("hoja-bag-hostil.p12")).0;
    let bag: Vec<Certificate> = [
        fixture!("hostil-1.der").as_slice(),
        fixture!("hostil-2.der"),
        fixture!("hostil-3.der"),
        fixture!("hostil-4.der"),
        fixture!("hostil-5.der"),
        fixture!("hostil-6.der"),
        fixture!("hostil-7.der"),
        fixture!("hostil-8.der"),
    ]
    .iter()
    .map(|der| Certificate::from_der(der).expect("cert X.509"))
    .collect();
    let started = std::time::Instant::now();
    assert!(!is_trusted(&leaf, &bag, &anchors(&[CA]), NOW));
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "la cota debe cortar la búsqueda: tardó {:?}",
        started.elapsed()
    );
}

#[test]
fn un_intermedio_aceptable_que_no_llega_a_un_ancla_no_tapa_al_que_si() {
    // #196: el primer candidato (mismo subject y clave que el bueno) es CA aceptable y
    // firma la hoja, pero su emisor no está anclado: recursa y muere. Hay que retroceder
    // y cerrar por el intermedio bueno (ejercita el retroceso tras la recursión).
    let leaf = chain_of(fixture!("hoja-cadena.p12")).0;
    let dead_end = Certificate::from_der(fixture!("int-rollover-unanchored.der")).unwrap();
    let good = Certificate::from_der(fixture!("ca-intermedio.der")).unwrap();
    // El dead-end va primero en `embedded`.
    assert!(is_trusted(
        &leaf,
        &[dead_end.clone(), good],
        &anchors(&[CA]),
        NOW
    ));
    // Control: sólo el dead-end no cierra.
    assert!(!is_trusted(&leaf, &[dead_end], &anchors(&[CA]), NOW));
}

// ── Name Constraints (RFC 5280 §4.2.1.10, vasak-accounts#194) ──────────
//
// Antes una `nameConstraints` crítica caía por «extensión crítica no entendida»
// y toda cadena bajo ella fallaba cerrado. Ahora se procesa para `rfc822Name` y
// `dNSName`. Los cuatro positivos eran rojos sin el cambio (la cadena fallaba
// cerrado); los negativos son guardas del invariante «nunca aceptar de más»: el
// motor viejo también los rechazaba (por fallar cerrado), así que son verdes en
// ambos lados a propósito. El invariante «extensión crítica DESCONOCIDA falla
// cerrado» sigue cubierto por
// `la_hoja_con_una_extension_critica_desconocida_no_cierra` (OID 1.2.3.4.5.6).

#[test]
fn una_hoja_dentro_del_host_rfc822_permitido_del_ancla_cierra() {
    assert!(closes(
        fixture!("hoja-nc-permit-email-host.p12"),
        &[fixture!("ca-nc-permit-email-host.der")]
    ));
}

#[test]
fn una_hoja_en_un_subdominio_del_subtree_rfc822_permitido_cierra() {
    assert!(closes(
        fixture!("hoja-nc-permit-email-subdominio.p12"),
        &[fixture!("ca-nc-base.der")]
    ));
}

#[test]
fn una_hoja_fuera_del_subtree_rfc822_excluido_cierra() {
    assert!(closes(
        fixture!("hoja-nc-excluido-fuera.p12"),
        &[fixture!("ca-nc-base.der")]
    ));
}

#[test]
fn una_hoja_con_dns_dentro_del_subtree_permitido_cierra() {
    assert!(closes(
        fixture!("hoja-nc-dns-dentro.p12"),
        &[fixture!("ca-nc-permit-dns.der")]
    ));
}

#[test]
fn una_hoja_con_correo_fuera_del_subtree_permitido_no_cierra() {
    assert!(!closes(
        fixture!("hoja-nc-fuera-de-permitido.p12"),
        &[fixture!("ca-nc-permit-email-host.der")]
    ));
}

#[test]
fn una_hoja_con_correo_dentro_del_subtree_excluido_no_cierra() {
    assert!(!closes(
        fixture!("hoja-nc-excluido-dentro.p12"),
        &[fixture!("ca-nc-base.der")]
    ));
}

#[test]
fn una_hoja_con_dns_fuera_del_subtree_permitido_no_cierra() {
    assert!(!closes(
        fixture!("hoja-nc-dns-fuera.p12"),
        &[fixture!("ca-nc-permit-dns.der")]
    ));
}

#[test]
fn una_name_constraints_con_ip_no_soportada_falla_cerrado() {
    assert!(!closes(
        fixture!("hoja-nc-ip-no-soportada.p12"),
        &[fixture!("ca-nc-ip.der")]
    ));
}

// ── Endurecimiento del matcher de Name Constraints (revisión del PR #202) ──

#[test]
fn un_dns_excluido_con_punto_inicial_excluye_a_sus_subdominios() {
    // Antes el sufijo con doble punto no casaba, el excluido no aplicaba y la hoja se confiaba.
    assert!(!closes(
        fixture!("hoja-nc-dns-excluido-punto.p12"),
        &[fixture!("ca-nc-dns-excluido-punto.der")]
    ));
}

#[test]
fn un_dns_permitido_con_punto_inicial_admite_a_sus_subdominios() {
    assert!(closes(
        fixture!("hoja-nc-dns-permitido-punto-dentro.p12"),
        &[fixture!("ca-nc-dns-permitido-punto.der")]
    ));
}

#[test]
fn un_dns_permitido_con_punto_inicial_no_admite_el_dominio_pelado() {
    assert!(!closes(
        fixture!("hoja-nc-dns-permitido-punto-apex.p12"),
        &[fixture!("ca-nc-dns-permitido-punto.der")]
    ));
}

#[test]
fn la_parte_local_de_un_mailbox_permitido_se_compara_exacta() {
    // RFC 5280 §7.5: `admin@` no cae en un permitido `Admin@`. Antes se comparaba todo el
    // correo sin distinguir mayúsculas y se sobre-aceptaba.
    assert!(!closes(
        fixture!("hoja-nc-mailbox-otro-case.p12"),
        &[fixture!("ca-nc-mailbox.der")]
    ));
}

#[test]
fn el_mailbox_permitido_con_el_mismo_case_si_cierra() {
    // Control de la anterior: lo que separa a las dos es el case de la parte local.
    assert!(closes(
        fixture!("hoja-nc-mailbox-mismo-case.p12"),
        &[fixture!("ca-nc-mailbox.der")]
    ));
}

#[test]
fn un_correo_con_parte_local_entre_comillas_y_arroba_no_evade_un_excluido() {
    // `"a@b"@vasak.test` no se interpreta: bajo una restricción rfc822 falla cerrado.
    assert!(!closes(
        fixture!("hoja-nc-correo-comillas.p12"),
        &[fixture!("ca-nc-mailbox-excluido.der")]
    ));
}

#[test]
fn un_correo_con_espacio_final_no_evade_un_excluido() {
    assert!(!closes(
        fixture!("hoja-nc-correo-espacio-final.p12"),
        &[fixture!("ca-nc-mailbox-excluido.der")]
    ));
}

#[test]
fn una_hoja_no_ca_con_name_constraints_no_cierra() {
    // RFC 5280 §4.2.1.10: nameConstraints sólo va en una CA. Antes la extensión crítica se
    // daba por «entendida» en la hoja y pasaba.
    assert!(!closes(
        fixture!("hoja-nc-en-hoja-no-ca.p12"),
        &[fixture!("ca-nc-hoja.der")]
    ));
}

#[test]
fn un_intermedio_self_issued_con_nombre_viejo_no_queda_atado_al_permitido_del_ancla() {
    // RFC 5280 §4.2.1.10: un intermedio self-issued (rollover) está exento de las
    // constraints de su ancestro; la hoja que emite, dentro del subtree, cierra.
    assert!(closes(
        fixture!("hoja-nc-self-issued-san-viejo.p12"),
        &[fixture!("ca-nc-self-issued.der")]
    ));
}

#[test]
fn una_hoja_con_mas_nombres_que_el_tope_no_cierra_aunque_todos_esten_permitidos() {
    // 129 dNSName, todos dentro de `vasak.test`: defensa de DoS, falla cerrado.
    assert!(!closes(
        fixture!("hoja-nc-muchos-nombres.p12"),
        &[fixture!("ca-nc-muchos-nombres.der")]
    ));
}

#[test]
fn un_correo_con_doble_punto_final_en_el_host_no_evade_un_excluido() {
    // `confiable@vasak.test..` no es un host válido: bajo una restricción rfc822 falla cerrado.
    // Antes se quitaba un solo punto, el host `vasak.test.` no casaba el excluido y cerraba.
    assert!(!closes(
        fixture!("hoja-nc-correo-doble-punto.p12"),
        &[fixture!("ca-nc-doble-punto.der")]
    ));
}

#[test]
fn un_dns_con_doble_punto_final_no_evade_un_excluido() {
    // Mismo hueco en dNSName (`host.vasak.test..` bajo `excluded;DNS:vasak.test`); el correo
    // válido de la hoja no la salva.
    assert!(!closes(
        fixture!("hoja-nc-dns-doble-punto.p12"),
        &[fixture!("ca-nc-dns-doble-punto.der")]
    ));
}

// ── Residuos de Name Constraints (vasak-accounts#203) ──

// Base de subtree con un único punto final de FQDN: casa igual que sin el punto. Antes la
// raíz entera fallaba cerrado (sobre-rechazo) y la hoja legítima no cerraba.

#[test]
fn un_permitido_rfc822_host_con_punto_final_admite_a_la_hoja_dentro() {
    assert!(closes(
        fixture!("hoja-nc-permit-email-host-punto-final.p12"),
        &[fixture!("ca-nc-permit-email-host-punto-final.der")]
    ));
}

#[test]
fn un_permitido_rfc822_con_punto_inicial_y_final_admite_a_la_hoja_dentro() {
    assert!(closes(
        fixture!("hoja-nc-permit-email-dominio-punto-final.p12"),
        &[fixture!("ca-nc-permit-email-dominio-punto-final.der")]
    ));
}

#[test]
fn un_permitido_rfc822_mailbox_con_punto_final_admite_a_la_hoja_dentro() {
    assert!(closes(
        fixture!("hoja-nc-permit-mailbox-punto-final.p12"),
        &[fixture!("ca-nc-permit-mailbox-punto-final.der")]
    ));
}

#[test]
fn un_permitido_dns_con_punto_final_admite_a_la_hoja_dentro() {
    assert!(closes(
        fixture!("hoja-nc-permit-dns-punto-final.p12"),
        &[fixture!("ca-nc-permit-dns-punto-final.der")]
    ));
}

#[test]
fn un_permitido_dns_con_punto_inicial_y_final_admite_a_la_hoja_dentro() {
    assert!(closes(
        fixture!("hoja-nc-permit-dns-dominio-punto-final.p12"),
        &[fixture!("ca-nc-permit-dns-dominio-punto-final.der")]
    ));
}

// Excluido con punto final: la exclusión SIGUE mordiendo tras normalizar (anti fail-open), y es
// selectiva: la hoja ajena bajo la misma raíz cierra, así que no es un rechazo en bloque.

#[test]
fn un_excluido_rfc822_host_con_punto_final_sigue_excluyendo_a_la_hoja_excluida() {
    assert!(!closes(
        fixture!("hoja-nc-excl-email-host-punto-final-excluida.p12"),
        &[fixture!("ca-nc-excl-email-host-punto-final.der")]
    ));
}

#[test]
fn un_excluido_rfc822_host_con_punto_final_deja_pasar_a_la_hoja_ajena() {
    assert!(closes(
        fixture!("hoja-nc-excl-email-host-punto-final-ajena.p12"),
        &[fixture!("ca-nc-excl-email-host-punto-final.der")]
    ));
}

#[test]
fn un_excluido_rfc822_con_punto_inicial_con_punto_final_sigue_excluyendo_a_la_hoja_excluida() {
    assert!(!closes(
        fixture!("hoja-nc-excl-email-dominio-punto-final-excluida.p12"),
        &[fixture!("ca-nc-excl-email-dominio-punto-final.der")]
    ));
}

#[test]
fn un_excluido_rfc822_con_punto_inicial_con_punto_final_deja_pasar_a_la_hoja_ajena() {
    assert!(closes(
        fixture!("hoja-nc-excl-email-dominio-punto-final-ajena.p12"),
        &[fixture!("ca-nc-excl-email-dominio-punto-final.der")]
    ));
}

#[test]
fn un_excluido_dns_con_punto_final_sigue_excluyendo_a_la_hoja_excluida() {
    assert!(!closes(
        fixture!("hoja-nc-excl-dns-punto-final-excluida.p12"),
        &[fixture!("ca-nc-excl-dns-punto-final.der")]
    ));
}

#[test]
fn un_excluido_dns_con_punto_final_deja_pasar_a_la_hoja_ajena() {
    assert!(closes(
        fixture!("hoja-nc-excl-dns-punto-final-ajena.p12"),
        &[fixture!("ca-nc-excl-dns-punto-final.der")]
    ));
}

#[test]
fn un_excluido_dns_con_punto_inicial_con_punto_final_sigue_excluyendo_a_la_hoja_excluida() {
    assert!(!closes(
        fixture!("hoja-nc-excl-dns-dominio-punto-final-excluida.p12"),
        &[fixture!("ca-nc-excl-dns-dominio-punto-final.der")]
    ));
}

#[test]
fn un_excluido_dns_con_punto_inicial_con_punto_final_deja_pasar_a_la_hoja_ajena() {
    assert!(closes(
        fixture!("hoja-nc-excl-dns-dominio-punto-final-ajena.p12"),
        &[fixture!("ca-nc-excl-dns-dominio-punto-final.der")]
    ));
}

// directoryName: forma no soportada a propósito. Hace fallar cerrado la nameConstraints ENTERA
// aunque el lado rfc822 por sí solo admitiría a la hoja (los controles sin directoryName cierran).

#[test]
fn una_hoja_que_cerraria_por_su_correo_no_cierra_si_hay_un_excluido_directoryname() {
    assert!(!closes(
        fixture!("hoja-nc-excl-directoryname.p12"),
        &[fixture!("ca-nc-excl-directoryname.der")]
    ));
}

#[test]
fn el_mismo_excluido_rfc822_sin_directoryname_deja_cerrar_a_la_hoja_control() {
    assert!(closes(
        fixture!("hoja-nc-excl-sin-directoryname.p12"),
        &[fixture!("ca-nc-excl-sin-directoryname.der")]
    ));
}

#[test]
fn una_hoja_que_cerraria_por_su_correo_no_cierra_si_hay_un_permitido_directoryname() {
    assert!(!closes(
        fixture!("hoja-nc-permit-directoryname.p12"),
        &[fixture!("ca-nc-permit-directoryname.der")]
    ));
}

#[test]
fn el_mismo_permitido_rfc822_sin_directoryname_deja_cerrar_a_la_hoja_control() {
    assert!(closes(
        fixture!("hoja-nc-permit-sin-directoryname.p12"),
        &[fixture!("ca-nc-permit-sin-directoryname.der")]
    ));
}
