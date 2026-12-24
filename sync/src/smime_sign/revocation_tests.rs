//! La revocación por CRL del firmante S/MIME (vasak-accounts#193), escrita por `qa`
//! aparte de la implementación.
//!
//! **Qué se fija.** La revocación corre sólo después de que la confianza X.509 cerró y
//! sólo puede **restar**: una hoja de confianza baja a `SignedUntrusted` si una CRL en
//! alcance, firmada por su emisor directo, lista su serial. Todo lo demás (sin CRL, caché
//! vacía, CRL vieja sin el serial, fuera de alcance, firma que no cierra, SHA-1, delta,
//! indirecta) deja el veredicto como estaba. Nunca sube confianza, nunca rompe.
//!
//! **Fixtures.** Salen de `tests/fixtures/smime/trust/generar-crl.sh`: una PKI de juguete
//! (raíz → intermedio) con hojas de serial conocido y una CRL por cada caso, firmadas con
//! openssl —una implementación independiente de la que se prueba—. La única CRL que no
//! sale de openssl es la enorme: se arma acá con la clave de la raíz de juguete.
//!
//! **Cómo se prueba que muerden.** El API (`evaluate_crl`, `*_crls`) es nuevo y no
//! compila contra el árbol anterior, así que no hay «rojo sin el fix» clásico: se
//! verifica por mutación (ver el reporte del PR). La prueba de inercia
//! (`sin_crls_el_veredicto_no_cambia`) sí corre idéntica contra el árbol anterior.

use super::revocation::{evaluate_crl, leaf_is_revoked, CrlVerdict};
use super::test_support::{draft, sign, PASSWORD};
use super::trust::TrustAnchor;
use super::trust_tests::{anchors, chain_of, NOW};
use super::{
    verify_message_trusted, verify_message_trusted_crls, verify_message_with_from_trusted,
    verify_message_with_from_trusted_crls, Verification,
};
use crate::store::smime_key::parse_pkcs12;
use der::Decode;
use x509_cert::Certificate;

macro_rules! fixture {
    ($name:literal) => {
        include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/smime/trust/",
            $name
        ))
    };
}

const FROM: &str = "confiable@vasak.test";

/// Hoja A: serial `A1B2C3D4E5F60718` (bit alto → el DER lleva un `0x00` de relleno), con
/// CRL-DP, emitida directo por la raíz.
const LEAF_A: &[u8] = fixture!("hoja-crl-dp.p12");
/// Hoja B: serial `2002`, sin CRL-DP, emitida directo por la raíz.
const LEAF_B: &[u8] = fixture!("hoja-crl-sin-dp.p12");
/// Hoja C: serial `3003`, emitida por el intermedio (que viaja en el `.p12`).
const LEAF_C: &[u8] = fixture!("hoja-crl-cadena.p12");
const ROOT: &[u8] = fixture!("crl-ca.der");
const INTERMEDIATE: &[u8] = fixture!("crl-intermedio.der");
const ROOT_WITH_KEY: &[u8] = fixture!("crl-ca-con-clave.p12");

const REVOKES_FRESH: &[u8] = fixture!("crl-revoca-fresca.crl");
const REVOKES_STALE: &[u8] = fixture!("crl-revoca-vencida.crl");
const REVOKES_SHA384: &[u8] = fixture!("crl-revoca-sha384.crl");
const REVOKES_CA_ONLY: &[u8] = fixture!("crl-revoca-solo-ca.crl");
const INT_REVOKES: &[u8] = fixture!("crl-int-revoca.crl");
const ROOT_REVOKES_C: &[u8] = fixture!("crl-raiz-revoca-c.crl");
const CLEAN_FRESH: &[u8] = fixture!("crl-limpia-fresca.crl");
const CLEAN_STALE: &[u8] = fixture!("crl-limpia-vencida.crl");
const CLEAN_FUTURE: &[u8] = fixture!("crl-limpia-futura.crl");
const CLEAN_EMPTY: &[u8] = fixture!("crl-limpia-vacia.crl");
const CLEAN_CA_ONLY: &[u8] = fixture!("crl-limpia-solo-ca.crl");
const CLEAN_REASONS: &[u8] = fixture!("crl-limpia-motivos.crl");
const CLEAN_DP_MATCH: &[u8] = fixture!("crl-limpia-dp-casa.crl");
const CLEAN_DP_OTHER: &[u8] = fixture!("crl-limpia-dp-no-casa.crl");
const CLEAN_CRITICAL_EXT: &[u8] = fixture!("crl-limpia-ext-critica.crl");
const INDIRECT: &[u8] = fixture!("crl-indirecta.crl");
const DELTA: &[u8] = fixture!("crl-delta.crl");
const SHA1: &[u8] = fixture!("crl-sha1.crl");
const OTHER_NAME: &[u8] = fixture!("crl-otro-nombre.crl");
const IMPOSTOR: &[u8] = fixture!("crl-impostora.crl");

/// El tope de `revocation::MAX_CRL_BYTES` (privado); si cambia, esta constante se mueve.
const MAX_CRL_BYTES: usize = 4 * 1024 * 1024;

fn cert(der: &[u8]) -> Certificate {
    Certificate::from_der(der).expect("cert de prueba")
}

fn leaf(p12: &[u8]) -> Certificate {
    chain_of(p12).0
}

fn eval(p12: &[u8], issuer: &[u8], crl: &[u8]) -> CrlVerdict {
    evaluate_crl(&leaf(p12), &cert(issuer), crl, NOW)
}

// ── (a)/(b) Revocada: se honra, fresca o vencida (monotonía) ───────────

#[test]
fn una_crl_fresca_y_firmada_que_lista_el_serial_revoca_la_hoja() {
    assert_eq!(eval(LEAF_A, ROOT, REVOKES_FRESH), CrlVerdict::Revoked);
    assert_eq!(eval(LEAF_B, ROOT, REVOKES_FRESH), CrlVerdict::Revoked);
}

#[test]
fn una_crl_vencida_que_lista_el_serial_sigue_revocando_la_hoja() {
    // Monotonía: una revocación demostrada no caduca con la CRL.
    assert_eq!(eval(LEAF_A, ROOT, REVOKES_STALE), CrlVerdict::Revoked);
    // Ni aunque «ahora» sea muchísimo después de su nextUpdate.
    let far = NOW + 20 * 365 * 24 * 3600 * 10;
    assert_eq!(
        evaluate_crl(&leaf(LEAF_A), &cert(ROOT), REVOKES_STALE, far),
        CrlVerdict::Revoked
    );
}

#[test]
fn el_serial_con_relleno_de_signo_coincide_con_su_entrada_en_la_crl() {
    // A tiene el bit alto: su DER lleva un 0x00 líder. La CRL de openssl lo lista igual.
    let mut a = leaf(LEAF_A);
    let bytes = a.tbs_certificate.serial_number.as_bytes().to_vec();
    assert_eq!(
        bytes[..2],
        [0x00, 0xA1],
        "el fixture lleva el 0x00 de relleno"
    );
    assert_eq!(
        evaluate_crl(&a, &cert(ROOT), REVOKES_FRESH, NOW),
        CrlVerdict::Revoked
    );
    // Pedirle un serial con ceros de más a `SerialNumber` lo reduce a su forma canónica; y la
    // codificación no mínima ni siquiera decodifica (por eso el 0x00 «de más» no se puede
    // forjar en una CRL: sería «ilegible» → no sé). El resultado es el mismo.
    let mut padded = vec![0x00, 0x00];
    padded.extend_from_slice(&bytes);
    a.tbs_certificate.serial_number =
        x509_cert::serial_number::SerialNumber::new(&padded).expect("serial");
    assert_eq!(
        evaluate_crl(&a, &cert(ROOT), REVOKES_FRESH, NOW),
        CrlVerdict::Revoked
    );
}

#[test]
fn un_serial_distinto_no_se_confunde_con_el_listado() {
    // La CRL limpia lista sólo `7777`: ni A ni B (ni un prefijo/sufijo suyo) matchean.
    assert_eq!(eval(LEAF_A, ROOT, CLEAN_FRESH), CrlVerdict::NotRevoked);
    assert_eq!(eval(LEAF_B, ROOT, CLEAN_FRESH), CrlVerdict::NotRevoked);
}

#[test]
fn una_crl_sha384_firmada_por_el_emisor_tambien_revoca() {
    assert_eq!(eval(LEAF_A, ROOT, REVOKES_SHA384), CrlVerdict::Revoked);
}

#[test]
fn una_crl_de_solo_ca_que_lista_el_serial_no_degrada_fuera_de_alcance() {
    // RFC 5280 §6.3.3: una CRL que sólo cubre CAs no puede determinar el estado de una
    // entidad final, para ningún fin (Revoked incluido): queda «no sé».
    assert_eq!(eval(LEAF_A, ROOT, REVOKES_CA_ONLY), CrlVerdict::Unknown);
}

#[test]
fn una_crl_particionada_por_motivos_que_lista_el_serial_sigue_revocando() {
    // Asimetría tipo-vs-partición: el alcance por motivo es una partición, no una exclusión
    // de tipo; un serial listado es una revocación auténtica. Sólo la AUSENCIA exige cobertura.
    let mut spec = CrlSpec::new(vec![serial_a()]);
    spec.extensions = vec![raw_extension("2.5.29.28", true, &IDP_ONLY_SOME_REASONS)];
    assert_eq!(eval(LEAF_A, ROOT, &build_crl(spec)), CrlVerdict::Revoked);
}

// ── (c)/(d) Ausencia: sólo se cree desde una CRL fresca ────────────────

#[test]
fn la_ausencia_en_una_crl_fresca_y_en_alcance_es_no_revocada() {
    assert_eq!(eval(LEAF_A, ROOT, CLEAN_FRESH), CrlVerdict::NotRevoked);
    // Una CRL sin ninguna entrada también es una ausencia confiable.
    assert_eq!(eval(LEAF_A, ROOT, CLEAN_EMPTY), CrlVerdict::NotRevoked);
}

#[test]
fn la_ausencia_en_una_crl_vencida_no_se_cree() {
    assert_eq!(eval(LEAF_A, ROOT, CLEAN_STALE), CrlVerdict::Unknown);
}

#[test]
fn la_ausencia_en_una_crl_todavia_no_vigente_no_se_cree() {
    assert_eq!(eval(LEAF_A, ROOT, CLEAN_FUTURE), CrlVerdict::Unknown);
}

#[test]
fn la_frescura_se_mide_contra_el_instante_que_se_inyecta() {
    // La misma CRL: fresca a NOW, vencida un siglo después, y no vigente antes de su thisUpdate.
    let (a, root) = (leaf(LEAF_A), cert(ROOT));
    assert_eq!(
        evaluate_crl(&a, &root, CLEAN_FRESH, NOW),
        CrlVerdict::NotRevoked
    );
    assert_eq!(
        evaluate_crl(&a, &root, CLEAN_FRESH, NOW + 100 * 365 * 24 * 3600),
        CrlVerdict::Unknown
    );
    assert_eq!(
        evaluate_crl(&a, &root, CLEAN_FRESH, 1_000_000),
        CrlVerdict::Unknown
    );
}

// ── (e) Otro emisor: la confusión de serial está cerrada ───────────────

#[test]
fn una_crl_de_otro_emisor_con_el_mismo_serial_se_ignora() {
    assert_eq!(eval(LEAF_A, ROOT, OTHER_NAME), CrlVerdict::Unknown);
}

#[test]
fn una_crl_con_el_nombre_del_emisor_pero_otra_clave_se_ignora() {
    // Mismo nombre, firma que no cierra con la clave del emisor.
    assert_eq!(eval(LEAF_A, ROOT, IMPOSTOR), CrlVerdict::Unknown);
}

#[test]
fn una_crl_de_la_raiz_no_aplica_a_una_hoja_del_intermedio() {
    // El emisor directo de C es el intermedio: la raíz no puede revocarla por su cuenta.
    assert_eq!(
        eval(LEAF_C, INTERMEDIATE, ROOT_REVOKES_C),
        CrlVerdict::Unknown
    );
    assert_eq!(eval(LEAF_C, INTERMEDIATE, INT_REVOKES), CrlVerdict::Revoked);
}

// ── (f)/(g) Alcance de la ausencia ─────────────────────────────────────

#[test]
fn una_crl_de_solo_ca_sin_el_serial_no_limpia_a_la_hoja() {
    assert_eq!(eval(LEAF_A, ROOT, CLEAN_CA_ONLY), CrlVerdict::Unknown);
}

#[test]
fn una_crl_particionada_por_motivos_sin_el_serial_no_limpia_a_la_hoja() {
    assert_eq!(eval(LEAF_A, ROOT, CLEAN_REASONS), CrlVerdict::Unknown);
}

#[test]
fn un_distribution_point_que_casa_con_el_de_la_hoja_limpia() {
    assert_eq!(eval(LEAF_A, ROOT, CLEAN_DP_MATCH), CrlVerdict::NotRevoked);
}

#[test]
fn un_distribution_point_que_no_casa_con_el_de_la_hoja_no_limpia() {
    assert_eq!(eval(LEAF_A, ROOT, CLEAN_DP_OTHER), CrlVerdict::Unknown);
}

#[test]
fn una_crl_con_distribution_point_no_limpia_una_hoja_sin_crl_dp() {
    // B no declara de qué partición es: no se puede confirmar que la CRL la cubra.
    assert_eq!(eval(LEAF_B, ROOT, CLEAN_DP_MATCH), CrlVerdict::Unknown);
}

#[test]
fn una_extension_critica_desconocida_quita_confianza_a_la_ausencia() {
    assert_eq!(eval(LEAF_A, ROOT, CLEAN_CRITICAL_EXT), CrlVerdict::Unknown);
}

// ── (h)/(i) Lo que no sostenemos: indirecta, delta, SHA-1 ──────────────

#[test]
fn una_crl_indirecta_no_revoca_aunque_liste_el_serial() {
    assert_eq!(eval(LEAF_A, ROOT, INDIRECT), CrlVerdict::Unknown);
}

#[test]
fn una_crl_delta_no_revoca_aunque_liste_el_serial() {
    assert_eq!(eval(LEAF_A, ROOT, DELTA), CrlVerdict::Unknown);
}

#[test]
fn una_crl_firmada_con_sha1_no_revoca_aunque_liste_el_serial() {
    assert_eq!(eval(LEAF_A, ROOT, SHA1), CrlVerdict::Unknown);
}

// ── (j) Entradas hostiles: sin pánico, siempre «no sé» ─────────────────

#[test]
fn una_crl_vacia_ilegible_o_truncada_es_no_se_sin_panico() {
    assert_eq!(eval(LEAF_A, ROOT, &[]), CrlVerdict::Unknown);
    assert_eq!(eval(LEAF_A, ROOT, b"no es una CRL"), CrlVerdict::Unknown);
    assert_eq!(
        eval(LEAF_A, ROOT, &REVOKES_FRESH[..REVOKES_FRESH.len() / 2]),
        CrlVerdict::Unknown
    );
    // Una CRL válida con basura detrás tampoco se acepta.
    let mut trailing = REVOKES_FRESH.to_vec();
    trailing.extend_from_slice(b"\x00\x00");
    assert_eq!(eval(LEAF_A, ROOT, &trailing), CrlVerdict::Unknown);
}

#[test]
fn una_crl_con_la_firma_alterada_no_revoca() {
    // Un bit del cuerpo firmado (el serial revocado) cambia: la firma ya no cierra.
    let mut tampered = REVOKES_FRESH.to_vec();
    let needle = [0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x18];
    let at = tampered
        .windows(needle.len())
        .position(|w| w == needle)
        .expect("el serial está en la CRL");
    tampered[at + 7] ^= 0x01;
    assert_eq!(eval(LEAF_A, ROOT, &tampered), CrlVerdict::Unknown);
}

/// Las variantes de una CRL a medida que openssl no forja.
struct CrlSpec {
    serials: Vec<Vec<u8>>,
    /// CN del `issuer` de la CRL; `None` = el de la raíz.
    issuer_cn: Option<&'static str>,
    /// `nextUpdate` en epoch; `None` = sin `nextUpdate` (es OPTIONAL).
    next_update: Option<u64>,
    extensions: Vec<x509_cert::ext::Extension>,
    /// Extensiones de entrada (`crlEntryExtensions`) por serial: sólo la entrada de ese
    /// serial las lleva.
    entry_extensions: Vec<(Vec<u8>, x509_cert::ext::Extension)>,
    /// Algoritmo de afuera SHA-384 con la firma hecha con SHA-384, pero el del `tbs` dice
    /// SHA-256 (CRL mal formada: outer != inner).
    outer_sha384: bool,
}

impl CrlSpec {
    fn new(serials: Vec<Vec<u8>>) -> Self {
        CrlSpec {
            serials,
            issuer_cn: None,
            next_update: Some(2_272_147_200), // 2042
            extensions: vec![],
            entry_extensions: vec![],
            outer_sha384: false,
        }
    }
}

fn raw_extension(oid: &str, critical: bool, value: &[u8]) -> x509_cert::ext::Extension {
    x509_cert::ext::Extension {
        extn_id: oid.parse().expect("oid"),
        critical,
        extn_value: der::asn1::OctetString::new(value).expect("octets"),
    }
}

/// Una CRL a medida firmada por la raíz de juguete (que viaja con su clave en
/// `crl-ca-con-clave.p12`) con RSA PKCS#1 v1.5.
fn build_crl(spec: CrlSpec) -> Vec<u8> {
    use der::asn1::{BitString, Null, UtcTime};
    use der::Encode;
    use rsa::pkcs1v15::SigningKey;
    use rsa::pkcs8::DecodePrivateKey;
    use rsa::signature::{SignatureEncoding, Signer};
    use rsa::RsaPrivateKey;
    use sha2::{Sha256, Sha384};
    use spki::AlgorithmIdentifierOwned;
    use std::time::Duration;
    use x509_cert::crl::{CertificateList, RevokedCert, TbsCertList};
    use x509_cert::serial_number::SerialNumber;
    use x509_cert::time::Time;

    let identity = parse_pkcs12(ROOT_WITH_KEY, PASSWORD).expect("la raíz con clave parsea");
    let root = cert(&identity.certs[0]);
    let alg = |oid| AlgorithmIdentifierOwned {
        oid,
        parameters: Some(der::Any::from(Null)),
    };
    let sha256_rsa = alg(const_oid::db::rfc5912::SHA_256_WITH_RSA_ENCRYPTION);
    let sha384_rsa = alg(const_oid::db::rfc5912::SHA_384_WITH_RSA_ENCRYPTION);
    let at =
        |secs: u64| Time::UtcTime(UtcTime::from_unix_duration(Duration::from_secs(secs)).unwrap());
    let revoked: Vec<RevokedCert> = spec
        .serials
        .iter()
        .map(|s| {
            let exts: Vec<_> = spec
                .entry_extensions
                .iter()
                .filter(|(serial, _)| serial == s)
                .map(|(_, ext)| ext.clone())
                .collect();
            RevokedCert {
                serial_number: SerialNumber::new(s).expect("serial"),
                revocation_date: at(1_772_000_000),
                crl_entry_extensions: (!exts.is_empty()).then_some(exts),
            }
        })
        .collect();
    let issuer = match spec.issuer_cn {
        None => root.tbs_certificate.subject.clone(),
        Some(cn) => cn.parse().expect("nombre"),
    };
    let tbs = TbsCertList {
        version: x509_cert::certificate::Version::V2,
        signature: sha256_rsa.clone(),
        issuer,
        this_update: at(1_767_484_800), // 2026-01-04
        next_update: spec.next_update.map(at),
        revoked_certificates: Some(revoked),
        crl_extensions: (!spec.extensions.is_empty()).then_some(spec.extensions),
    };
    let rsa = RsaPrivateKey::from_pkcs8_der(&identity.private_key_pkcs8).expect("clave RSA");
    let tbs_der = tbs.to_der().expect("tbs");
    let (outer, sig) = if spec.outer_sha384 {
        let sig = SigningKey::<Sha384>::new(rsa).sign(&tbs_der).to_bytes();
        (sha384_rsa, sig)
    } else {
        let sig = SigningKey::<Sha256>::new(rsa).sign(&tbs_der).to_bytes();
        (sha256_rsa, sig)
    };
    CertificateList {
        tbs_cert_list: tbs,
        signature_algorithm: outer,
        signature: BitString::from_bytes(&sig).unwrap(),
    }
    .to_der()
    .expect("crl")
}

/// OID inventado, ni crítico ni crítico-conocido: ninguna extensión que procesemos.
const UNKNOWN_OID: &str = "1.2.3.4.5.6.7";
/// `IssuingDistributionPoint { onlySomeReasons = keyCompromise }`.
const IDP_ONLY_SOME_REASONS: [u8; 6] = [0x30, 0x04, 0x83, 0x02, 0x06, 0x40];

fn signed_crl(serials: &[Vec<u8>]) -> Vec<u8> {
    build_crl(CrlSpec::new(serials.to_vec()))
}

fn serial_a() -> Vec<u8> {
    leaf(LEAF_A)
        .tbs_certificate
        .serial_number
        .as_bytes()
        .to_vec()
}

// ── Variantes que openssl no forja (armador de Rust) ───────────────────

#[test]
fn una_crl_con_nombre_de_emisor_distinto_pero_firmada_con_la_clave_del_emisor_se_ignora() {
    // La firma cierra con la clave de la raíz, pero la CRL dice ser de otro nombre.
    let mut spec = CrlSpec::new(vec![serial_a()]);
    spec.issuer_cn = Some("CN=Otro Nombre");
    assert_eq!(eval(LEAF_A, ROOT, &build_crl(spec)), CrlVerdict::Unknown);
}

#[test]
fn una_crl_con_aki_que_no_es_la_ski_del_emisor_se_ignora() {
    // Rollover: mismo nombre y clave, pero la CRL anuncia otra clave de autoridad.
    // AuthorityKeyIdentifier { keyIdentifier [0] = 20 bytes que no son la SKI }.
    let mut aki = vec![0x30, 0x16, 0x80, 0x14];
    aki.extend_from_slice(&[0xEE; 20]);
    let mut spec = CrlSpec::new(vec![serial_a()]);
    spec.extensions = vec![raw_extension("2.5.29.35", false, &aki)];
    assert_eq!(eval(LEAF_A, ROOT, &build_crl(spec)), CrlVerdict::Unknown);
}

#[test]
fn una_crl_con_aki_igual_a_la_ski_del_emisor_revoca() {
    // Control del anterior: con la SKI verdadera la misma CRL sí revoca.
    let root = cert(ROOT);
    let ski = root
        .tbs_certificate
        .extensions
        .as_deref()
        .unwrap()
        .iter()
        .find(|e| e.extn_id.to_string() == "2.5.29.14")
        .expect("la raíz tiene SKI");
    let key_id = der::asn1::OctetString::from_der(ski.extn_value.as_bytes()).unwrap();
    let mut aki = vec![
        0x30,
        (key_id.as_bytes().len() + 2) as u8,
        0x80,
        key_id.as_bytes().len() as u8,
    ];
    aki.extend_from_slice(key_id.as_bytes());
    let mut spec = CrlSpec::new(vec![serial_a()]);
    spec.extensions = vec![raw_extension("2.5.29.35", false, &aki)];
    assert_eq!(eval(LEAF_A, ROOT, &build_crl(spec)), CrlVerdict::Revoked);
}

#[test]
fn una_crl_con_algoritmo_de_afuera_distinto_al_del_tbs_se_ignora() {
    let mut spec = CrlSpec::new(vec![serial_a()]);
    spec.outer_sha384 = true;
    assert_eq!(eval(LEAF_A, ROOT, &build_crl(spec)), CrlVerdict::Unknown);
}

#[test]
fn una_crl_sin_next_update_no_limpia_pero_si_revoca() {
    let mut absent = CrlSpec::new(vec![vec![0x77, 0x77]]);
    absent.next_update = None;
    assert_eq!(eval(LEAF_A, ROOT, &build_crl(absent)), CrlVerdict::Unknown);
    let mut listed = CrlSpec::new(vec![serial_a()]);
    listed.next_update = None;
    assert_eq!(eval(LEAF_A, ROOT, &build_crl(listed)), CrlVerdict::Revoked);
}

#[test]
fn una_crl_con_issuing_distribution_point_ilegible_no_limpia() {
    // IDP presente pero con basura: no se sabe su alcance, la ausencia no se cree.
    let mut spec = CrlSpec::new(vec![vec![0x77, 0x77]]);
    spec.extensions = vec![raw_extension("2.5.29.28", true, &[0x04, 0x01, 0xFF])];
    assert_eq!(eval(LEAF_A, ROOT, &build_crl(spec)), CrlVerdict::Unknown);
}

#[test]
fn un_serial_que_solo_comparte_el_ultimo_byte_no_revoca() {
    // Termina en 0x18 como A pero es otro serial: ni revoca ni se confunde.
    let mut spec = CrlSpec::new(vec![vec![0x01, 0x18], vec![0x55, 0x66, 0x07, 0x18]]);
    spec.next_update = Some(2_272_147_200);
    assert_eq!(eval(LEAF_A, ROOT, &build_crl(spec)), CrlVerdict::NotRevoked);
}

/// Seriales de 20 octetos, todos distintos, y al final los de la hoja A.
fn many_serials(n: u32) -> Vec<Vec<u8>> {
    let mut v: Vec<Vec<u8>> = (0..n)
        .map(|i| {
            let mut s = vec![0x01; 16];
            s.extend_from_slice(&i.to_be_bytes());
            s
        })
        .collect();
    v.push(
        leaf(LEAF_A)
            .tbs_certificate
            .serial_number
            .as_bytes()
            .to_vec(),
    );
    v
}

#[test]
fn el_armador_de_crls_a_medida_produce_una_crl_que_revoca() {
    // Control de las dos pruebas de tamaño: la misma CRL, chica, SÍ revoca. Lo único que
    // cambia abajo es el tamaño.
    let small = signed_crl(&many_serials(100));
    assert_eq!(eval(LEAF_A, ROOT, &small), CrlVerdict::Revoked);
}

#[test]
fn una_crl_valida_de_mas_de_4_mib_se_trata_como_no_se_sin_panico() {
    let huge = signed_crl(&many_serials(120_000));
    assert!(
        huge.len() > MAX_CRL_BYTES,
        "la CRL de prueba pasa el tope: {}",
        huge.len()
    );
    // Es una CRL auténtica que revoca a A, pero excede el tope: «no sé», nunca un freno.
    assert_eq!(eval(LEAF_A, ROOT, &huge), CrlVerdict::Unknown);
}

#[test]
fn una_crl_valida_justo_debajo_del_tope_todavia_se_evalua() {
    // Anda sobre los ~3,9 MiB: el tope no es más estricto que los 4 MiB documentados.
    let big = signed_crl(&many_serials(100_000));
    assert!(
        big.len() > MAX_CRL_BYTES * 9 / 10 && big.len() <= MAX_CRL_BYTES,
        "tamaño fuera de lo esperado: {}",
        big.len()
    );
    assert_eq!(eval(LEAF_A, ROOT, &big), CrlVerdict::Revoked);
}

// ── leaf_is_revoked: combina varias CRLs ───────────────────────────────

#[test]
fn leaf_is_revoked_sin_crls_es_falso() {
    assert!(!leaf_is_revoked(&leaf(LEAF_A), &cert(ROOT), &[], NOW));
}

#[test]
fn leaf_is_revoked_basta_con_una_crl_que_revoque_en_cualquier_posicion() {
    let (a, root) = (leaf(LEAF_A), cert(ROOT));
    assert!(leaf_is_revoked(&a, &root, &[REVOKES_FRESH], NOW));
    assert!(leaf_is_revoked(
        &a,
        &root,
        &[CLEAN_FRESH, REVOKES_FRESH],
        NOW
    ));
    assert!(leaf_is_revoked(
        &a,
        &root,
        &[REVOKES_FRESH, CLEAN_FRESH],
        NOW
    ));
    assert!(leaf_is_revoked(
        &a,
        &root,
        &[b"basura", OTHER_NAME, REVOKES_STALE],
        NOW
    ));
}

#[test]
fn leaf_is_revoked_es_falso_si_ninguna_crl_demuestra_la_revocacion() {
    let (a, root) = (leaf(LEAF_A), cert(ROOT));
    let none: &[&[u8]] = &[
        CLEAN_FRESH,
        CLEAN_STALE,
        CLEAN_CA_ONLY,
        CLEAN_DP_OTHER,
        INDIRECT,
        DELTA,
        SHA1,
        OTHER_NAME,
        IMPOSTOR,
        b"basura",
    ];
    assert!(!leaf_is_revoked(&a, &root, none, NOW));
}

// ── De punta a punta: verify_message*_crls ─────────────────────────────

fn signed(p12: &[u8]) -> String {
    sign(p12, &draft(FROM, "Va firmado.")).message
}

fn root_anchor() -> Vec<TrustAnchor> {
    anchors(&[ROOT])
}

fn trusted(from: &str) -> Verification {
    Verification::SignedTrusted(from.into())
}

fn untrusted(from: &str) -> Verification {
    Verification::SignedUntrusted(from.into())
}

fn verify(p12: &[u8], crls: &[&[u8]]) -> Verification {
    verify_message_trusted_crls(signed(p12).as_bytes(), &root_anchor(), crls)
}

#[test]
fn sin_crls_el_veredicto_no_cambia() {
    // Inercia: sin CRLs la revocación no degrada. Es el único comportamiento que ya existía,
    // y `verify_message_trusted` (API anterior) tiene que dar lo mismo.
    let msg = signed(LEAF_A);
    assert_eq!(
        verify_message_trusted(msg.as_bytes(), &root_anchor()),
        trusted(FROM)
    );
    assert_eq!(verify(LEAF_A, &[]), trusted(FROM));
    assert_eq!(verify(LEAF_B, &[]), trusted(FROM));
    assert_eq!(
        verify_message_with_from_trusted(msg.as_bytes(), FROM, &root_anchor()),
        trusted(FROM)
    );
}

#[test]
fn una_hoja_de_confianza_revocada_por_una_crl_fresca_baja_a_firmado_no_verificado() {
    assert_eq!(verify(LEAF_A, &[REVOKES_FRESH]), untrusted(FROM));
    assert_eq!(verify(LEAF_B, &[REVOKES_FRESH]), untrusted(FROM));
}

#[test]
fn una_hoja_revocada_por_una_crl_vencida_baja_igual() {
    assert_eq!(verify(LEAF_A, &[REVOKES_STALE]), untrusted(FROM));
    assert_eq!(verify(LEAF_A, &[REVOKES_SHA384]), untrusted(FROM));
}

#[test]
fn la_variante_con_from_explicito_tambien_degrada() {
    let msg = signed(LEAF_A);
    assert_eq!(
        verify_message_with_from_trusted_crls(
            msg.as_bytes(),
            FROM,
            &root_anchor(),
            &[REVOKES_FRESH]
        ),
        untrusted(FROM)
    );
    assert_eq!(
        verify_message_with_from_trusted_crls(msg.as_bytes(), FROM, &root_anchor(), &[CLEAN_FRESH]),
        trusted(FROM)
    );
}

#[test]
fn una_hoja_no_listada_sigue_de_confianza_con_crl_fresca_o_vencida() {
    assert_eq!(verify(LEAF_A, &[CLEAN_FRESH]), trusted(FROM));
    assert_eq!(verify(LEAF_A, &[CLEAN_STALE]), trusted(FROM));
    assert_eq!(verify(LEAF_A, &[CLEAN_FUTURE]), trusted(FROM));
    assert_eq!(verify(LEAF_A, &[CLEAN_DP_MATCH]), trusted(FROM));
}

#[test]
fn las_crls_que_no_se_sostienen_no_degradan_aunque_listen_el_serial() {
    for crl in [
        OTHER_NAME,
        IMPOSTOR,
        SHA1,
        INDIRECT,
        DELTA,
        b"basura".as_slice(),
        &[][..],
    ] {
        assert_eq!(verify(LEAF_A, &[crl]), trusted(FROM));
        assert_eq!(verify(LEAF_B, &[crl]), trusted(FROM));
    }
}

#[test]
fn la_ausencia_en_una_crl_de_otra_particion_no_cambia_nada() {
    assert_eq!(verify(LEAF_A, &[CLEAN_CA_ONLY]), trusted(FROM));
    assert_eq!(verify(LEAF_A, &[CLEAN_DP_OTHER]), trusted(FROM));
    assert_eq!(verify(LEAF_A, &[CLEAN_REASONS]), trusted(FROM));
}

#[test]
fn una_sola_crl_que_revoque_degrada_sin_importar_el_orden_ni_las_demas() {
    assert_eq!(
        verify(LEAF_A, &[CLEAN_FRESH, REVOKES_FRESH]),
        untrusted(FROM)
    );
    assert_eq!(
        verify(LEAF_A, &[REVOKES_FRESH, CLEAN_FRESH]),
        untrusted(FROM)
    );
    assert_eq!(
        verify(LEAF_A, &[OTHER_NAME, b"basura", REVOKES_STALE]),
        untrusted(FROM)
    );
}

#[test]
fn la_revocacion_se_decide_contra_el_emisor_directo_de_la_hoja_del_intermedio() {
    let msg = signed(LEAF_C);
    let root = root_anchor();
    let verdict = |crls: &[&[u8]]| verify_message_trusted_crls(msg.as_bytes(), &root, crls);
    assert_eq!(verdict(&[]), trusted(FROM));
    // La firma el intermedio (emisor directo): revoca.
    assert_eq!(verdict(&[INT_REVOKES]), untrusted(FROM));
    // La firma la raíz (ancla, pero no emisor directo): se ignora.
    assert_eq!(verdict(&[ROOT_REVOKES_C]), trusted(FROM));
}

#[test]
fn sin_anclas_la_crl_no_cambia_nada_porque_nunca_hubo_confianza() {
    // Fail-safe: sin anclas la confianza no cierra, la revocación ni corre.
    let msg = signed(LEAF_A);
    let without = verify_message_trusted_crls(msg.as_bytes(), &[], &[]);
    assert_eq!(without, untrusted(FROM));
    for crl in [REVOKES_FRESH, CLEAN_FRESH, CLEAN_EMPTY] {
        let v = verify_message_trusted_crls(msg.as_bytes(), &[], &[crl]);
        assert_eq!(v, without);
        assert_ne!(v, trusted(FROM));
    }
}

#[test]
fn una_crl_limpia_nunca_sube_la_confianza_de_una_hoja_sin_ancla() {
    // Con un ancla ajena (la raíz de los fixtures de confianza) la cadena no cierra: ninguna
    // CRL, por buena que sea, la vuelve de confianza.
    let msg = signed(LEAF_A);
    let foreign = anchors(&[fixture!("ca.der")]);
    for crl in [CLEAN_FRESH, CLEAN_EMPTY, CLEAN_DP_MATCH] {
        assert_eq!(
            verify_message_trusted_crls(msg.as_bytes(), &foreign, &[crl]),
            untrusted(FROM)
        );
    }
}

#[test]
fn una_crl_enorme_no_frena_ni_degrada_la_verificacion() {
    let huge = signed_crl(&many_serials(120_000));
    assert!(huge.len() > MAX_CRL_BYTES);
    assert_eq!(verify(LEAF_A, &[&huge]), trusted(FROM));
}

// ── Endurecimientos de CodeRabbit (A: extensiones críticas, C: cRLSign) ─

/// El motivo de revocación (`reasonCode` = keyCompromise): extensión de entrada NO crítica.
fn reason_code_ext() -> x509_cert::ext::Extension {
    raw_extension("2.5.29.21", false, &[0x0A, 0x01, 0x01])
}

#[test]
fn una_extension_critica_desconocida_de_la_crl_que_lista_el_serial_no_revoca() {
    // RFC 5280 §5.2: una CRL con una crítica que no entendemos no vale para ningún fin.
    let mut spec = CrlSpec::new(vec![serial_a()]);
    spec.extensions = vec![raw_extension(UNKNOWN_OID, true, &[0x05, 0x00])];
    assert_eq!(eval(LEAF_A, ROOT, &build_crl(spec)), CrlVerdict::Unknown);
}

#[test]
fn una_extension_no_critica_desconocida_de_la_crl_no_impide_revocar() {
    let mut spec = CrlSpec::new(vec![serial_a()]);
    spec.extensions = vec![raw_extension(UNKNOWN_OID, false, &[0x05, 0x00])];
    assert_eq!(eval(LEAF_A, ROOT, &build_crl(spec)), CrlVerdict::Revoked);
}

#[test]
fn una_extension_critica_desconocida_en_la_entrada_de_la_hoja_no_revoca() {
    // RFC 5280 §5.3: no se usa la entrada para el estado del cert → «no sé», no Revoked.
    let mut spec = CrlSpec::new(vec![serial_a()]);
    spec.entry_extensions = vec![(serial_a(), raw_extension(UNKNOWN_OID, true, &[0x05, 0x00]))];
    assert_eq!(eval(LEAF_A, ROOT, &build_crl(spec)), CrlVerdict::Unknown);
}

#[test]
fn una_extension_critica_de_entrada_desconocida_en_cualquier_entrada_da_unknown() {
    // RFC 5280 §5.3: una crítica de entrada que no entendemos en CUALQUIER entrada —acá
    // cuelga de la de OTRO serial, con la de la hoja limpia y la hoja listada— inutiliza la
    // CRL entera para el estado de cualquier cert, así que da «no sé», NO Revoked.
    let other = vec![0x55, 0x66];
    let mut spec = CrlSpec::new(vec![other.clone(), serial_a()]);
    spec.entry_extensions = vec![(other, raw_extension(UNKNOWN_OID, true, &[0x05, 0x00]))];
    assert_eq!(eval(LEAF_A, ROOT, &build_crl(spec)), CrlVerdict::Unknown);
}

#[test]
fn una_extension_critica_de_entrada_desconocida_en_otra_entrada_tampoco_limpia_por_ausencia() {
    // Gemela del anterior por el camino de AUSENCIA: la hoja NO está listada, pero otra
    // entrada (otro serial) trae una crítica de entrada desconocida. RFC 5280 §5.3 inutiliza
    // la CRL entera, así que tampoco se cree la ausencia pese a ser fresca y en alcance.
    let other = vec![0x55, 0x66];
    // Control: sin la crítica, esa misma CRL (fresca, en alcance, sin la hoja) limpia.
    assert_eq!(
        eval(LEAF_A, ROOT, &signed_crl(&[other.clone()])),
        CrlVerdict::NotRevoked
    );
    // Con la crítica de entrada en esa otra entrada, la CRL entera queda inutilizable.
    let mut spec = CrlSpec::new(vec![other.clone()]);
    spec.entry_extensions = vec![(other, raw_extension(UNKNOWN_OID, true, &[0x05, 0x00]))];
    assert_eq!(eval(LEAF_A, ROOT, &build_crl(spec)), CrlVerdict::Unknown);
}

#[test]
fn una_extension_de_entrada_no_critica_desconocida_no_impide_revocar() {
    let mut spec = CrlSpec::new(vec![serial_a()]);
    spec.entry_extensions = vec![(serial_a(), raw_extension(UNKNOWN_OID, false, &[0x05, 0x00]))];
    assert_eq!(eval(LEAF_A, ROOT, &build_crl(spec)), CrlVerdict::Revoked);
}

#[test]
fn el_motivo_de_revocacion_no_critico_en_la_entrada_no_impide_revocar() {
    let mut spec = CrlSpec::new(vec![serial_a()]);
    spec.entry_extensions = vec![(serial_a(), reason_code_ext())];
    assert_eq!(eval(LEAF_A, ROOT, &build_crl(spec)), CrlVerdict::Revoked);
}

/// La raíz de juguete con su `keyUsage` reemplazado (`None` = sin `keyUsage`). Sirve de
/// emisor: `evaluate_crl` no revalida la firma del propio emisor, y la CRL se firma con su
/// clave, que no cambia.
fn root_with_key_usage(key_usage: Option<&[u8]>) -> Certificate {
    let mut root = cert(ROOT);
    let exts = root
        .tbs_certificate
        .extensions
        .as_mut()
        .expect("extensiones");
    exts.retain(|e| e.extn_id.to_string() != "2.5.29.15");
    if let Some(value) = key_usage {
        exts.push(raw_extension("2.5.29.15", true, value));
    }
    root
}

fn eval_with_issuer(issuer: &Certificate) -> CrlVerdict {
    let crl = signed_crl(&[serial_a()]);
    evaluate_crl(&leaf(LEAF_A), issuer, &crl, NOW)
}

#[test]
fn un_emisor_con_key_usage_sin_crl_sign_no_degrada_aunque_firme_una_crl_que_lista_la_hoja() {
    // BIT STRING con sólo keyCertSign (bit 5): cierra la cadena pero no autoriza CRLs.
    let issuer = root_with_key_usage(Some(&[0x03, 0x02, 0x02, 0x04]));
    assert_eq!(eval_with_issuer(&issuer), CrlVerdict::Unknown);
}

#[test]
fn un_emisor_con_crl_sign_puede_firmar_la_crl_que_revoca() {
    // keyCertSign + cRLSign.
    let issuer = root_with_key_usage(Some(&[0x03, 0x02, 0x01, 0x06]));
    assert_eq!(eval_with_issuer(&issuer), CrlVerdict::Revoked);
    // Sólo cRLSign (bit 6).
    let only_crl = root_with_key_usage(Some(&[0x03, 0x02, 0x01, 0x02]));
    assert_eq!(eval_with_issuer(&only_crl), CrlVerdict::Revoked);
}

#[test]
fn un_emisor_sin_key_usage_conserva_el_comportamiento_permisivo_y_revoca() {
    let issuer = root_with_key_usage(None);
    assert_eq!(eval_with_issuer(&issuer), CrlVerdict::Revoked);
}

#[test]
fn un_emisor_con_key_usage_mal_formado_no_degrada() {
    // OCTET STRING donde va un BIT STRING: ilegible → falla cerrado.
    let issuer = root_with_key_usage(Some(&[0x04, 0x01, 0xFF]));
    assert_eq!(eval_with_issuer(&issuer), CrlVerdict::Unknown);
}

#[test]
fn un_emisor_sin_crl_sign_tampoco_limpia_por_ausencia() {
    // La CRL no cuenta para nada, tampoco para creer la ausencia.
    let issuer = root_with_key_usage(Some(&[0x03, 0x02, 0x02, 0x04]));
    let crl = signed_crl(&[vec![0x77, 0x77]]);
    assert_eq!(
        evaluate_crl(&leaf(LEAF_A), &issuer, &crl, NOW),
        CrlVerdict::Unknown
    );
}
