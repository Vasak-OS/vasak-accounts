//! `signed_leaf_not_after`: el vencimiento de la hoja del firmante que se guarda
//! junto al veredicto «válido» para re-evaluarlo al abrir (`vasak-accounts#197`).

use super::test_support::*;
use super::*;
use crate::store::smime_key::parse_pkcs12;

const LEAF_CHAIN_P12: &[u8] = include_bytes!("../../tests/fixtures/smime/trust/hoja-cadena.p12");

/// El `not_after` del primer cert del `.p12` (la hoja), leído a mano del DER.
fn leaf_not_after(p12: &[u8]) -> i64 {
    let identity = parse_pkcs12(p12, PASSWORD).expect("el .p12 de prueba parsea");
    let cert = Certificate::from_der(&identity.certs[0]).expect("cert");
    i64::try_from(
        cert.tbs_certificate
            .validity
            .not_after
            .to_unix_duration()
            .as_secs(),
    )
    .unwrap()
}

#[test]
fn el_vencimiento_es_el_de_la_hoja_del_firmante_en_la_forma_detached() {
    let message = sign(LEAF_CHAIN_P12, &draft("confiable@vasak.test", "hola")).message;
    assert_eq!(
        signed_leaf_not_after(message.as_bytes()),
        Some(leaf_not_after(LEAF_CHAIN_P12))
    );
}

#[test]
fn el_vencimiento_se_lee_tambien_de_la_forma_opaca() {
    let signed = sign(RSA_P12, &draft(RSA_ADDRESS, "hola"));
    let opaque = opaque(&signed, "application/pkcs7-mime");
    assert_eq!(
        signed_leaf_not_after(opaque.as_bytes()),
        Some(leaf_not_after(RSA_P12))
    );
}

#[test]
fn el_vencimiento_distingue_un_cert_vencido_de_uno_vigente() {
    let vencido = sign(EC_EXPIRED_P12, &draft("vencido@vasak.test", "hola")).message;
    let vigente = sign(RSA_P12, &draft(RSA_ADDRESS, "hola")).message;
    let vencido = signed_leaf_not_after(vencido.as_bytes()).unwrap();
    let vigente = signed_leaf_not_after(vigente.as_bytes()).unwrap();
    assert!(vencido < 1_700_000_000, "el de 2020 ya venció: {vencido}");
    assert!(vigente > vencido);
}

#[test]
fn un_mensaje_sin_firma_no_tiene_vencimiento() {
    let plain = "From: a@x.test\r\nTo: b@x.test\r\nSubject: hola\r\n\r\nsin firma\r\n";
    assert_eq!(signed_leaf_not_after(plain.as_bytes()), None);
    assert_eq!(signed_leaf_not_after(b""), None);
    assert_eq!(signed_leaf_not_after(b"basura sin encabezados"), None);
}
