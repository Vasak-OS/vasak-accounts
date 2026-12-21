//! El cuerpo mostrado de un `multipart/signed` detached es **sólo** la entidad
//! firmada (la primera parte), nunca la parte de la firma, aunque un atacante la
//! etiquete `text/plain`. Es la garantía de vasak-mail#100: nunca `valid = true`
//! sobre algo que no está firmado. La derivación del cuerpo depende sólo de la
//! estructura MIME, no de la validez criptográfica de la firma.

use super::*;
use crate::message::plain_text;

const ATACANTE: &str = "PROSA DEL ATACANTE";

fn signed_message(first_part: &str, second_part: &str) -> Vec<u8> {
    format!(
        "From: a@example.com\r\n\
         To: b@example.com\r\n\
         MIME-Version: 1.0\r\n\
         Content-Type: multipart/signed; protocol=\"application/pkcs7-signature\"; \
         micalg=sha-256; boundary=\"BND\"\r\n\r\n\
         --BND\r\n{first_part}\r\n--BND\r\n{second_part}\r\n--BND--\r\n"
    )
    .into_bytes()
}

fn attacker_signature_part() -> String {
    format!("Content-Type: text/plain\r\n\r\n{ATACANTE}\r\n")
}

/// La derivación real del cuerpo mostrado, como en `email_sync`.
fn rendered_body(inner: &[u8]) -> String {
    let display = opaque_signed_content(inner).or_else(|| detached_signed_content(inner));
    plain_text(display.as_deref().unwrap_or(inner))
}

#[test]
fn el_contenido_firmado_es_la_primera_parte_y_no_la_de_la_firma() {
    let msg = signed_message(
        "Content-Type: text/plain\r\n\r\nCONTENIDO FIRMADO\r\n",
        &attacker_signature_part(),
    );
    let content = detached_signed_content(&msg).expect("es un multipart/signed de S/MIME");
    let text = String::from_utf8_lossy(&content);
    assert!(text.contains("CONTENIDO FIRMADO"));
    assert!(!text.contains(ATACANTE));
}

#[test]
fn una_firma_etiquetada_text_plain_no_se_cuela_en_el_cuerpo_mostrado() {
    let msg = signed_message(
        "Content-Type: application/octet-stream\r\n\r\nAAAA\r\n",
        &attacker_signature_part(),
    );
    let body = rendered_body(&msg);
    assert!(
        !body.contains(ATACANTE),
        "el cuerpo mostró la parte de la firma: {body:?}"
    );
}

#[test]
fn el_correo_firmado_legitimo_sigue_mostrando_su_texto() {
    let msg = signed_message(
        "Content-Type: text/plain\r\n\r\nHola, este es el texto real\r\n",
        &attacker_signature_part(),
    );
    let body = rendered_body(&msg);
    assert!(body.contains("Hola, este es el texto real"));
    assert!(!body.contains(ATACANTE));
}

#[test]
fn el_correo_firmado_con_alternativas_sigue_mostrando_su_texto() {
    let first = "Content-Type: multipart/alternative; boundary=\"ALT\"\r\n\r\n\
        --ALT\r\nContent-Type: text/plain\r\n\r\nTexto real alternativo\r\n\
        --ALT\r\nContent-Type: text/html\r\n\r\n<p>Texto real alternativo</p>\r\n--ALT--\r\n";
    let msg = signed_message(first, &attacker_signature_part());
    let body = rendered_body(&msg);
    assert!(body.contains("Texto real alternativo"));
    assert!(!body.contains(ATACANTE));
}

#[test]
fn sin_dos_partes_o_sin_protocolo_pkcs7_no_hay_contenido_firmado() {
    let three = "Content-Type: multipart/signed; protocol=\"application/pkcs7-signature\"; \
        boundary=\"B\"\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\na\r\n\
        --B\r\nContent-Type: text/plain\r\n\r\nb\r\n--B\r\nContent-Type: text/plain\r\n\r\nc\r\n--B--\r\n";
    assert!(detached_signed_content(three.as_bytes()).is_none());
    let other = "Content-Type: multipart/signed; protocol=\"application/pgp-signature\"; \
        boundary=\"B\"\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\na\r\n\
        --B\r\nContent-Type: text/plain\r\n\r\nb\r\n--B--\r\n";
    assert!(detached_signed_content(other.as_bytes()).is_none());
    assert!(detached_signed_content(b"Content-Type: text/plain\r\n\r\nhola\r\n").is_none());
}
