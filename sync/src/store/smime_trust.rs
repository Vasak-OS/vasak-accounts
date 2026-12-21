//! Las **anclas de confianza S/MIME** de la cuenta: las raíces (o intermedias
//! ancladas) contra las que el motor de verificación valida la cadena X.509 de
//! una firma (`vasak-mail#100`). Sólo estado del almacén cifrado (tabla de la
//! migración V22), **sin red** y **sin decidir confianza acá**: esta capa guarda
//! y devuelve certificados; armar y validar la cadena es del motor.
//!
//! **Nace vacía y así se queda** hasta que alguien agregue una ancla a mano. Sin
//! anclas el motor nunca dice «válido» —fail-safe, decisión del usuario—. No se
//! siembra ninguna lista por omisión.
//!
//! Una fila por ancla, con la **huella SHA-256 del DER** como clave única:
//! agregar la misma ancla dos veces no la duplica (upsert por `fingerprint`,
//! `DO NOTHING`). El `subject_dn` y el `spki` se derivan del certificado al
//! agregarlo, para que el motor empareje emisor con ancla y verifique la firma
//! de un certificado emitido por ella sin reparsear el DER en cada paso.
//!
//! No lleva `account_id`: hay una base por cuenta, así que un `ClearStore` o
//! quitar la cuenta se lleva las anclas con la base (como el peerstate PGP, V14).
// El motor de verificación (vasak-mail#100) consume estas anclas; hasta que esté
// cableado, el chequeo de código muerto podría marcar las lecturas. Mismo criterio
// que `pgp_peer` y `smime_key`.
#![cfg_attr(not(test), allow(dead_code))]

use std::fmt::Write as _;

use der::{Decode, Encode};
use sha2::{Digest, Sha256};
use x509_cert::Certificate;

use super::{classify, Store, StoreError};

/// Lo que se muestra de una ancla, sin tocar nada sensible (todo es público):
/// la huella SHA-256 del DER en hexadecimal, el `Subject` legible (RFC 4514, o
/// el DN en hexadecimal si el certificado no se puede reparsear) y el
/// vencimiento (`not_after`, RFC 3339).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmimeAnchorInfo {
    pub fingerprint: String,
    pub subject: String,
    pub not_after: String,
}

impl Store {
    /// Los certificados ancla en DER, en orden de inserción. Es lo que el motor
    /// de verificación consume para armar la cadena. **Vacío por defecto**: sin
    /// anclas no hay con qué confiar.
    pub fn smime_trust_anchors(&self) -> rusqlite::Result<Vec<Vec<u8>>> {
        let mut statement = self
            .connection
            .prepare("SELECT certificate FROM smime_trust_anchors ORDER BY id")?;
        let rows = statement.query_map([], |row| row.get::<_, Vec<u8>>(0))?;
        rows.collect()
    }

    /// Agrega un certificado ancla a partir de su DER. Lo parsea para derivar el
    /// `Subject`, el `SubjectPublicKeyInfo` y la huella SHA-256; si no parsea,
    /// [`StoreError::InvalidArgument`]. Devuelve `true` si se insertó y `false`
    /// si ya estaba (misma huella): agregar dos veces la misma ancla no la
    /// duplica.
    pub fn add_smime_trust_anchor(&mut self, cert_der: &[u8]) -> Result<bool, StoreError> {
        let certificate = Certificate::from_der(cert_der).map_err(|e| {
            StoreError::InvalidArgument(format!("el certificado no es DER X.509 válido: {e}"))
        })?;
        let subject_dn = certificate.tbs_certificate.subject.to_der().map_err(|e| {
            StoreError::InvalidArgument(format!("el Subject no se pudo serializar: {e}"))
        })?;
        let spki = certificate
            .tbs_certificate
            .subject_public_key_info
            .to_der()
            .map_err(|e| {
                StoreError::InvalidArgument(format!("la clave pública no se pudo serializar: {e}"))
            })?;
        let fingerprint = hex_lower(&Sha256::digest(cert_der));
        let added_at = now_epoch_seconds();

        let changed = self
            .connection
            .execute(
                "INSERT INTO smime_trust_anchors
                     (subject_dn, spki, certificate, fingerprint, added_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT (fingerprint) DO NOTHING",
                rusqlite::params![subject_dn, spki, cert_der, fingerprint, added_at],
            )
            .map_err(classify)?;
        Ok(changed > 0)
    }

    /// Borra la ancla de una huella. `true` si borró una fila, `false` si no
    /// había ninguna con esa huella.
    pub fn remove_smime_trust_anchor(&mut self, fingerprint: &str) -> rusqlite::Result<bool> {
        let changed = self.connection.execute(
            "DELETE FROM smime_trust_anchors WHERE fingerprint = ?1",
            rusqlite::params![fingerprint],
        )?;
        Ok(changed > 0)
    }

    /// Las anclas para mostrar: huella, `Subject` legible y vencimiento, en orden
    /// de inserción. **Vacío por defecto.**
    pub fn list_smime_trust_anchors(&self) -> rusqlite::Result<Vec<SmimeAnchorInfo>> {
        let mut statement = self.connection.prepare(
            "SELECT fingerprint, subject_dn, certificate FROM smime_trust_anchors ORDER BY id",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, Vec<u8>>(2)?,
            ))
        })?;
        let mut anchors = Vec::new();
        for row in rows {
            let (fingerprint, subject_dn, certificate) = row?;
            let (subject, not_after) = describe(&certificate, &subject_dn);
            anchors.push(SmimeAnchorInfo {
                fingerprint,
                subject,
                not_after,
            });
        }
        Ok(anchors)
    }
}

/// El `Subject` y el vencimiento de un ancla, para mostrar. Si el certificado se
/// puede reparsear, el `Subject` sale en RFC 4514 y `not_after` en RFC 3339; si
/// no (no debería pasar: se validó al agregarlo), el `Subject` cae al DN en
/// hexadecimal y el vencimiento queda vacío.
fn describe(cert_der: &[u8], subject_dn: &[u8]) -> (String, String) {
    match Certificate::from_der(cert_der) {
        Ok(cert) => {
            let subject = cert.tbs_certificate.subject.to_string();
            let secs = cert
                .tbs_certificate
                .validity
                .not_after
                .to_unix_duration()
                .as_secs();
            let not_after = chrono::DateTime::<chrono::Utc>::from_timestamp(secs as i64, 0)
                .map(|dt| dt.to_rfc3339())
                .unwrap_or_default();
            (subject, not_after)
        }
        Err(_) => (hex_lower(subject_dn), String::new()),
    }
}

/// La hora de ahora en segundos epoch UTC. Antes de 1970 (reloj hacia atrás): 0.
fn now_epoch_seconds() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// Hexadecimal en minúscula, sin depender del crate `hex`.
fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    //! El almacén de anclas S/MIME (migración V22), escrito por `qa`: nace vacío,
    //! agrega sin duplicar por huella, quita por huella, rechaza lo que no es un
    //! certificado, y entrega los DER que el motor de verificación consume.

    use super::super::contacts::tests::open_store;
    use super::super::paths::tests::TempDir;
    use super::*;

    const CA: &[u8] = include_bytes!("../../tests/fixtures/smime/trust/ca.der");
    const CA_EC: &[u8] = include_bytes!("../../tests/fixtures/smime/trust/ca-ec.der");

    fn fingerprint(der: &[u8]) -> String {
        Sha256::digest(der)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    #[test]
    fn el_almacen_de_anclas_nace_vacio() {
        let temp = TempDir::new("anclas-vacio");
        let store = open_store(&temp);
        assert!(store.smime_trust_anchors().unwrap().is_empty());
        assert!(store.list_smime_trust_anchors().unwrap().is_empty());
    }

    #[test]
    fn una_ancla_agregada_se_lista_con_huella_subject_y_vencimiento() {
        let temp = TempDir::new("anclas-listar");
        let mut store = open_store(&temp);
        assert!(store.add_smime_trust_anchor(CA).unwrap());

        let listed = store.list_smime_trust_anchors().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].fingerprint, fingerprint(CA));
        assert_eq!(listed[0].subject, "CN=VasakOS Test SMIME Root");
        assert_eq!(listed[0].not_after, "2046-01-01T00:00:00+00:00");
        // Y es lo que consume el motor: el DER tal cual.
        assert_eq!(store.smime_trust_anchors().unwrap(), vec![CA.to_vec()]);
    }

    #[test]
    fn agregar_el_mismo_cert_dos_veces_no_lo_duplica() {
        let temp = TempDir::new("anclas-duplicado");
        let mut store = open_store(&temp);
        assert!(store.add_smime_trust_anchor(CA).unwrap());
        assert!(
            !store.add_smime_trust_anchor(CA).unwrap(),
            "misma huella: no inserta"
        );
        assert_eq!(store.list_smime_trust_anchors().unwrap().len(), 1);
        assert_eq!(store.smime_trust_anchors().unwrap().len(), 1);
    }

    #[test]
    fn las_anclas_salen_en_orden_de_insercion() {
        let temp = TempDir::new("anclas-orden");
        let mut store = open_store(&temp);
        store.add_smime_trust_anchor(CA_EC).unwrap();
        store.add_smime_trust_anchor(CA).unwrap();
        assert_eq!(
            store.smime_trust_anchors().unwrap(),
            vec![CA_EC.to_vec(), CA.to_vec()]
        );
    }

    #[test]
    fn quitar_por_huella_borra_solo_esa_ancla() {
        let temp = TempDir::new("anclas-quitar");
        let mut store = open_store(&temp);
        store.add_smime_trust_anchor(CA).unwrap();
        store.add_smime_trust_anchor(CA_EC).unwrap();

        assert!(store.remove_smime_trust_anchor(&fingerprint(CA)).unwrap());
        assert_eq!(store.smime_trust_anchors().unwrap(), vec![CA_EC.to_vec()]);
        assert!(
            !store.remove_smime_trust_anchor(&fingerprint(CA)).unwrap(),
            "ya no estaba"
        );
        assert!(!store.remove_smime_trust_anchor("no-es-una-huella").unwrap());
        assert_eq!(store.smime_trust_anchors().unwrap().len(), 1);
    }

    #[test]
    fn un_der_que_no_es_un_certificado_se_rechaza_y_no_guarda_nada() {
        let temp = TempDir::new("anclas-ilegible");
        let mut store = open_store(&temp);
        for bad in [&b""[..], b"no soy un certificado", &CA[..40]] {
            let error = store.add_smime_trust_anchor(bad).unwrap_err();
            assert!(
                matches!(error, StoreError::InvalidArgument(_)),
                "dio {error:?}"
            );
        }
        assert!(store.smime_trust_anchors().unwrap().is_empty());
    }

    /// De punta a punta entre el almacén y el motor: lo que se guarda es lo que
    /// hace cerrar la cadena, y quitarlo la vuelve a abrir (sin ancla, no hay
    /// «válido»).
    #[test]
    fn las_anclas_del_almacen_son_las_que_deciden_la_confianza() {
        use crate::smime_sign::test_support::*;
        use crate::smime_sign::{verify_message_with_from_trusted, TrustAnchor, Verification};

        let from = "confiable@vasak.test";
        let message = sign(
            include_bytes!("../../tests/fixtures/smime/trust/hoja-cadena.p12"),
            &draft(from, "hola"),
        )
        .message;
        let verdict = |store: &Store| {
            let anchors = TrustAnchor::from_ders(&store.smime_trust_anchors().unwrap());
            verify_message_with_from_trusted(message.as_bytes(), from, &anchors)
        };

        let temp = TempDir::new("anclas-motor");
        let mut store = open_store(&temp);
        assert_eq!(verdict(&store), Verification::SignedUntrusted(from.into()));
        store.add_smime_trust_anchor(CA).unwrap();
        assert_eq!(verdict(&store), Verification::SignedTrusted(from.into()));
        store.remove_smime_trust_anchor(&fingerprint(CA)).unwrap();
        assert_eq!(verdict(&store), Verification::SignedUntrusted(from.into()));
    }
}
