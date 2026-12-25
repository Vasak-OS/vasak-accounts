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

use super::lifecycle::EMAIL_AREA;
use super::{bump_generation, classify, read_generation, Store, StoreError, SMIME_ANCHOR_AREA};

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

    /// ¿Hay al menos un ancla? Barato: no trae ningún certificado, sólo pregunta
    /// si existe una fila. Lo usa el gate de borrado de `vasak-accounts#198` para
    /// decidir, bajo la cerradura del almacén, si un reset sin `store.email`
    /// destruiría configuración de confianza S/MIME.
    pub fn has_smime_trust_anchors(&self) -> rusqlite::Result<bool> {
        self.connection
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM smime_trust_anchors)",
                [],
                |row| row.get::<_, i64>(0),
            )
            .map(|exists| exists != 0)
    }

    /// La **generación del conjunto de anclas S/MIME**: un contador dedicado que
    /// sube con cada `remove` que borra un ancla (ver [`SMIME_ANCHOR_AREA`]). El
    /// `add` **no** la mueve: agregar es monótono y no puede volver rancio un
    /// veredicto (ver [`Self::add_smime_trust_anchor`]). El lote de sync la lee
    /// **junto** al snapshot de anclas (atómicamente, en el mismo préstamo del
    /// almacén) y la re-chequea bajo el lock al escribir: si cambió, un ancla se
    /// quitó mientras bajaban los cuerpos y el lote re-degrada los veredictos que
    /// verificó contra el conjunto ya obsoleto (ver `Store::store_opened`). Nace
    /// en `0`.
    pub fn smime_anchor_generation(&self) -> Result<u64, StoreError> {
        read_generation(&self.connection, SMIME_ANCHOR_AREA)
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

        // Agregar un ancla **no** invalida los veredictos guardados ni sube la
        // generación dedicada de anclas: la confianza es **monótona** en el conjunto
        // (A–D de #100 no dependen de las *otras* anclas), así que un `smime_status = 1`
        // ya guardado sigue siendo cierto —el ancla que lo cerró sigue estando— y un
        // lote de sync en vuelo que tomó su snapshot *antes* de este agregado sólo pudo
        // ser **más** conservador (verificó contra un subconjunto): cualquier `1` que
        // escriba cierra también contra el conjunto mayor. Agregar nunca produce un
        // «válido» rancio, así que no hay ventana TOCTOU que cerrar de este lado.
        //
        // Por eso la generación sube **sólo al quitar** (ver
        // [`Self::remove_smime_trust_anchor`]): subirla también al agregar haría que un
        // `add` que corre a la par de un lote degrade —vía el re-chequeo de
        // `store_opened`— todos los `smime_status = 1` de la cuenta, un falso negativo
        // **permanente** (el sync de rutina no recomputa cuerpos ya guardados) y sin
        // ninguna ganancia de seguridad. Es la misma decisión remove-only de #204 (#197).
        // Como el crudo firmado no se persiste, tampoco se puede subir `0 → 1` acá un
        // mensaje que *ahora* cerraría contra la ancla nueva: eso queda para un re-fetch.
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
    ///
    /// Quitar un ancla puede sacar la que hacía cerrar la cadena de una firma, así
    /// que **invalida** los veredictos de confianza guardados: en la **misma
    /// transacción** que el `DELETE`, todo `smime_status = 1` («válido») se baja a
    /// `0` («firmado, no verificado») —el firmante y el cifrado se conservan—. Es
    /// **fail-safe**: sólo degrada, nunca sube a «válido» (no está el crudo firmado
    /// para rehacer la cadena acá, y el sync de rutina no recomputa cuerpos ya
    /// guardados). La invalidación es a propósito **sobre-amplia** —degrada *todos*
    /// los `1`, no sólo los que colgaban del ancla quitada— porque no se guarda de
    /// qué ancla dependía cada veredicto: sólo produce falsos negativos, nunca un
    /// «válido» rancio (decisión #2). Si degradó alguna fila, sube la generación
    /// del área de correo y lo anota para que salga un `Changed` y la ventana
    /// refresque. Además, siempre que se borró una fila, sube la **generación
    /// dedicada del conjunto de anclas** ([`SMIME_ANCHOR_AREA`]), que cierra la
    /// ventana TOCTOU con un lote de sync en vuelo (ver `Store::store_opened`).
    pub fn remove_smime_trust_anchor(&mut self, fingerprint: &str) -> Result<bool, StoreError> {
        let transaction = self.connection.transaction().map_err(classify)?;
        let changed = transaction
            .execute(
                "DELETE FROM smime_trust_anchors WHERE fingerprint = ?1",
                rusqlite::params![fingerprint],
            )
            .map_err(classify)?;
        let generation = if changed > 0 {
            // El conjunto de anclas cambió: sube su generación dedicada **siempre**
            // que se borró una fila, aunque esta vez no haya veredictos «válido» que
            // degradar. Así un lote de sync en vuelo que verificó contra el snapshot
            // anterior la verá cambiada al escribir y re-degradará (cierra la ventana
            // TOCTOU; ver `Store::store_opened`). No es `EMAIL_AREA` ni se anuncia.
            bump_generation(&transaction, SMIME_ANCHOR_AREA)?;
            let invalidated = transaction
                .execute(
                    "UPDATE message_bodies SET smime_status = 0 WHERE smime_status = 1",
                    [],
                )
                .map_err(classify)?;
            if invalidated > 0 {
                Some(bump_generation(&transaction, EMAIL_AREA)?)
            } else {
                None
            }
        } else {
            None
        };
        transaction.commit().map_err(classify)?;
        if let Some(generation) = generation {
            self.note_change(EMAIL_AREA, generation);
        }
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

    // ---- Invalidación de veredictos al quitar un ancla (vasak-accounts#197) ----

    use super::super::email::{MailboxListing, MailboxRole, MessageBodyRow, MessageOp, MessageRow};

    /// Siembra un mensaje con un cuerpo de veredicto S/MIME dado y devuelve su id.
    /// Vacía los cambios anotados por la siembra, para que las pruebas midan sólo lo
    /// que hace el ancla.
    fn seed_body(
        store: &mut Store,
        uid: u64,
        smime_status: Option<i64>,
        smime_not_after: Option<i64>,
    ) -> i64 {
        store
            .upsert_mailboxes(&[MailboxListing {
                name: "INBOX".into(),
                display_name: "Bandeja".into(),
                role: MailboxRole::Inbox,
            }])
            .unwrap();
        let mailbox_id = store.mailboxes().unwrap()[0].id;
        store
            .apply_messages(
                vec![MessageOp::Upsert(Box::new(MessageRow {
                    mailbox_id,
                    uid,
                    message_id: Some(format!("<m{uid}@x>")),
                    from_addr: "ana@x.com".into(),
                    to_addrs: "yo@x.com".into(),
                    cc_addrs: "".into(),
                    bcc_addrs: "".into(),
                    reply_to: None,
                    subject: "firmado".into(),
                    date_ts: 1000,
                    sort_key: 1000,
                    flags_seen: false,
                    flags_answered: false,
                    flags_flagged: false,
                    flags_draft: false,
                    flags_deleted: false,
                    has_attachments: false,
                    size: 100,
                }))],
                mailbox_id,
            )
            .unwrap();
        let message_id = store
            .connection
            .query_row(
                "SELECT id FROM messages WHERE mailbox_id = ?1 AND uid = ?2",
                rusqlite::params![mailbox_id, uid as i64],
                |row| row.get::<_, i64>(0),
            )
            .unwrap();
        store
            .upsert_message_body(MessageBodyRow {
                message_id,
                text_body: Some("cuerpo".into()),
                html_body: None,
                truncated: false,
                smime_status,
                smime_signer: Some("ana@x.com".into()),
                smime_not_after,
                smime_encrypted: Some(1),
                pgp_status: None,
                pgp_signer: None,
                pgp_encrypted: None,
                auth_spf: None,
                auth_dkim: None,
                auth_dmarc: None,
                auth_authserv_id: None,
            })
            .unwrap();
        store.take_changes();
        message_id
    }

    fn raw_status(store: &Store, message_id: i64) -> Option<i64> {
        store
            .connection
            .query_row(
                "SELECT smime_status FROM message_bodies WHERE message_id = ?1",
                [message_id],
                |row| row.get(0),
            )
            .unwrap()
    }

    #[test]
    fn quitar_un_ancla_degrada_el_veredicto_valido_y_conserva_firmante_y_cifrado() {
        let temp = TempDir::new("anclas-quitar-degrada");
        let mut store = open_store(&temp);
        let id = seed_body(&mut store, 1, Some(1), None);
        store.add_smime_trust_anchor(CA).unwrap();
        store.take_changes();

        let before = store.get_message(id).unwrap().unwrap().smime.unwrap();
        assert!(before.valid, "de partida está válido");

        assert!(store.remove_smime_trust_anchor(&fingerprint(CA)).unwrap());

        assert_eq!(raw_status(&store, id), Some(0));
        let after = store.get_message(id).unwrap().unwrap().smime.unwrap();
        assert!(!after.valid, "sin el ancla ya no es válido");
        assert_eq!(after.signer.as_deref(), Some("ana@x.com"));
        assert!(after.encryption.is_some(), "el cifrado se conserva");
    }

    #[test]
    fn quitar_un_ancla_que_degrada_anuncia_un_cambio_del_area_de_correo() {
        let temp = TempDir::new("anclas-quitar-cambio");
        let mut store = open_store(&temp);
        seed_body(&mut store, 1, Some(1), None);
        store.add_smime_trust_anchor(CA).unwrap();
        store.take_changes();
        let before = super::super::read_generation(&store.connection, EMAIL_AREA).unwrap();

        store.remove_smime_trust_anchor(&fingerprint(CA)).unwrap();

        let changes = store.take_changes();
        assert_eq!(changes.len(), 1, "dio {changes:?}");
        assert_eq!(changes[0].0, EMAIL_AREA);
        assert!(changes[0].1 > before, "la generación tiene que subir");
    }

    #[test]
    fn quitar_una_huella_inexistente_no_degrada_ni_anuncia_nada() {
        let temp = TempDir::new("anclas-quitar-inexistente");
        let mut store = open_store(&temp);
        let id = seed_body(&mut store, 1, Some(1), None);
        store.add_smime_trust_anchor(CA).unwrap();
        store.take_changes();

        assert!(!store.remove_smime_trust_anchor("no-es-una-huella").unwrap());

        assert_eq!(raw_status(&store, id), Some(1));
        assert!(store.take_changes().is_empty());
    }

    #[test]
    fn quitar_un_ancla_sin_veredictos_validos_guardados_no_anuncia_nada() {
        let temp = TempDir::new("anclas-quitar-sin-validos");
        let mut store = open_store(&temp);
        let id = seed_body(&mut store, 1, Some(0), None);
        store.add_smime_trust_anchor(CA).unwrap();
        store.take_changes();

        assert!(store.remove_smime_trust_anchor(&fingerprint(CA)).unwrap());

        assert_eq!(raw_status(&store, id), Some(0));
        assert!(store.take_changes().is_empty());
    }

    #[test]
    fn agregar_un_ancla_no_degrada_el_veredicto_ni_anuncia_cambios() {
        let temp = TempDir::new("anclas-agregar-no-invalida");
        let mut store = open_store(&temp);
        let id = seed_body(&mut store, 1, Some(1), None);

        assert!(store.add_smime_trust_anchor(CA).unwrap());

        assert_eq!(raw_status(&store, id), Some(1));
        assert!(store.get_message(id).unwrap().unwrap().smime.unwrap().valid);
        assert!(store.take_changes().is_empty());
    }

    // ---- Ventana TOCTOU entre el snapshot de anclas y la escritura (vasak-accounts#205) ----

    /// La fila de cuerpo que un lote de sync escribiría: veredicto dado, sin más.
    fn batch_body(message_id: i64, smime_status: Option<i64>) -> MessageBodyRow {
        MessageBodyRow {
            message_id,
            text_body: Some("cuerpo".into()),
            html_body: None,
            truncated: false,
            smime_status,
            smime_signer: Some("ana@x.com".into()),
            smime_not_after: None,
            smime_encrypted: None,
            pgp_status: None,
            pgp_signer: None,
            pgp_encrypted: None,
            auth_spf: None,
            auth_dkim: None,
            auth_dmarc: None,
            auth_authserv_id: None,
        }
    }

    #[test]
    fn un_lote_con_snapshot_rancio_no_deja_un_valido_si_se_quito_un_ancla_en_la_ventana() {
        let temp = TempDir::new("anclas-toctou-rancio");
        let mut store = open_store(&temp);
        let id = seed_body(&mut store, 1, None, None);
        store.add_smime_trust_anchor(CA).unwrap();
        // El lote toma su snapshot: anclas + generación.
        let snapshot_generation = store.smime_anchor_generation().unwrap();
        // El lote verificó contra ese snapshot y calculó «válido».
        let opened = vec![(batch_body(id, Some(1)), Vec::new())];
        // Durante la descarga sin lock, alguien quita el ancla.
        assert!(store.remove_smime_trust_anchor(&fingerprint(CA)).unwrap());
        assert!(store.smime_anchor_generation().unwrap() > snapshot_generation);

        store
            .store_opened(opened, Some(snapshot_generation))
            .unwrap();

        assert_eq!(
            raw_status(&store, id),
            Some(0),
            "el veredicto «válido» contra un ancla ya quitada no puede sobrevivir"
        );
    }

    #[test]
    fn un_ancla_agregada_en_la_ventana_no_degrada_el_veredicto_del_lote() {
        let temp = TempDir::new("anclas-toctou-agregar");
        let mut store = open_store(&temp);
        let id = seed_body(&mut store, 1, None, None);
        let snapshot_generation = store.smime_anchor_generation().unwrap();
        let opened = vec![(batch_body(id, Some(1)), Vec::new())];
        assert!(store.add_smime_trust_anchor(CA).unwrap());

        store
            .store_opened(opened, Some(snapshot_generation))
            .unwrap();

        // Agregar es monótono: nunca vuelve rancio un «válido». No se degrada de más.
        assert_eq!(raw_status(&store, id), Some(1));
    }

    #[test]
    fn un_snapshot_ausente_no_revalida_ni_degrada_los_veredictos_cacheados() {
        let temp = TempDir::new("anclas-toctou-sin-snapshot");
        let mut store = open_store(&temp);
        let cached = seed_body(&mut store, 1, Some(1), None);
        let id = seed_body(&mut store, 2, None, None);
        // La generación dedicada queda en un valor distinto de 0.
        store.add_smime_trust_anchor(CA).unwrap();
        store.remove_smime_trust_anchor(&fingerprint(CA)).unwrap();
        // Re-sembrar un válido cacheado: el remove anterior degradó el primero.
        store
            .upsert_message_body(batch_body(cached, Some(1)))
            .unwrap();
        assert_ne!(store.smime_anchor_generation().unwrap(), 0);
        let opened = vec![(batch_body(id, Some(0)), Vec::new())];

        // Falló la lectura del snapshot: no hay evidencia de que cambiaran las anclas.
        store.store_opened(opened, None).unwrap();

        assert_eq!(raw_status(&store, cached), Some(1));
    }

    #[test]
    fn un_lote_sin_cambios_de_anclas_en_la_ventana_conserva_su_veredicto_valido() {
        let temp = TempDir::new("anclas-toctou-control");
        let mut store = open_store(&temp);
        let id = seed_body(&mut store, 1, None, None);
        store.add_smime_trust_anchor(CA).unwrap();
        let snapshot_generation = store.smime_anchor_generation().unwrap();
        let opened = vec![(batch_body(id, Some(1)), Vec::new())];

        store
            .store_opened(opened, Some(snapshot_generation))
            .unwrap();

        assert_eq!(raw_status(&store, id), Some(1));
    }

    #[test]
    fn la_generacion_de_anclas_nace_en_cero() {
        let temp = TempDir::new("anclas-gen-cero");
        let store = open_store(&temp);
        assert_eq!(store.smime_anchor_generation().unwrap(), 0);
    }

    #[test]
    fn agregar_un_ancla_no_mueve_la_generacion_dedicada() {
        let temp = TempDir::new("anclas-gen-agregar");
        let mut store = open_store(&temp);
        let g0 = store.smime_anchor_generation().unwrap();

        assert!(store.add_smime_trust_anchor(CA).unwrap());
        assert_eq!(store.smime_anchor_generation().unwrap(), g0);

        assert!(store.add_smime_trust_anchor(CA_EC).unwrap());
        assert_eq!(store.smime_anchor_generation().unwrap(), g0);
    }

    #[test]
    fn quitar_un_ancla_sube_la_generacion_y_una_huella_inexistente_no() {
        let temp = TempDir::new("anclas-gen-quitar");
        let mut store = open_store(&temp);
        store.add_smime_trust_anchor(CA).unwrap();
        let g1 = store.smime_anchor_generation().unwrap();

        assert!(!store.remove_smime_trust_anchor("no-es-una-huella").unwrap());
        assert_eq!(store.smime_anchor_generation().unwrap(), g1);

        assert!(store.remove_smime_trust_anchor(&fingerprint(CA)).unwrap());
        assert!(store.smime_anchor_generation().unwrap() > g1);
    }

    #[test]
    fn la_generacion_de_anclas_es_independiente_de_la_del_area_de_correo() {
        let temp = TempDir::new("anclas-gen-independiente");
        let mut store = open_store(&temp);
        let email_before = super::super::read_generation(&store.connection, EMAIL_AREA).unwrap();

        store.add_smime_trust_anchor(CA).unwrap();

        // Agregar no anuncia nada del área de correo: sólo sube el contador dedicado.
        assert_eq!(
            super::super::read_generation(&store.connection, EMAIL_AREA).unwrap(),
            email_before
        );
        assert!(store.take_changes().is_empty());
    }

    // ---- Re-evaluación al abrir por vencimiento (vasak-accounts#197) ----

    #[test]
    fn abrir_un_mensaje_valido_con_el_cert_vencido_lo_sirve_como_no_verificado() {
        let temp = TempDir::new("anclas-vencido-al-abrir");
        let mut store = open_store(&temp);
        // 1_000_000_000 = 2001: siempre vencido frente al reloj real.
        let id = seed_body(&mut store, 1, Some(1), Some(1_000_000_000));

        let smime = store.get_message(id).unwrap().unwrap().smime.unwrap();

        assert!(!smime.valid);
        assert_eq!(smime.signer.as_deref(), Some("ana@x.com"));
        // Es una lectura: lo guardado no se toca.
        assert_eq!(raw_status(&store, id), Some(1));
    }

    #[test]
    fn abrir_un_mensaje_valido_con_el_cert_vigente_lo_sigue_sirviendo_como_valido() {
        let temp = TempDir::new("anclas-vigente-al-abrir");
        let mut store = open_store(&temp);
        // 4_102_444_800 = 2100: nunca vencido frente al reloj real.
        let id = seed_body(&mut store, 1, Some(1), Some(4_102_444_800));

        let smime = store.get_message(id).unwrap().unwrap().smime.unwrap();

        assert!(smime.valid);
        assert_eq!(smime.signer.as_deref(), Some("ana@x.com"));
    }

    #[test]
    fn el_vencimiento_guardado_se_persiste_y_sin_vencimiento_no_se_degrada() {
        let temp = TempDir::new("anclas-vencimiento-persiste");
        let mut store = open_store(&temp);
        let con = seed_body(&mut store, 1, Some(1), Some(4_102_444_800));
        let sin = seed_body(&mut store, 2, Some(1), None);
        let leer = |store: &Store, id: i64| -> Option<i64> {
            store
                .connection
                .query_row(
                    "SELECT smime_not_after FROM message_bodies WHERE message_id = ?1",
                    [id],
                    |row| row.get(0),
                )
                .unwrap()
        };
        assert_eq!(leer(&store, con), Some(4_102_444_800));
        assert_eq!(leer(&store, sin), None);
        assert!(
            store
                .get_message(sin)
                .unwrap()
                .unwrap()
                .smime
                .unwrap()
                .valid
        );
    }
}
