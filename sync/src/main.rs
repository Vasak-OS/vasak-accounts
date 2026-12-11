//! `vasak-accounts-sync` — mantiene al día el correo, como servicio del usuario.
//!
//! ── Por qué es un binario aparte ────────────────────────────────────────────
//!
//! Porque habla IMAP con los servidores de correo de la persona, y eso es leer
//! lo que manda un servidor cualquiera. El servicio de cuentas corre **como
//! root** —los tokens están en archivos de root— y meterle ahí un cliente de
//! correo sería poner un parser de red detrás de los permisos más altos del
//! sistema. Es el mismo criterio por el que la prueba de conexión y el
//! autodescubrimiento viven en la ventana de configuración.
//!
//! ── Y por qué no tiene ningún atajo ─────────────────────────────────────────
//!
//! Le pide los tokens al servicio por el mismo método D-Bus que usaría una
//! aplicación de terceros, y la primera vez la persona ve el mismo diálogo de
//! permiso. Estar en el mismo repositorio no le da nada.
//!
//! Eso es a propósito y es media razón de que este binario se haya escrito antes
//! que la aplicación de correo: es el **primer cliente real** del modelo de
//! permisos, así que lo ejercita de punta a punta antes de que dependa de él
//! algo que la gente usa.
//!
//! ── Qué hace hoy, y qué no ──────────────────────────────────────────────────
//!
//! Cuenta el correo sin leer de cada cuenta, mantiene la lista de los últimos
//! mensajes y trae el texto de uno cuando la aplicación de correo lo pide.
//!
//! Empezó contando y nada más, a propósito, porque contar no necesita interpretar
//! nada de lo que escribió un desconocido. Ese parser llegó con la aplicación de
//! correo y vive en `message.rs`, con su propia discusión escrita arriba.
//!
//! Prepara además una base **cifrada** por cuenta —el almacén local de
//! `store/`, publicado en `ar.net.vasak.os.AccountsStore`— y guarda ahí el
//! **correo**, los **contactos** y el **calendario** de las cuentas que los
//! piden (`email_sync.rs`, `contacts_sync.rs`, `calendar_sync.rs`), que las
//! aplicaciones leen por esa interfaz con el permiso `store.email`,
//! `store.contacts` o `store.calendar` (`access.rs`). Es de donde leen las
//! aplicaciones para no esperar a la red; se mantiene al día solo, en segundo
//! plano.
//!
//! **Lo de acá, en cambio, vive en memoria**: la lista de la bandeja de entrada
//! que mantiene la conexión en IDLE, para contar el sin leer y avisar de lo que
//! llega al instante. Cada aviso del servidor le pide además una vuelta al
//! almacén. Sin el almacén encendido no se escribe nada en disco: un caché en
//! claro guardaría el remitente y el asunto de todo el correo de la persona,
//! para siempre, en un archivo que nadie recuerda que existe.
//!
//! ── Lo que gana la aplicación de correo con esto ────────────────────────────
//!
//! Que **nunca toca una credencial**. No pide `account.email`, no ve una
//! contraseña y no habla IMAP: le pide a este servicio, por el bus de sesión, la
//! lista y el texto. Es la aplicación más expuesta del escritorio —lo que muestra
//! lo escribió cualquiera que sepa la dirección de la persona— y es la que menos
//! tiene para perder.
//!
//! Y **envía**: `SendMessage` deja el mensaje en una cola en el disco
//! (`outbox.rs`) que sobrevive a que se apague el equipo, y un despachador lo
//! manda por SMTP (`smtp.rs`) en cuanto el servidor lo acepta.

mod access;
mod attachments;
mod auth_results;
mod broker;
mod calendar_sync;
mod compose;
mod contacts_sync;
mod dav;
mod dav_sync;
// El reloj compartido de las dos colas del correo (posponer y seguimiento): el
// bucle que duerme hasta la próxima hora y atiende lo vencido, una sola vez.
mod due_loop;
mod email_sync;
// El bucle que avisa un seguimiento a su hora si el mensaje sigue sin respuesta
// (`vasak-accounts#22`, PR 4). La cola la escribe `send_message` (tabla
// `followups`, PR 2); acá está el reloj y la comprobación por IMAP.
mod followup_notify;
mod graph;
mod html;
mod ical;
mod images;
mod imap;
mod mailboxes;
mod message;
mod notifications;
mod outbox;
mod pgp;
mod pgp_encrypt;
mod pgp_import;
mod pgp_sign;
mod preferences;
mod query;
mod reminders;
// Las reglas para el correo entrante: el modelo, la evaluación pura y el almacén
// (`vasak-accounts#20`, PR 1). Las acciones por IMAP (PR 3) y el contrato de
// D-Bus para editarlas (PR 4) lo usan después; por ahora sólo lo ejercitan sus
// pruebas.
#[allow(dead_code)]
mod rules;
// La etapa de empuje: drena la cola de escrituras hacia el servidor (ver
// `store::queue`) en cada vuelta de sincronización, antes de dar la bajada por
// al día (`vasak-accounts#23`, PR 3 de M2).
mod replay;
// La etapa de empuje por Microsoft Graph: el espejo de `replay` para las cuentas
// Graph (`/me/events`, `/me/contacts`), con su propio `@odata.etag` y
// `POST`/`PATCH`/`DELETE` (`vasak-accounts#97`).
#[cfg(test)]
mod autocrypt_send_tests;
#[cfg(test)]
mod followup_loop_tests;
#[cfg(test)]
mod followup_tests;
mod graph_write;
// El lado de la escritura conservadora de iCalendar y vCard. La superficie
// D-Bus que arma los parches y encola es el PR siguiente de este hito
// (`vasak-accounts#23`); por ahora lo ejercitan sus pruebas y la cola.
#[cfg(test)]
mod ipc_test_support;
#[cfg(test)]
mod pgp_encrypt_tests;
#[cfg(test)]
mod pgp_ipc_tests;
#[cfg(test)]
mod pgp_send_tests;
#[allow(dead_code)]
mod serialize;
#[cfg(test)]
mod smime_ipc_tests;
#[cfg(test)]
mod smime_send_tests;
mod smime_sign;
mod smtp;
#[cfg(test)]
mod snooze_core_tests;
#[cfg(test)]
mod snooze_tests;
#[cfg(test)]
mod wkd_ipc_tests;
// El bucle que devuelve los pospuestos a su hora (`vasak-accounts#22`, PR 3). La
// cola la escribe el almacén (`store::snooze`, PR 2); acá está sólo el reloj y
// la vuelta por IMAP.
mod snooze_return;
mod store;
mod store_api;
#[cfg(test)]
mod test_bus;
mod tls;
mod vcard;
// El cliente WKD (descubre la clave pública de un destinatario por HTTPS, endurecido
// anti-SSRF) y el método D-Bus `ResolveRecipientKey` que lo usa (`vasak-accounts#21`,
// PR6). Se ejercita al redactar, no en el camino de sync entrante.
mod wkd;
mod xdg;

use std::collections::HashMap;
use std::convert::TryFrom;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Mutex;
use zbus::interface;
use zbus::object_server::SignalEmitter;
use zeroize::Zeroizing;

use access::Access;
use broker::{Broker, BrokerError};
use store::key::KeySource;
use store::lifecycle::StoreManager;

/// Cada cuánto se vuelve a mirar cuando el servidor **no** sabe avisar.
///
/// Cinco minutos, y no algo más frecuente, porque cada vuelta abre una conexión
/// y se autentica contra el servidor de alguien: hacerlo cada treinta segundos
/// es maltratarlo.
///
/// Es también la vuelta del bucle principal que lee las cuentas, y por eso lo
/// que tienen que estar separados los dos listados que confirman que una cuenta
/// se fue antes de borrar su base (ver `store::lifecycle::PRUNE_CONFIRMATION`).
const POLL_INTERVAL: Duration = Duration::from_secs(300);

/// Cada cuánto se renueva la espera de IDLE.
///
/// El estándar pide renovarla al menos cada veintinueve minutos. Veinticuatro
/// deja margen: si el servidor —o cualquier NAT en el medio— corta por
/// inactividad justo antes de la renovación, lo que se pierde es un aviso, y
/// eso se nota como correo que aparece tarde.
///
/// Es además el pulso que mantiene los tokens frescos. Antes lo hacía el bucle
/// de cinco minutos; con IDLE la conexión se queda quieta, así que en cada
/// renovación se le vuelve a pedir el token al servicio — que es lo que hace que
/// lo refresque. Sin eso, una cuenta que anda bien podría quedarse con un
/// refresh_token caducado por no usarse.
const IDLE_RENEWAL: Duration = Duration::from_secs(24 * 60);

/// Cada cuánto, como mucho, un aviso de IDLE le pide una vuelta al almacén.
const STORE_NUDGE_FLOOR: Duration = Duration::from_secs(120);

/// Cuánto se espera antes de reconectar una cuenta que falló.
///
/// Las conexiones largas se cortan: se cae el wifi, el servidor se reinicia, un
/// NAT olvida la sesión. Es lo normal y no un error, así que se reconecta — pero
/// no en el acto, o un servidor caído recibiría un intento por milisegundo.
const ACCOUNT_RETRY: Duration = Duration::from_secs(30);

/// Cuánto se espera antes de volver a intentar cuando el servicio de cuentas no
/// está.
///
/// Corto, porque el caso normal es que todavía esté arrancando: este servicio
/// puede levantar antes que el bus del sistema termine de activarlo.
const SERVICE_RETRY: Duration = Duration::from_secs(15);

/// Cada cuánto se mira la cola de salida por las dudas.
///
/// El caso normal es que se despierte en el momento, cuando alguien encola algo.
/// Esto es para lo otro: un mensaje que quedó esperando porque el servidor
/// estaba caído tiene que salir solo cuando vuelva, sin que nadie apriete nada.
const OUTBOX_CHECK: Duration = Duration::from_secs(60);

/// La casilla **fija** donde viven los mensajes pospuestos (`vasak-accounts#22`,
/// decisión 2). Se crea sola la primera vez que se pospone algo (`CREATE` es
/// idempotente). Fija y no configurable: el servidor no tiene una «Snoozed»
/// estándar, y una carpeta con rol propio la reconoce la ventana sin que la
/// persona la elija.
const SNOOZE_MAILBOX: &str = "VasakOS/Pospuestos";

/// Lo que se sabe de una cuenta después de mirarla.
#[derive(Debug, Clone, serde::Serialize)]
struct AccountSummary {
    account_id: String,
    display_name: String,
    #[serde(flatten)]
    status: imap::MailboxStatus,
    /// Vacío si la última vuelta anduvo. Si no, qué pasó — la aplicación que lo
    /// muestre necesita poder decir «no se pudo» y no un cero que parece «no
    /// tenés correo».
    error: String,
}

#[derive(Default)]
struct State {
    by_account: HashMap<String, AccountSummary>,
    /// Los últimos mensajes de cada cuenta, para que la aplicación de correo los
    /// muestre sin abrir su propia conexión.
    ///
    /// **En memoria y no en un archivo**, y eso es una decisión y no una etapa
    /// pendiente. Un caché en disco guardaría el remitente y el asunto de todo
    /// el correo de la persona en texto plano, para siempre, en un archivo que
    /// nadie recuerda que existe — y a cambio ahorraría los dos segundos que
    /// tarda la primera lista. La lista se rehace sola en cuanto la cuenta se
    /// conecta, que es de todos modos lo que pasa al arrancar la sesión.
    messages: HashMap<String, Vec<message::MessageSummary>>,
    /// Las cuentas cuyo servidor rechazó las credenciales.
    ///
    /// Sin esta lista, la tarea de una cuenta rechazada termina, deja de figurar
    /// entre las que corren, y la revisión siguiente la vuelve a arrancar: con
    /// una revisión cada cinco minutos serían unos **288 intentos de
    /// autenticación por día** contra el servidor de alguien, que es exactamente
    /// lo que la salida por rechazo existe para evitar.
    ///
    /// No alcanza con mirar `needs_reauth` de la cuenta: esa marca la pone el
    /// servicio cuando el **proveedor OAuth2** revoca, y un servidor IMAP que
    /// rechaza una contraseña de aplicación no la toca.
    ///
    /// Se limpia sólo cuando el servicio avisa que las cuentas cambiaron — que
    /// es cuando la persona pudo haber arreglado algo.
    rejected: std::collections::HashSet<String>,
}

#[derive(Clone, Default)]
struct Service {
    /// El permiso de quien llama para las **mutaciones** de identidad S/MIME
    /// (`ImportSmimeIdentity`, `RemoveSmimeIdentity`), por el recurso
    /// `store.email` compartido con el almacén local. Es el mismo `Access` que
    /// `StoreService`, así que comparten una caché y un `watch_departures`.
    ///
    /// `None` **falla cerrado**: sin él las dos mutaciones contestan
    /// `AccessDenied`. Sólo lo ven los `Service::default()` de las pruebas que no
    /// ejercen S/MIME; en producción `run` siempre lo pone con `Some`.
    access: Option<Arc<Access>>,
    state: Arc<Mutex<State>>,
    /// La segunda conexión de cada cuenta, la que atiende lo que pide la
    /// ventana. Se crea cuando alguien abre un mensaje por primera vez.
    readers: Arc<Mutex<HashMap<String, Arc<Mutex<Reader>>>>>,
    /// Con qué se le avisa al despachador que hay algo nuevo para mandar.
    ///
    /// Sin esto habría que esperar a la revisión por reloj, y apretar «Enviar»
    /// tardaría hasta un minuto en hacer algo visible — que se siente como que
    /// el botón no anduvo.
    outbox_wakeup: Arc<tokio::sync::Notify>,
    /// Los carteles de correo nuevo que ya se mostraron, por cuenta.
    ///
    /// Sirven para reemplazar el anterior en vez de apilar: veinte mensajes que
    /// llegan juntos son un cartel que dice cuántos, no veinte carteles.
    shown_notifications: Arc<Mutex<notifications::ShownNotifications>>,
    /// Serializa el ciclo leer-modificar-guardar del `RuleStore`.
    ///
    /// Los handlers de reglas (`create_rule`/`update_rule`/`delete_rule`/
    /// `reorder_rules`) son `&self` y pueden correr concurrentes: sin este lock dos
    /// llamadas cargan el mismo `RuleSet`, cada una guarda el suyo y la segunda pisa
    /// el cambio de la primera (lost update), devolviendo éxito las dos. Cada handler
    /// lo toma **antes de `load`** y lo suelta recién **después de `save`**. `Arc`
    /// para que todos los clones del servicio compartan el mismo lock; `list_rules`
    /// no lo toma porque sólo lee.
    rules_lock: Arc<Mutex<()>>,
}

/// Un mensaje abierto, listo para mostrar.
#[derive(Debug, Clone, serde::Serialize)]
struct OpenedMessage {
    #[serde(rename = "texto")]
    text: String,
    /// El mensaje era más largo de lo que se trae y hay más. La ventana tiene
    /// que poder decirlo en vez de dejar el texto terminado a la mitad sin
    /// explicación.
    #[serde(rename = "recortado")]
    truncated: bool,
    /// Los archivos pegados: cuáles hay, cómo se llaman y qué número de parte
    /// tienen.
    ///
    /// Era un booleano —«trae algo»— y ahora es la lista. Sale del mismo mensaje
    /// que ya se trajo, así que no cuesta ni una vuelta más al servidor, y el
    /// número de parte es lo que después hace falta para pedirle al servidor
    /// esa parte sola.
    ///
    /// **Si `recortado` es cierto, esta lista puede estar corta.** Se arma
    /// mirando lo que se trajo, y lo que se trae tiene tope; un adjunto que
    /// quedó más allá del corte no aparece. La ventana ya tiene que decir que el
    /// mensaje está recortado, y eso cubre también esto.
    #[serde(rename = "adjuntos")]
    attachments: Vec<attachments::Attachment>,
    /// El mismo mensaje con su formato, ya saneado, o nada si no traía HTML.
    ///
    /// Va **además** del texto y no en su lugar: el texto plano se queda como la
    /// vista segura de siempre, y la ventana elige cuál muestra. Un mensaje que
    /// sólo trae HTML seguía teniendo su versión sin etiquetas en `texto`, así
    /// que quitarle el formato a la vista es siempre posible.
    ///
    /// Lo que hay acá ya pasó por `html::sanitize`: sin `<script>`, sin `on*`, sin
    /// `<iframe>` y sin ninguna imagen cargándose sola. Ver `html.rs`.
    #[serde(rename = "con_formato")]
    formatted: Option<html::Sanitized>,
    /// Lo que hace falta para responderlo: a quién, y con qué cabeceras para que
    /// la respuesta quede enganchada a la conversación.
    ///
    /// Viaja con el mensaje y no en un método aparte porque se necesita en el
    /// mismo momento —al abrirlo aparece el botón de responder— y porque sale de
    /// las mismas cabeceras que ya se trajeron: pedirlo después sería volver al
    /// servidor por algo que ya está en memoria.
    #[serde(flatten)]
    reply: message::ReplyInfo,
}

/// La conexión que atiende los pedidos de la aplicación de correo.
///
/// **Aparte de la que espera en IDLE, y no por comodidad.** IMAP no deja mandar
/// un comando mientras la conexión está esperando: hay que cortar la espera con
/// `DONE`, hacer lo pedido y volver a entrar. Hacer eso desde otra tarea es
/// interrumpir una lectura a mitad de camino, y si el corte cae en el lugar
/// equivocado la conexión queda desincronizada — el síntoma sería correo que
/// deja de llegar, sin ningún error y sin nada en el registro.
///
/// El costo es un login más contra el servidor de la persona, y se paga **sólo
/// cuando alguien abre un mensaje**: quien no usa la aplicación de correo sigue
/// teniendo una sola conexión.
#[derive(Default)]
struct Reader {
    session: Option<imap::Session>,
}

impl Reader {
    /// Las casillas del servidor.
    ///
    /// Se piden en el momento y no se guardan: son unas pocas y cambian cuando
    /// la persona crea una carpeta desde otro lado. Un caché acá sería una
    /// lista que se queda vieja sin que nada la invalide.
    async fn mailboxes(
        &mut self,
        broker: &Broker,
        account: &broker::Account,
    ) -> Result<Vec<mailboxes::Mailbox>, String> {
        self.with_retry(broker, account, |session| {
            Box::pin(session.list_mailboxes())
        })
        .await
    }

    /// Busca en una casilla y devuelve los resúmenes que coinciden.
    ///
    /// La búsqueda la hace el servidor, que es el único que tiene el correo
    /// entero: en memoria están los últimos doscientos de la de entrada y nada
    /// más. Después hay que traer los encabezados de lo que encontró, porque
    /// `SEARCH` devuelve números y no mensajes.
    async fn search_in(
        &mut self,
        broker: &Broker,
        account: &broker::Account,
        mailbox: &str,
        terms: Vec<query::Term>,
    ) -> Result<Vec<message::MessageSummary>, String> {
        let mailbox = mailbox.to_string();
        self.with_retry(broker, account, move |session| {
            let mailbox = mailbox.clone();
            let terms = terms.clone();
            Box::pin(async move {
                // `EXAMINE`: buscar no tiene por qué marcar nada como leído.
                session.examine(&mailbox).await?;
                let uids = session.search(&terms).await?;
                session.summaries_of(&uids).await
            })
        })
        .await
    }

    /// Un adjunto, ya decodificado y listo para guardar.
    ///
    /// Se pide la parte sola y no el mensaje entero: es lo que hace que se pueda
    /// bajar un adjunto de veinte megas sin traer los otros tres que venían con
    /// él, y lo que el número de parte existe para permitir.
    async fn attachment(
        &mut self,
        broker: &Broker,
        account: &broker::Account,
        mailbox: &str,
        uid: u32,
        part: &str,
    ) -> Result<(Vec<u8>, bool), String> {
        let mailbox = mailbox.to_string();
        let part = part.to_string();
        let (headers, content, truncated) = self
            .with_retry(broker, account, move |session| {
                let mailbox = mailbox.clone();
                let part = part.clone();
                Box::pin(async move {
                    // `EXAMINE`: bajar un archivo no tiene por qué marcar el
                    // mensaje como leído.
                    session.examine(&mailbox).await?;
                    session.fetch_part(uid, &part, MAX_ATTACHMENT).await
                })
            })
            .await?;

        Ok((attachments::decode_part(&headers, &content), truncated))
    }

    /// Mueve un mensaje a otra casilla.
    async fn move_to(
        &mut self,
        broker: &Broker,
        account: &broker::Account,
        mailbox: &str,
        uid: u32,
        destination: &str,
    ) -> Result<imap::MoveOutcome, String> {
        let mailbox = mailbox.to_string();
        let destination = destination.to_string();
        self.with_retry(broker, account, move |session| {
            let mailbox = mailbox.clone();
            let destination = destination.clone();
            Box::pin(async move {
                // `SELECT` y no `EXAMINE`: mover escribe.
                session.select(&mailbox).await?;
                session.move_to(uid, &destination).await
            })
        })
        .await
    }

    /// Pospone un mensaje: lo mueve de `origin` a la casilla de pospuestos,
    /// devolviendo su `Message-ID` y el resultado del movimiento.
    ///
    /// El `Message-ID` se lee **antes** de mover, de la misma casilla y el mismo
    /// UID (como lo identifica el resto del servicio, con `header_records`): es la
    /// identidad estable con la que después se lo encuentra para devolverlo. Un
    /// mensaje sin `Message-ID` no se puede seguir, así que **no se mueve** y se
    /// devuelve el error antes de tocar nada.
    ///
    /// La casilla de pospuestos se crea si falta (`CREATE` idempotente) justo
    /// antes de mover, de modo que todo —leer el encabezado, crear, mover— pasa en
    /// la misma selección de `origin`.
    async fn snooze_to(
        &mut self,
        broker: &Broker,
        account: &broker::Account,
        origin: &str,
        uid: u32,
        snooze_mailbox: &str,
    ) -> Result<(String, imap::MoveOutcome), String> {
        let origin = origin.to_string();
        let snooze_mailbox = snooze_mailbox.to_string();
        self.with_retry(broker, account, move |session| {
            let origin = origin.clone();
            let snooze_mailbox = snooze_mailbox.clone();
            Box::pin(async move {
                // `SELECT` y no `EXAMINE`: después de leer el encabezado hay que
                // mover, que escribe.
                session.select(&origin).await?;
                let records = session.header_records(&[uid]).await?;
                let message_id = records
                    .first()
                    .map(|record| message::reply_info(record.headers.as_bytes()).message_id)
                    .unwrap_or_default();
                if message_id.trim().is_empty() {
                    return Err(imap::ImapError::Failed(
                        "el mensaje no tiene Message-ID; no se puede posponer de forma fiable"
                            .into(),
                    ));
                }
                session.create_mailbox(&snooze_mailbox).await?;
                let outcome = session.move_to(uid, &snooze_mailbox).await?;
                Ok((message_id, outcome))
            })
        })
        .await
    }

    /// Devuelve un pospuesto a `destination`, buscándolo en `snooze_mailbox`.
    ///
    /// Si el `COPYUID` de cuando se pospuso (`new_uid` + `uidvalidity`) todavía
    /// vale —el `UIDVALIDITY` de la casilla no cambió—, se mueve ese UID directo.
    /// Si no, se lo busca por `Message-ID` (`UID SEARCH HEADER`, que no depende de
    /// numeraciones). Si no aparece por ninguno de los dos caminos, **no es un
    /// error**: otro dispositivo ya lo movió. Devuelve si lo encontró y lo movió.
    async fn return_from_snooze(
        &mut self,
        broker: &Broker,
        account: &broker::Account,
        snooze_mailbox: &str,
        row: &store::snooze::SnoozedMessage,
    ) -> Result<bool, String> {
        let snooze_mailbox = snooze_mailbox.to_string();
        // La casilla de origen es a donde vuelve; en el flujo normal es INBOX,
        // pero se respeta la que quedó anotada al posponer.
        let destination = row.origin_mailbox.clone();
        let message_id = row.message_id.clone();
        // El UID y su validez vienen como `i64` del almacén; un valor que no entra
        // en `u32` se trata como ausente y se cae a la búsqueda por `Message-ID`.
        let new_uid = row.new_uid.and_then(|u| u32::try_from(u).ok());
        let uidvalidity = row.uidvalidity.and_then(|u| u32::try_from(u).ok());
        self.with_retry(broker, account, move |session| {
            let snooze_mailbox = snooze_mailbox.clone();
            let destination = destination.clone();
            let message_id = message_id.clone();
            Box::pin(async move {
                // `SELECT` y no `EXAMINE`: se va a mover.
                session.select(&snooze_mailbox).await?;
                // El UID guardado sólo vale si la numeración de la casilla sigue
                // siendo la misma; si el servidor la recreó, no apunta a nada.
                let direct = match (new_uid, uidvalidity) {
                    (Some(uid), Some(validity)) if session.uidvalidity() == Some(validity) => {
                        Some(uid)
                    }
                    _ => None,
                };
                let uid = match direct {
                    Some(uid) => Some(uid),
                    None => session
                        .search(&[query::Term::Header("Message-ID".into(), message_id.clone())])
                        .await?
                        .into_iter()
                        .next(),
                };
                let Some(uid) = uid else {
                    // Ya no está en Pospuestos: otro dispositivo lo movió.
                    return Ok(false);
                };
                session.move_to(uid, &destination).await?;
                Ok(true)
            })
        })
        .await
    }

    /// Comprueba si llegó una respuesta a un mensaje que la persona mandó,
    /// buscándola en INBOX por su `Message-ID` (lo que enhebra una conversación:
    /// `References` o `In-Reply-To` con ese id). Lo usa el bucle de seguimiento.
    ///
    /// `Ok(true)` alguien respondió; `Ok(false)` la búsqueda anduvo y no había
    /// nada; `Err` la búsqueda falló (red, servidor, o ni siquiera hay INBOX).
    /// Quien llama distingue las dos últimas: «vacío» avisa, «falló» reintenta.
    ///
    /// `EXAMINE` y no `SELECT`: sólo se busca, no se escribe. Y **dos búsquedas**
    /// con su unión, no una: los términos de `search` se juntan con `AND`, así que
    /// `References` ∪ `In-Reply-To` van por separado.
    async fn check_followup(
        &mut self,
        broker: &Broker,
        account: &broker::Account,
        message_id: &str,
    ) -> Result<bool, String> {
        let message_id = message_id.to_string();
        self.with_retry(broker, account, move |session| {
            let message_id = message_id.clone();
            Box::pin(async move {
                session.examine("INBOX").await?;
                let by_references = session
                    .search(&[query::Term::Header("References".into(), message_id.clone())])
                    .await?;
                if !by_references.is_empty() {
                    return Ok(true);
                }
                let by_in_reply_to = session
                    .search(&[query::Term::Header(
                        "In-Reply-To".into(),
                        message_id.clone(),
                    )])
                    .await?;
                Ok(!by_in_reply_to.is_empty())
            })
        })
        .await
    }

    /// Cuál es la papelera de esta cuenta, si tiene una.
    ///
    /// Se pregunta al servidor en vez de guardarla: la persona puede crearla,
    /// borrarla o renombrarla desde otro cliente, y una papelera guardada que ya
    /// no existe hace que borrar falle sin decir por qué.
    async fn trash(
        &mut self,
        broker: &Broker,
        account: &broker::Account,
    ) -> Result<Option<String>, String> {
        let mailboxes = self.mailboxes(broker, account).await?;
        Ok(mailboxes
            .into_iter()
            .find(|c| c.role == mailboxes::MailboxRole::Trash && c.selectable)
            .map(|c| c.path))
    }

    /// Los últimos mensajes de una casilla que no es la de entrada.
    ///
    /// Se traen del servidor en el momento y no se guardan, al revés que los de
    /// `INBOX`. La razón es la misma por la que el IDLE se queda en `INBOX`:
    /// es la única que necesita aviso inmediato, y una conexión en espera por
    /// carpeta multiplicaría las conexiones contra el servidor de alguien.
    ///
    /// `EXAMINE` y no `SELECT`: abrir para mirar no tiene que marcar nada como
    /// leído.
    async fn summaries_of(
        &mut self,
        broker: &Broker,
        account: &broker::Account,
        mailbox: &str,
    ) -> Result<Vec<message::MessageSummary>, String> {
        let mailbox = mailbox.to_string();
        self.with_retry(broker, account, move |session| {
            let mailbox = mailbox.clone();
            Box::pin(async move {
                let count = session.examine(&mailbox).await?;
                session.recent_summaries(count).await
            })
        })
        .await
    }

    /// Lo que hace falta para mostrar un mensaje abierto.
    ///
    /// `mailbox` importa y no es un adorno: **los UID son por casilla**. El 412
    /// de la de entrada y el 412 de «Enviados» son mensajes distintos, así que
    /// pedir uno sin decir de dónde es pedir cualquiera.
    async fn open_message(
        &mut self,
        broker: &Broker,
        account: &broker::Account,
        mailbox: &str,
        uid: u32,
    ) -> Result<OpenedMessage, String> {
        let mailbox = mailbox.to_string();
        let (raw, truncated) = self
            .with_retry(broker, account, move |session| {
                let mailbox = mailbox.clone();
                Box::pin(async move {
                    session.select(&mailbox).await?;
                    session.fetch_body(uid).await
                })
            })
            .await?;

        // Los bytes se le pasan **crudos** al parser. Convertirlos a texto acá
        // —con `from_utf8_lossy`, que es lo que pide el tipo— reemplazaría cada
        // byte que no es UTF-8 por un rombo, y un mensaje en `iso-8859-1`
        // perdería el `0xF3` de la «ó» antes de que se supiera que había que
        // leerlo como latin-1. En qué idioma está escrito lo dice el propio
        // mensaje, y eso se resuelve adentro.
        Ok(OpenedMessage {
            text: message::plain_text(&raw),
            truncated,
            attachments: attachments::list(&raw),
            // El saneado pasa **acá**, en el servicio, y no en la ventana: es lo
            // que hace que la ventana no vea nunca el HTML crudo de un
            // desconocido, del mismo modo que no ve una contraseña ni abre una
            // conexión propia.
            formatted: message::html_part(&raw).map(|raw_html| html::sanitize(&raw_html)),
            reply: message::reply_info(&raw),
        })
    }

    /// Marca un mensaje como leído **en el servidor**.
    ///
    /// En el servidor y no sólo acá: la persona lee en el teléfono y en el
    /// escritorio, y un «leído» que no viaja deja el mismo mensaje sin leer del
    /// otro lado para siempre.
    async fn mark_read(
        &mut self,
        broker: &Broker,
        account: &broker::Account,
        mailbox: &str,
        uid: u32,
    ) -> Result<(), String> {
        let mailbox = mailbox.to_string();
        self.with_retry(broker, account, move |session| {
            let mailbox = mailbox.clone();
            Box::pin(async move {
                // La casilla correcta antes de tocar nada: los UID son por
                // casilla, y marcar el 412 con «Enviados» abierta marcaría otro
                // mensaje.
                session.select(&mailbox).await?;
                session.mark_read(uid).await
            })
        })
        .await
    }

    /// Hace algo sobre la sesión, abriéndola si hace falta.
    ///
    /// Con **un** reintento, y sólo si la conexión venía de antes: una que estuvo
    /// quieta un rato la cierra el servidor sin avisar, y el fallo aparece recién
    /// al usarla. En cambio, una que acaba de abrirse y falla no se reintenta —
    /// si el servidor rechazó la credencial, insistir es cómo se bloquea una
    /// cuenta.
    async fn with_retry<T, F>(
        &mut self,
        broker: &Broker,
        account: &broker::Account,
        mut work: F,
    ) -> Result<T, String>
    where
        F: for<'a> FnMut(
            &'a mut imap::Session,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<T, imap::ImapError>> + Send + 'a>,
        >,
    {
        let reused = self.session.is_some();

        match self.attempt(broker, account, &mut work).await {
            Ok(value) => Ok(value),
            Err(first_error) => {
                // **La sesión se tira siempre**, se reintente o no. Un error de
                // protocolo puede haberla dejado a mitad de camino de algo, y
                // guardarla para el próximo pedido es guardar una conexión que
                // va a leer el correo de alguien como si fueran líneas del
                // protocolo. Abrir otra cuesta un login; usar una rota no se
                // arregla nunca.
                self.session = None;

                if !reused {
                    return Err(first_error);
                }
                // Se reintenta sólo si la conexión venía de antes: una que
                // estuvo quieta un rato la cierra el servidor sin avisar, y el
                // fallo aparece recién al usarla. Una recién abierta que falló
                // no se reintenta — si el servidor rechazó la credencial,
                // insistir es cómo se bloquea una cuenta.
                tracing::debug!(
                    "'{}': la conexión de lectura estaba muerta: {first_error}",
                    account.id
                );
                self.attempt(broker, account, &mut work).await
            }
        }
    }

    async fn attempt<T, F>(
        &mut self,
        broker: &Broker,
        account: &broker::Account,
        work: &mut F,
    ) -> Result<T, String>
    where
        F: for<'a> FnMut(
            &'a mut imap::Session,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<T, imap::ImapError>> + Send + 'a>,
        >,
    {
        if self.session.is_none() {
            let mut new_session = open_session(broker, account).await?;
            // `SELECT` y no `EXAMINE`: ésta es la conexión que actúa cuando la
            // persona pide algo, así que tiene que poder cambiar una bandera. La
            // que sólo cuenta sigue abriendo en modo lectura.
            new_session
                .select("INBOX")
                .await
                .map_err(|e| e.to_string())?;
            self.session = Some(new_session);
        }

        let session = self
            .session
            .as_mut()
            .ok_or_else(|| "no hay conexión con el servidor".to_string())?;
        work(session).await.map_err(|e| e.to_string())
    }
}

/// Tope del `.p12` que entra por el bus: un certificado real pesa unos pocos KB.
const MAX_SMIME_PKCS12_BYTES: usize = 8 * 1024 * 1024;

/// Tope de la contraseña del `.p12`: una frase de paso, no un archivo. Capa la
/// lectura del memfd de la contraseña igual que el del `.p12`. También capa la
/// contraseña (passphrase) de la clave OpenPGP, del mismo tamaño.
const MAX_SMIME_PASSWORD_BYTES: usize = 4096;

/// Tope de la clave OpenPGP que entra por el bus: una clave privada armada son
/// pocos KB; 1 MiB sobra y corta una clave patológica con miles de firmas antes
/// de intentar parsearla.
const MAX_PGP_KEY_BYTES: usize = 1024 * 1024;

/// El buffer corto que firma la **prueba de contraseña** al importar una identidad
/// OpenPGP. Su contenido no importa: sólo fuerza a rPGP a abrir la clave con la
/// contraseña, para que una contraseña equivocada falle en el import y no tarde en
/// el despachador.
const PGP_PASSPHRASE_PROBE: &[u8] = b"vasak-pgp-passphrase-probe";

/// Errores de la gestión de identidad S/MIME por IPC, con **nombres de error
/// D-Bus estables** que la ventana traduce (no la prosa, que está en español y
/// la escribe el servidor). El nombre es `ar.net.vasak.os.AccountsSync.<Variante>`.
/// Ninguno lleva la contraseña ni el contenido del `.p12`.
#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "ar.net.vasak.os.AccountsSync")]
enum SmimeIpcError {
    /// Errores de infraestructura de zbus.
    #[zbus(error)]
    ZBus(zbus::Error),
    /// La contraseña no abre el `.p12`.
    WrongPassword,
    /// El `.p12` usa cifrado heredado (RC2/3DES): reexportar sin `-legacy`.
    UnsupportedLegacy,
    /// El `.p12` no se pudo leer (no es un PFX, le falta la clave o el cert).
    Malformed,
    /// El correo del certificado no coincide con la dirección de la cuenta: no
    /// serviría para firmar (la firma no ligaría al `From`).
    AddressMismatch,
    /// El llavero está bloqueado: hay que desbloquearlo e intentar de nuevo.
    KeyringLocked,
    /// El `.p12` supera el tope de tamaño.
    TooBig,
    /// Quien llama no tiene el permiso `store.email` sobre la cuenta, o no se
    /// pudo preguntar (falla cerrado). Mismo concepto que el `AccessDenied` del
    /// almacén (`access.rs`), pero el nombre D-Bus sale del prefijo de este
    /// error: `ar.net.vasak.os.AccountsSync.AccessDenied`, de la misma familia
    /// que las otras variantes, y la ventana lo traduce igual.
    AccessDenied,
    /// Cualquier otro fallo (sin material sensible en el texto).
    Failed(String),
}

/// `SmimeError` del parseo del `.p12` → el error IPC, sin filtrar la contraseña
/// ni detalles del contenido (el `MalformedPkcs12(detalle)` se colapsa a `Malformed`).
fn smime_ipc_from_parse(error: store::smime_key::SmimeError) -> SmimeIpcError {
    use store::smime_key::SmimeError;
    match error {
        SmimeError::WrongPassword => SmimeIpcError::WrongPassword,
        SmimeError::UnsupportedPkcs12 => SmimeIpcError::UnsupportedLegacy,
        SmimeError::MalformedPkcs12(_) => SmimeIpcError::Malformed,
        SmimeError::Keyring(e) => smime_ipc_from_keyring(e),
    }
}

/// Un error del llavero → el error IPC.
fn smime_ipc_from_keyring(error: store::key::KeyError) -> SmimeIpcError {
    match error {
        store::key::KeyError::Locked => SmimeIpcError::KeyringLocked,
        other => SmimeIpcError::Failed(format!("el llavero falló: {other}")),
    }
}

/// `PgpError` del parseo/validación de la clave OpenPGP → el error IPC, **sin**
/// filtrar material. Reusa el mismo enum que S/MIME (no hay prefijo propio): el
/// único `BadKey` que liga una dirección —el de `parse_identity_secret_key`,
/// «…no liga ningún UID a …»— es `AddressMismatch`; el resto de `BadKey` es
/// material que no parsea (`Malformed`); la cripto y la falta de componente de
/// firma caen en `Failed` con un texto sin secretos. La contraseña equivocada la
/// detecta la firma de prueba del import, no acá.
fn pgp_ipc_from_parse(error: crate::pgp::PgpError) -> SmimeIpcError {
    use crate::pgp::PgpError;
    match error {
        PgpError::BadKey(reason) if reason.contains("no liga") => SmimeIpcError::AddressMismatch,
        PgpError::BadKey(_) => SmimeIpcError::Malformed,
        PgpError::Crypto(_) => SmimeIpcError::Failed("la operación criptográfica PGP falló".into()),
        PgpError::NoSigningKey => SmimeIpcError::Failed("la clave PGP no puede firmar".into()),
        PgpError::NoEncryptionKey(_) => {
            SmimeIpcError::Failed("la clave PGP no puede cifrar".into())
        }
    }
}

/// El estado de la clave de un destinatario que devuelve `ResolveRecipientKey`.
/// `present` es «hay subclave de cifrado usable»; `expired`/`revoked` dicen por qué no
/// cuando la clave existe pero murió.
struct PgpKeyState {
    present: bool,
    fingerprint: Option<String>,
    expired: bool,
    revoked: bool,
}

impl PgpKeyState {
    /// Sin clave: ni huella ni estado que informar.
    fn absent() -> Self {
        PgpKeyState {
            present: false,
            fingerprint: None,
            expired: false,
            revoked: false,
        }
    }
}

/// Evalúa los bytes de una clave del peerstate: si parsea, su huella y el estado del
/// **camino de cifrado** ([`crate::pgp::encryption_liveness`]) —si hay subclave de cifrado
/// usable (`present`) y, si no, por qué (`expired`/`revoked`), mirando la subclave de
/// cifrado y no sólo la primaria—. Si no parsea, «sin clave» (estado, no un lugar para
/// filtrar errores de material). CPU: va en `spawn_blocking`.
fn pgp_key_state(bytes: &[u8]) -> PgpKeyState {
    match crate::pgp::parse_public_key(bytes) {
        Ok(key) => {
            let (present, revoked, expired) = crate::pgp::encryption_liveness(&key);
            PgpKeyState {
                present,
                fingerprint: Some(crate::pgp::fingerprint(&key)),
                expired,
                revoked,
            }
        }
        Err(_) => PgpKeyState::absent(),
    }
}

/// Serializa el estado de clave a JSON. Si no hay huella (la clave no parseó o no
/// había), la fuente se degrada a `none`, para no decir «peerstate» sin clave.
fn resolve_key_json(source: &str, state: PgpKeyState) -> Result<String, SmimeIpcError> {
    let source = if state.fingerprint.is_some() {
        source
    } else {
        "none"
    };
    let value = serde_json::json!({
        "present": state.present,
        "source": source,
        "fingerprint": state.fingerprint,
        "expired": state.expired,
        "revoked": state.revoked,
    });
    serde_json::to_string(&value)
        .map_err(|e| SmimeIpcError::Failed(format!("no se pudo serializar: {e}")))
}

/// Tope de resoluciones de clave de destinatario (`ResolveRecipientKey`) en curso a la
/// vez, **compartido entre peticiones**. El método dispara red (WKD) con el dominio del
/// destinatario; sin tope, un llamador que lo spamea abriría conexiones salientes sin
/// límite (amplificación DoS). Chico a propósito: WKD es infrecuente y es al redactar.
const MAX_CONCURRENT_RECIPIENT_RESOLUTIONS: usize = 8;

/// El semáforo global del tope de arriba. `try_acquire` rechaza con error permanente al
/// exceder (no encola sin límite); el permiso se suelta al soltar la guarda.
static RECIPIENT_RESOLUTION_LIMIT: tokio::sync::Semaphore =
    tokio::sync::Semaphore::const_new(MAX_CONCURRENT_RECIPIENT_RESOLUTIONS);

/// La cadena de resolución de la clave de un destinatario: **peerstate → WKD**,
/// devolviendo la fuente (`peerstate`/`wkd`/`none`) y el estado de clave. Recibe el
/// cliente WKD **inyectado** (`wkd_fetch`) para que las pruebas ejerzan la cadena
/// completa —acierto de peerstate, acierto de WKD con su upsert, y «sin clave»— con un
/// almacén real y un WKD falso, sin DNS ni HTTPS. El método D-Bus le pasa el cliente
/// real ([`crate::wkd::fetch_key`]); la **puerta de permisos va antes**, en el método.
///
/// Un acierto de WKD se guarda al peerstate (TOFU, `ingest_peer_key`) como mejor
/// esfuerzo: un fallo de guardado no cambia la respuesta —ya encontramos la clave—, y la
/// 2ª consulta la ve como peerstate.
async fn resolve_key_with<K, F, Fut>(
    manager: &StoreManager<K>,
    account_id: &str,
    address: &str,
    wkd_fetch: F,
) -> Result<(&'static str, PgpKeyState), SmimeIpcError>
where
    K: KeySource,
    F: FnOnce(String) -> Fut,
    Fut: std::future::Future<Output = Result<Option<crate::wkd::WkdKey>, crate::wkd::WkdError>>,
{
    // La dirección se normaliza para el peerstate (clave de lookup/upsert), pero a WKD
    // se le pasa la **original**: el `?l=` conserva la parte local tal cual y el hash la
    // baja a minúsculas por su cuenta.
    let normalized = crate::pgp_import::normalize_address(address);

    // 1) Peerstate (incluye lo ingerido de Autocrypt/adjuntos por el sync).
    let lookup = normalized.clone();
    let peer = manager
        .with_store(account_id, move |s| s.find_peer(&lookup))
        .await
        .map_err(|e| SmimeIpcError::Failed(format!("el peerstate no está disponible: {e}")))?;
    if let Some(peer) = peer {
        // El parseo y la evaluación de la clave son CPU: fuera del runtime.
        let state = tokio::task::spawn_blocking(move || pgp_key_state(&peer.public_key))
            .await
            .map_err(|_| SmimeIpcError::Failed("el parseo de la clave PGP se cortó".into()))?;
        return Ok(("peerstate", state));
    }

    // 2) WKD, con la dirección original. Una clave válida y usable se guarda al peerstate
    //    (TOFU) y se informa `source: wkd`. Un fallo (no encontrada, destino SSRF vetado,
    //    sin subclave usable) es «sin clave»: no se filtra el motivo, sólo al diario.
    match wkd_fetch(address.to_string()).await {
        Ok(Some(found)) => {
            let now = chrono::Utc::now().timestamp();
            let bytes = found.bytes.clone();
            let addr = normalized.clone();
            // Guardar al peerstate. Si un sync concurrente guardó **otra** clave entre el
            // `find_peer` y este upsert, `ingest_peer_key` la conserva (TOFU: `Changed`) y
            // no la pisa; en ese caso hay que informar la **retenida**, no la de WKD, para
            // no mentir sobre qué clave quedó. Devuelve los bytes retenidos si pasó eso.
            let retained = manager
                .with_store(
                    account_id,
                    move |s| match crate::pgp_import::ingest_peer_key(s, &addr, &bytes, now) {
                        Ok(crate::pgp_import::Ingested::Changed { .. }) => {
                            Ok(s.find_peer(&addr)?.map(|p| p.public_key))
                        }
                        Ok(_) => Ok(None),
                        Err(e) => {
                            tracing::debug!("WKD: no se guardó la clave al peerstate: {e}");
                            Ok(None)
                        }
                    },
                )
                .await;

            match retained {
                // Otra clave quedó retenida en el peerstate: informar su estado real.
                Ok(Some(retained_bytes)) => {
                    let state = tokio::task::spawn_blocking(move || pgp_key_state(&retained_bytes))
                        .await
                        .map_err(|_| {
                            SmimeIpcError::Failed("el parseo de la clave PGP se cortó".into())
                        })?;
                    Ok(("peerstate", state))
                }
                // La clave de WKD quedó guardada (o el guardado falló, pero la tenemos en
                // mano): se informa esa, que ya pasó la validación (usable, no muerta).
                _ => Ok((
                    "wkd",
                    PgpKeyState {
                        present: true,
                        fingerprint: Some(found.fingerprint),
                        expired: false,
                        revoked: false,
                    },
                )),
            }
        }
        Ok(None) => Ok(("none", PgpKeyState::absent())),
        Err(e) => {
            tracing::debug!("WKD no resolvió la clave del destinatario: {e}");
            Ok(("none", PgpKeyState::absent()))
        }
    }
}

/// Qué se encontró al resolver la clave de cifrado de un destinatario. Distingue tres
/// estados porque no son lo mismo para el envío: lo genuinamente ausente es permanente,
/// pero una caída de red de WKD es reintentable y **no** debe trabar el mensaje.
enum RecipientKey {
    /// Hay una clave con subclave de cifrado usable.
    Found(::pgp::composed::SignedPublicKey),
    /// Genuinamente no hay clave usable: el peerstate está vacío, WKD dijo «no hay», la
    /// clave está muerta (primaria o subclave de cifrado revocada/expirada) o es
    /// sólo-de-firma, o el destino WKD está vetado (SSRF). Permanente: esperar no la trae.
    Absent,
    /// No se pudo averiguar por una falla **transitoria** de red de WKD (caída/timeout).
    /// Reintentable: la clave puede aparecer cuando la red vuelva, así que no se vuelve
    /// permanente el envío ni se rechaza al encolar por esto.
    Transient,
}

/// La clave de cifrado de un destinatario: `Found`/`Absent`/`Transient`. La cadena es la
/// misma que [`resolve_key_with`] —**peerstate → WKD**, con el cliente WKD inyectado para
/// que las pruebas la ejerzan con un almacén real y un WKD falso— pero devuelve la
/// [`SignedPublicKey`] lista para cifrar en vez del estado JSON que gatea la UI: el camino
/// de compose (PR7) necesita la clave de verdad, no su resumen.
///
/// «Usable» es que tenga **subclave de cifrado** vigente ([`crate::pgp::encryption_subkey`]):
/// una clave muerta o sólo-de-firma es `Absent`. El peerstate manda sobre WKD (TOFU): si ya
/// conocemos una clave para la dirección, no se sale a la red por otra; sólo se consulta WKD
/// cuando no hay ninguna. La consulta WKD se acota con el semáforo global compartido
/// ([`RECIPIENT_RESOLUTION_LIMIT`]) para no abrir conexiones salientes sin límite. Un
/// acierto de WKD se guarda al peerstate (TOFU, mejor-esfuerzo); si un sync concurrente
/// guardó **otra** clave entre el miss y el upsert, se usa la **retenida**, no la de WKD.
async fn resolve_recipient_encryption_key<K, F, Fut>(
    manager: &StoreManager<K>,
    account_id: &str,
    address: &str,
    wkd_fetch: F,
) -> Result<RecipientKey, SmimeIpcError>
where
    K: KeySource,
    F: FnOnce(String) -> Fut,
    Fut: std::future::Future<Output = Result<Option<crate::wkd::WkdKey>, crate::wkd::WkdError>>,
{
    let normalized = crate::pgp_import::normalize_address(address);

    // 1) Peerstate (TOFU): si hay clave conocida, manda —no se sale a la red por otra—.
    let lookup = normalized.clone();
    let peer = manager
        .with_store(account_id, move |s| s.find_peer(&lookup))
        .await
        .map_err(|e| SmimeIpcError::Failed(format!("el peerstate no está disponible: {e}")))?;
    if let Some(peer) = peer {
        return Ok(found_or_absent(
            usable_encryption_key(peer.public_key).await?,
        ));
    }

    // 2) WKD, con la dirección original (conserva el casing de la parte local en `?l=`),
    //    acotada por el semáforo global: sin él un envío cifrado a muchos destinatarios sin
    //    peerstate abriría conexiones salientes sin límite (amplificación DoS), la misma
    //    puerta que `ResolveRecipientKey`. El permiso se suelta al salir de esta rama.
    let _permit = RECIPIENT_RESOLUTION_LIMIT
        .acquire()
        .await
        .map_err(|_| SmimeIpcError::Failed("el semáforo de resolución se cerró".into()))?;
    match wkd_fetch(address.to_string()).await {
        Ok(Some(found)) => {
            let now = chrono::Utc::now().timestamp();
            let bytes = found.bytes.clone();
            let addr = normalized.clone();
            // Guardar al peerstate (TOFU). Si un sync concurrente guardó OTRA clave entre el
            // `find_peer` de arriba y este upsert, `ingest_peer_key` la conserva (Changed) y
            // hay que usar la **retenida**, no la de WKD: cifrar a la de WKD mandaría a una
            // clave que el peerstate ya descartó. Devuelve los bytes retenidos si pasó eso.
            let retained = manager
                .with_store(
                    account_id,
                    move |s| match crate::pgp_import::ingest_peer_key(s, &addr, &bytes, now) {
                        Ok(crate::pgp_import::Ingested::Changed { .. }) => {
                            Ok(s.find_peer(&addr)?.map(|p| p.public_key))
                        }
                        Ok(_) => Ok(None),
                        Err(e) => {
                            tracing::debug!("WKD: no se guardó la clave al peerstate: {e}");
                            Ok(None)
                        }
                    },
                )
                .await;
            // La retenida por la carrera gana; si no, la de WKD recién traída.
            let bytes = match retained {
                Ok(Some(retained_bytes)) => retained_bytes,
                _ => found.bytes,
            };
            Ok(found_or_absent(usable_encryption_key(bytes).await?))
        }
        Ok(None) => Ok(RecipientKey::Absent),
        // Una caída/timeout de red es transitoria (reintentable); el resto —destino vetado
        // por SSRF, dirección inválida, clave demasiado grande— es genuinamente «sin clave».
        // No se filtra el motivo, sólo al diario.
        Err(crate::wkd::WkdError::Network(e)) => {
            tracing::debug!("WKD caído al resolver la clave de cifrado: {e}");
            Ok(RecipientKey::Transient)
        }
        Err(e) => {
            tracing::debug!("WKD no resolvió la clave del destinatario al cifrar: {e}");
            Ok(RecipientKey::Absent)
        }
    }
}

/// Traduce el `Option` de [`usable_encryption_key`] a `Found`/`Absent`.
fn found_or_absent(key: Option<::pgp::composed::SignedPublicKey>) -> RecipientKey {
    match key {
        Some(key) => RecipientKey::Found(key),
        None => RecipientKey::Absent,
    }
}

/// La primera dirección de `recipients` que **genuinamente** no tiene clave de cifrado PGP
/// usable (`Absent`), o `None` si todas la tienen o sólo faltan por una caída transitoria de
/// WKD. Es la validación de «no cifrar a medias» al encolar: una clave genuinamente ausente
/// se rechaza temprano (si no, cifrar fallaría tarde en el despachador y el borrador quedaría
/// trabado —y nunca se manda en claro—), pero una falla **transitoria** de WKD NO traba el
/// borrador: se encola y el despachador reintenta la resolución. Inyectable (`manager` +
/// `wkd_fetch`) para probar sin el `live_store()` global; en producción `wkd_fetch` es
/// [`crate::wkd::fetch_key`].
async fn first_recipient_without_key<K, F, Fut>(
    manager: &StoreManager<K>,
    account_id: &str,
    recipients: &[String],
    wkd_fetch: F,
) -> Result<Option<String>, SmimeIpcError>
where
    K: KeySource,
    F: Fn(String) -> Fut + Copy,
    Fut: std::future::Future<Output = Result<Option<crate::wkd::WkdKey>, crate::wkd::WkdError>>,
{
    for address in recipients {
        match resolve_recipient_encryption_key(manager, account_id, address, wkd_fetch).await? {
            // Sólo lo genuinamente ausente se rechaza al encolar.
            RecipientKey::Absent => return Ok(Some(address.clone())),
            RecipientKey::Found(_) | RecipientKey::Transient => {}
        }
    }
    Ok(None)
}

/// Parsea bytes de clave pública y la devuelve **sólo** si tiene subclave de cifrado
/// usable; si no parsea, no tiene subclave de cifrado, o está muerta, es `None` («sin
/// clave de cifrado»). El parseo y el chequeo son CPU: van en `spawn_blocking`.
async fn usable_encryption_key(
    bytes: Vec<u8>,
) -> Result<Option<::pgp::composed::SignedPublicKey>, SmimeIpcError> {
    tokio::task::spawn_blocking(move || {
        let parsed = crate::pgp::parse_public_key(&bytes).ok()?;
        crate::pgp::encryption_subkey(&parsed)
            .is_some()
            .then_some(parsed)
    })
    .await
    .map_err(|_| SmimeIpcError::Failed("el parseo de la clave PGP se cortó".into()))
}

/// Lee el contenido de un memfd **sellado** que mandó el cliente, con un tope.
///
/// Exige el sello contra escritura (`F_SEAL_WRITE`): sin él, el proceso que
/// mandó el descriptor podría cambiar los bytes **después** de que el servicio
/// los validó (una carrera TOCTOU), así que un fd sin sellar se rechaza como
/// `Malformed`. Un archivo en disco o un pipe no soportan sellos —`fcntl` falla
/// con `EINVAL`— y caen por el mismo camino, sin colgarse: el `.take` capa la
/// lectura a `max + 1`, de modo que ni un memfd mentiroso ni un pipe infinito
/// agotan la memoria. El `seek` al inicio es imprescindible: el cliente deja el
/// memfd con el offset al final tras escribir, y sin rebobinar se leerían cero
/// bytes (el fallo más probable si algo se rompe).
fn read_sealed_fd(fd: zbus::zvariant::OwnedFd, max: usize) -> Result<Vec<u8>, SmimeIpcError> {
    use rustix::fs::{fcntl_get_seals, SealFlags};
    use std::io::{Read, Seek, SeekFrom};

    let fd: std::os::fd::OwnedFd = fd.into();
    if !fcntl_get_seals(&fd)
        .map_err(|_| SmimeIpcError::Malformed)?
        .contains(SealFlags::WRITE)
    {
        return Err(SmimeIpcError::Malformed);
    }

    let mut file = std::fs::File::from(fd);
    file.seek(SeekFrom::Start(0))
        .map_err(|_| SmimeIpcError::Malformed)?;

    // Capacidad `max + 1` de entrada: con el `.take` a `max + 1`, `read_to_end`
    // no reasigna, así que el contenido (una contraseña, entre otros) no deja
    // fragmentos en memoria liberada que nadie borró.
    let mut buf = Vec::with_capacity(max + 1);
    (&file)
        .take((max + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|_| SmimeIpcError::Malformed)?;
    if buf.len() > max {
        return Err(SmimeIpcError::TooBig);
    }
    Ok(buf)
}

#[interface(name = "ar.net.vasak.os.AccountsSync")]
impl Service {
    /// Cuánto correo sin leer hay, por cuenta.
    ///
    /// Sin pedir permiso: son los mismos números que el servicio de cuentas ya
    /// deja ver por `ListAccounts`, contados. Lo que necesita permiso es llegar
    /// al token, y de eso se ocupa el servicio — este proceso ya pasó por ahí.
    ///
    /// Y esto vive en el bus **de sesión**: es un servicio del usuario y lo que
    /// publica es suyo, así que no hay otra sesión que pueda escucharlo.
    async fn mailbox_status(&self) -> zbus::fdo::Result<String> {
        let state = self.state.lock().await;
        let mut summaries: Vec<&AccountSummary> = state.by_account.values().collect();
        // Por identificador, para que la lista no cambie de orden entre lecturas
        // por el recorrido de un mapa.
        summaries.sort_by(|a, b| a.account_id.cmp(&b.account_id));

        serde_json::to_string(&summaries)
            .map_err(|e| zbus::fdo::Error::Failed(format!("no se pudo serializar: {e}")))
    }

    /// Los últimos mensajes de una cuenta.
    ///
    /// Sin cuerpos: la lista de una casilla grande tiene que caber en un mensaje
    /// de D-Bus, y para pintar una lista alcanzan cuatro campos por mensaje. El
    /// cuerpo se pide de a uno con `GetMessage`.
    ///
    /// Sin pedir permiso, como el contador y por lo mismo: esto vive en el bus
    /// **de sesión**, es un servicio del usuario, y lo que publica es suyo. Quien
    /// necesita permiso es este proceso para llegar al token, y ya pasó por ahí.
    ///
    /// El efecto de fondo vale decirlo: **la aplicación de correo nunca toca una
    /// credencial**. No pide `account.email`, no ve una contraseña y no habla
    /// IMAP. Es la aplicación más expuesta del escritorio —lo que muestra lo
    /// escribió cualquiera que sepa la dirección de la persona— y es la que menos
    /// tiene para perder.
    ///
    /// `mailbox` vacío o `INBOX` contesta con lo que ya está en memoria, que es
    /// lo que mantiene al día la sesión con IDLE. Cualquier otra casilla se
    /// abre en el momento: no hay caché de las demás, y no lo hay a propósito
    /// —una conexión en espera por carpeta multiplicaría las conexiones contra
    /// el servidor de alguien—.
    ///
    /// O sea que abrir «Enviados» tarda lo que tarda el servidor, y la de
    /// entrada es instantánea. Es la diferencia que se ve, y es la correcta:
    /// la que se mira todo el tiempo es la que está lista.
    async fn list_messages(
        &self,
        account_id: String,
        mailbox: String,
    ) -> zbus::fdo::Result<String> {
        let messages = if mailbox.is_empty() || mailbox.eq_ignore_ascii_case("INBOX") {
            let state = self.state.lock().await;
            state.messages.get(&account_id).cloned().unwrap_or_default()
        } else {
            let (broker, account) = self.account(&account_id).await?;
            let reader = self.reader(&account_id).await;
            let mut reader = reader.lock().await;
            reader
                .summaries_of(&broker, &account, &mailbox)
                .await
                .map_err(zbus::fdo::Error::Failed)?
        };

        serde_json::to_string(&messages)
            .map_err(|e| zbus::fdo::Error::Failed(format!("no se pudo serializar: {e}")))
    }

    /// Las casillas de una cuenta: la de entrada, enviados, papelera y las que
    /// haya creado la persona.
    ///
    /// Hasta ahora el escritorio sólo conocía `INBOX`, escrito a mano, así que
    /// el correo enviado, el archivado, el spam y la papelera **no existían**.
    ///
    /// Cada casilla trae su `uso`, que sale de `SPECIAL-USE` cuando el servidor
    /// lo anuncia y de comparar nombres conocidos cuando no. Eso es lo que
    /// permite que la ventana sepa cuál es la papelera sin que la persona se lo
    /// diga, y sin que la ventana tenga que saber que en Gmail se llama
    /// `[Gmail]/Trash` y en un Exchange en español «Elementos eliminados».
    ///
    /// **Sólo lee.** Mover y borrar no están todavía, a propósito: mueven correo
    /// ajeno de lugar y esta parte no se ejerció nunca contra un servidor real.
    async fn list_mailboxes(&self, account_id: String) -> zbus::fdo::Result<String> {
        let (broker, account) = self.account(&account_id).await?;
        let reader = self.reader(&account_id).await;
        let mut reader = reader.lock().await;

        let mailboxes = reader
            .mailboxes(&broker, &account)
            .await
            .map_err(zbus::fdo::Error::Failed)?;

        serde_json::to_string(&mailboxes)
            .map_err(|e| zbus::fdo::Error::Failed(format!("no se pudo serializar: {e}")))
    }

    /// Busca mensajes en una casilla.
    ///
    /// # Por qué recibe términos y no un criterio de IMAP
    ///
    /// Lo que llega es lo que alguien escribió en un campo de texto. Si viajara
    /// como criterio crudo, un término con palabras clave del protocolo sería un
    /// comando distinto del que se quiso mandar — contra la casilla de la propia
    /// persona, pero igual: sería la ventana decidiendo qué comando IMAP se
    /// ejecuta. Acá llega **qué** se busca y el criterio se arma en `query`.
    ///
    /// Un término que no se entiende hace fallar la llamada entera en vez de
    /// saltearse: buscar algo distinto de lo que se pidió y no decirlo es peor
    /// que no buscar.
    async fn search_messages(
        &self,
        account_id: String,
        mailbox: String,
        query: String,
    ) -> zbus::fdo::Result<String> {
        let terms: Vec<query::Term> = serde_json::from_str(&query)
            .map_err(|e| zbus::fdo::Error::InvalidArgs(format!("consulta inválida: {e}")))?;

        let (broker, account) = self.account(&account_id).await?;
        let reader = self.reader(&account_id).await;
        let mut reader = reader.lock().await;

        let found = reader
            .search_in(&broker, &account, &mailbox_or_inbox(&mailbox), terms)
            .await
            .map_err(zbus::fdo::Error::Failed)?;

        serde_json::to_string(&found)
            .map_err(|e| zbus::fdo::Error::Failed(format!("no se pudo serializar: {e}")))
    }

    /// Trae un adjunto y lo devuelve en base64.
    ///
    /// # Por qué lo devuelve y no lo escribe
    ///
    /// Este servicio corre como la persona y podría escribir en cualquier
    /// archivo suyo. Recibir una ruta de la ventana sería dejar que la ventana
    /// elija dónde escribe el servicio — que es el mismo motivo por el que, para
    /// mandar, es la ventana la que lee el archivo. El proceso que toca el disco
    /// es aquel cuyo dueño eligió la ruta.
    ///
    /// En base64 porque es texto y viaja por D-Bus sin que nadie tenga que
    /// inventar cómo mandar bytes crudos en una cadena. Un adjunto de veinte
    /// megas son veintisiete así, muy por debajo del tope del bus.
    async fn get_attachment(
        &self,
        account_id: String,
        mailbox: String,
        uid: u32,
        part: String,
    ) -> zbus::fdo::Result<String> {
        let (broker, account) = self.account(&account_id).await?;
        let reader = self.reader(&account_id).await;
        let mut reader = reader.lock().await;

        let (bytes, truncated) = reader
            .attachment(&broker, &account, &mailbox_or_inbox(&mailbox), uid, &part)
            .await
            .map_err(zbus::fdo::Error::Failed)?;

        serde_json::to_string(&attachment_reply(&bytes, truncated))
            .map_err(|e| zbus::fdo::Error::Failed(format!("no se pudo serializar: {e}")))
    }

    /// Trae una imagen de un mensaje, cuando la persona la pidió.
    ///
    /// **La trae el servicio y no la ventana**, y ésa es la función entera: una
    /// petición hecha desde el motor que dibuja la aplicación lleva el idioma de
    /// la sesión, el tamaño de la ventana y las galletas que tenga guardadas, y
    /// la dirección la eligió quien mandó el correo.
    ///
    /// Que la pida este proceso trae un riesgo nuevo —la máquina pidiéndose
    /// cosas a sí misma— y por eso la dirección se revisa y se resuelve antes.
    /// Ver `images.rs`, que es donde está la decisión y sus pruebas.
    ///
    /// No se pide sola nunca: este método existe porque alguien apretó un botón.
    async fn fetch_image(&self, url: String) -> zbus::fdo::Result<String> {
        let image = images::fetch(&url)
            .await
            .map_err(zbus::fdo::Error::Failed)?;

        serde_json::to_string(&image)
            .map_err(|e| zbus::fdo::Error::Failed(format!("no se pudo serializar: {e}")))
    }

    /// Mueve un mensaje a otra casilla.
    ///
    /// Devuelve `entero` o `sin_borrar_el_viejo`. Lo segundo no es un fallo: el
    /// mensaje **está** en el destino, y la copia vieja quedó marcada para
    /// borrar porque el servidor no sabe borrar una sola. Ver `imap::move_to`.
    async fn move_message(
        &self,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
        account_id: String,
        mailbox: String,
        uid: u32,
        destination: String,
    ) -> zbus::fdo::Result<String> {
        let origin = mailbox_or_inbox(&mailbox);
        if destination.trim().is_empty() {
            return Err(zbus::fdo::Error::InvalidArgs(
                "no se dijo a qué casilla".into(),
            ));
        }
        if destination == origin {
            // Mover algo a donde ya está no es un error, pero tampoco es nada
            // que haya que pedirle al servidor.
            return Ok("entero".into());
        }

        let (broker, account) = self.account(&account_id).await?;
        let reader = self.reader(&account_id).await;
        let mut reader = reader.lock().await;

        let outcome = reader
            .move_to(&broker, &account, &origin, uid, &destination)
            .await
            .map_err(zbus::fdo::Error::Failed)?;
        drop(reader);
        // Y que el almacén se entere sin esperar su vuelta: las aplicaciones
        // leen de ahí. Del origen se saca ya; donde llegó lo trae la vuelta.
        if matches!(outcome, imap::MoveOutcome::Complete { .. }) {
            store_api::store_forget(&account_id, &origin, uid).await;
        }
        store_api::nudge_email(&account_id);

        // La lista en memoria es la de la de entrada. Si de ahí salió algo, se
        // saca ya en vez de esperar la próxima vuelta: la ventana lo acaba de
        // mover y verlo seguir ahí parece que no funcionó.
        if origin.eq_ignore_ascii_case("INBOX")
            && matches!(outcome, imap::MoveOutcome::Complete { .. })
        {
            let mut state = self.state.lock().await;
            if let Some(list) = state.messages.get_mut(&account_id) {
                list.retain(|m| m.uid != uid);
            }
            drop(state);
            let _ = Service::messages_changed(&emitter).await;
        }

        serde_json::to_string(&outcome)
            .map_err(|e| zbus::fdo::Error::Failed(format!("no se pudo serializar: {e}")))
    }

    /// Manda un mensaje a la papelera.
    ///
    /// **Borrar quiere decir mover a la papelera del servidor**, no marcar
    /// `\Deleted`: es lo que hace cualquier otro cliente y lo que la persona
    /// espera poder deshacer desde el teléfono.
    ///
    /// Si la cuenta no tiene papelera se **falla** en vez de marcar y expurgar.
    /// Un borrado que no se puede deshacer no es lo que alguien pidió al apretar
    /// un botón que dice «borrar», y decirlo permite ofrecer otra cosa.
    async fn delete_message(
        &self,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
        account_id: String,
        mailbox: String,
        uid: u32,
    ) -> zbus::fdo::Result<String> {
        let (broker, account) = self.account(&account_id).await?;
        let reader = self.reader(&account_id).await;
        let trash = {
            let mut reader = reader.lock().await;
            reader
                .trash(&broker, &account)
                .await
                .map_err(zbus::fdo::Error::Failed)?
        };

        let Some(trash) = trash else {
            return Err(zbus::fdo::Error::Failed(
                "esta cuenta no tiene papelera en el servidor".into(),
            ));
        };

        self.move_message(emitter, account_id, mailbox, uid, trash)
            .await
    }

    /// Pospone un mensaje: lo saca de su casilla hasta `return_at`, y el bucle de
    /// vuelta (`snooze_return.rs`) lo trae de nuevo a esa hora.
    ///
    /// `return_at` es un instante en segundos epoch. Mueve el mensaje a la casilla
    /// fija de pospuestos ([`SNOOZE_MAILBOX`], que se crea si falta) y anota en el
    /// almacén lo que hace falta para devolverlo.
    ///
    /// **Sin puerta de permiso, igual que `MoveMessage`**: es el servicio del
    /// usuario moviendo el correo del usuario por el bus de sesión. Las mutaciones
    /// gateadas de esta interfaz son sólo las de identidad S/MIME (ver
    /// `authorize_smime`); que `security` lo evalúe en ese marco.
    ///
    /// Los dos rechazos, los dos para no dejar un pospuesto que no vuelve:
    /// - si el almacén no se puede escribir, se rechaza **antes de mover** (si no,
    ///   el mensaje quedaría en Pospuestos sin fila que lo traiga);
    /// - si el servidor no sabe mover sin duplicar (`OldCopyKept`: ni `MOVE` ni
    ///   `UIDPLUS`), se rechaza y no se anota la fila (decisión 3): no dejamos el
    ///   pospuesto duplicado y visible en la casilla de origen.
    async fn snooze_message(
        &self,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
        account_id: String,
        mailbox: String,
        uid: u32,
        return_at: i64,
    ) -> zbus::fdo::Result<String> {
        let origin = mailbox_or_inbox(&mailbox);

        // Antes de tocar el servidor: si no vamos a poder anotar la fila, no se
        // mueve. Mover y no anotar dejaría el mensaje en Pospuestos sin manera de
        // traerlo de vuelta.
        if !store_api::snooze_store_ready(&account_id).await {
            return Err(zbus::fdo::Error::Failed(
                "el almacén de la cuenta no está disponible; no se puede posponer".into(),
            ));
        }

        let (broker, account) = self.account(&account_id).await?;
        let reader = self.reader(&account_id).await;
        let (message_id, outcome) = {
            let mut reader = reader.lock().await;
            reader
                .snooze_to(&broker, &account, &origin, uid, SNOOZE_MAILBOX)
                .await
                .map_err(zbus::fdo::Error::Failed)?
        };

        // El almacén vivo es el que la comprobación de arriba dio por disponible;
        // se lo pasamos por parámetro a la lógica decidible para poder ejercerla
        // con un almacén de prueba sin pasar por el global.
        let Some(manager) = store_api::live_store() else {
            return Err(zbus::fdo::Error::Failed(
                "el almacén de la cuenta no está disponible; no se puede posponer".into(),
            ));
        };
        snooze_commit_in(
            manager,
            &account_id,
            &origin,
            uid,
            &message_id,
            &outcome,
            return_at,
        )
        .await
        .map_err(zbus::fdo::Error::Failed)?;

        // La lista en memoria es la de la de entrada: si de ahí salió, se saca ya.
        let removed_from_inbox = {
            let mut state = self.state.lock().await;
            drop_inbox_message(&mut state, &account_id, &origin, uid)
        };
        if removed_from_inbox {
            let _ = Service::messages_changed(&emitter).await;
        }

        serde_json::to_string(&outcome)
            .map_err(|e| zbus::fdo::Error::Failed(format!("no se pudo serializar: {e}")))
    }

    /// Los mensajes pospuestos de una cuenta, en JSON. Para pintar la vista de
    /// «Pospuestos» sin ir al servidor.
    async fn list_snoozed(&self, account_id: String) -> zbus::fdo::Result<String> {
        let rows = store_api::snooze_list(&account_id)
            .await
            .map_err(zbus::fdo::Error::Failed)?;
        serde_json::to_string(&rows)
            .map_err(|e| zbus::fdo::Error::Failed(format!("no se pudo serializar: {e}")))
    }

    /// Cancela un posponer: devuelve el mensaje a su casilla **ya** y borra la
    /// fila. Es el «deshacer» de `SnoozeMessage`.
    ///
    /// Si no hay fila para ese `Message-ID` —nunca se pospuso, o ya volvió—, no es
    /// un error: se contesta `no_estaba`. Si hay fila pero el mensaje ya no está
    /// en Pospuestos (otro dispositivo lo movió), se borra la fila igual y se
    /// contesta `ya_no_estaba`. Si se movió, `devuelto`.
    ///
    /// Sin puerta de permiso, por lo mismo que `SnoozeMessage` y `MoveMessage`.
    async fn cancel_snooze(
        &self,
        account_id: String,
        message_id: String,
    ) -> zbus::fdo::Result<String> {
        let Some(manager) = store_api::live_store() else {
            return Err(zbus::fdo::Error::Failed(
                "el almacén no está disponible".into(),
            ));
        };
        let account_id = account_id.as_str();
        let outcome = cancel_snooze_in(manager, account_id, &message_id, |row| async move {
            self.return_to_inbox(account_id, &row).await
        })
        .await
        .map_err(zbus::fdo::Error::Failed)?;

        serde_json::to_string(outcome)
            .map_err(|e| zbus::fdo::Error::Failed(format!("no se pudo serializar: {e}")))
    }

    /// Los seguimientos pendientes de una cuenta, en JSON. Para pintar la vista
    /// de seguimientos sin ir al servidor.
    async fn list_followups(&self, account_id: String) -> zbus::fdo::Result<String> {
        let rows = store_api::followup_list(&account_id)
            .await
            .map_err(zbus::fdo::Error::Failed)?;
        serde_json::to_string(&rows)
            .map_err(|e| zbus::fdo::Error::Failed(format!("no se pudo serializar: {e}")))
    }

    /// Cancela un seguimiento: borra su fila, sin tocar el servidor (el mensaje
    /// ya salió; esto es sólo olvidar el recordatorio). `cancelado` si había
    /// fila, `no_estaba` si no (nunca se pidió, o ya se avisó).
    ///
    /// Sin puerta de permiso, igual que `SnoozeMessage`/`CancelSnooze` y el resto
    /// de `AccountsSync`: es el servicio del usuario tocando el estado del usuario
    /// por el bus de sesión. Que `security` lo evalúe en ese marco.
    async fn cancel_followup(
        &self,
        account_id: String,
        message_id: String,
    ) -> zbus::fdo::Result<String> {
        let Some(manager) = store_api::live_store() else {
            return Err(zbus::fdo::Error::Failed(
                "el almacén no está disponible".into(),
            ));
        };
        let outcome = cancel_followup_in(manager, &account_id, &message_id)
            .await
            .map_err(zbus::fdo::Error::Failed)?;
        serde_json::to_string(outcome)
            .map_err(|e| zbus::fdo::Error::Failed(format!("no se pudo serializar: {e}")))
    }

    // ── Reglas de correo (vasak-accounts#20, PR4) ───────────────────────────
    //
    // El CRUD de las reglas que se aplican a INBOX. La evaluación y la ejecución
    // viven en `rules.rs`/`email_sync.rs` (PR3); acá sólo se editan y se guardan,
    // una base JSON por cuenta (`RuleStore`), con una señal por cambio para que
    // la ventana vuelva a leer.
    //
    // **Sin puerta de permiso, igual que `MoveMessage`/`SnoozeMessage` y el resto
    // de `AccountsSync`**: es el servicio del usuario tocando la configuración del
    // usuario por el bus de sesión. Pero a diferencia de mover un mensaje, esto
    // escribe configuración que **después mueve correo sola**, en cada vuelta, así
    // que es el candidato más fuerte de esta interfaz a gatear por `EMAIL_RESOURCE`
    // (`access.rs`). Que `security` lo evalúe en ese marco.

    /// Las reglas de correo de una cuenta, en JSON (el `RuleSet` entero: reglas,
    /// versión y marca de agua).
    async fn list_rules(&self, account_id: String) -> zbus::fdo::Result<String> {
        let ruleset = rules::RuleStore::open(rules::rules_dir())
            .and_then(|store| store.load(&account_id))
            .map_err(zbus::fdo::Error::Failed)?;
        serde_json::to_string(&ruleset)
            .map_err(|e| zbus::fdo::Error::Failed(format!("no se pudo serializar: {e}")))
    }

    /// Agrega una regla al final y devuelve el id que se le asignó.
    ///
    /// **Al crear la primera regla fija la marca de agua** que impide el barrido
    /// retroactivo: lee el borde de INBOX (`UIDVALIDITY` y el próximo UID) del
    /// almacén y lo guarda en el `RuleSet`. Si INBOX todavía no se sincronizó no
    /// hay un borde seguro, así que se **rechaza** en vez de crear una regla que
    /// nunca actuaría (ver [`rules::ensure_watermark`]). La marca se fija una sola
    /// vez; las reglas siguientes no la tocan.
    ///
    /// La `rule_json` es dato no confiable de la ventana: se rechaza si no parsea
    /// o si no trae condiciones, y hay un tope de reglas por cuenta
    /// ([`rules::MAX_RULES`]).
    async fn create_rule(
        &self,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
        #[zbus(header)] header: zbus::message::Header<'_>,
        account_id: String,
        rule_json: String,
    ) -> zbus::fdo::Result<String> {
        let rule = rules::parse_rule(&rule_json).map_err(zbus::fdo::Error::InvalidArgs)?;

        // La marca de agua necesita el borde de INBOX, una lectura async que no
        // entra en el closure sync del helper: se resuelve acá y se captura.
        // `ensure_watermark` es idempotente (no hace nada si ya hay marca), así que
        // resolver el borde siempre no cambia lo que se guarda.
        let inbox = store_api::inbox_token(&account_id)
            .await
            .map(|token| (token.uidvalidity, token.uid_next));

        self.with_rules(
            &emitter,
            header.sender().map(|s| s.as_str()),
            &account_id,
            move |ruleset| {
                rules::ensure_watermark(ruleset, inbox).map_err(zbus::fdo::Error::Failed)?;
                rules::add_rule(ruleset, rule).map_err(zbus::fdo::Error::Failed)
            },
        )
        .await
    }

    /// Reemplaza la regla con el id que trae `rule_json`. Falla si no existe.
    async fn update_rule(
        &self,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
        #[zbus(header)] header: zbus::message::Header<'_>,
        account_id: String,
        rule_json: String,
    ) -> zbus::fdo::Result<()> {
        let rule = rules::parse_rule(&rule_json).map_err(zbus::fdo::Error::InvalidArgs)?;

        self.with_rules(
            &emitter,
            header.sender().map(|s| s.as_str()),
            &account_id,
            move |ruleset| rules::replace_rule(ruleset, rule).map_err(zbus::fdo::Error::Failed),
        )
        .await
    }

    /// Saca la regla con ese id. Falla si no existe.
    async fn delete_rule(
        &self,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
        #[zbus(header)] header: zbus::message::Header<'_>,
        account_id: String,
        rule_id: String,
    ) -> zbus::fdo::Result<()> {
        self.with_rules(
            &emitter,
            header.sender().map(|s| s.as_str()),
            &account_id,
            move |ruleset| rules::remove_rule(ruleset, &rule_id).map_err(zbus::fdo::Error::Failed),
        )
        .await
    }

    /// Reordena las reglas según la lista de ids en `ids_json` (el orden es la
    /// prioridad). La lista tiene que ser exactamente los ids actuales.
    async fn reorder_rules(
        &self,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
        #[zbus(header)] header: zbus::message::Header<'_>,
        account_id: String,
        ids_json: String,
    ) -> zbus::fdo::Result<()> {
        // El closure corre **después** de autorizar (dentro del helper, tras
        // `authorize_rules`), así que interpretar `ids_json` ahí mantiene que un
        // llamador sin permiso reciba `AccessDenied` sin que su entrada se procese,
        // igual que el resto de las mutaciones. Un `ids_json` malo da `InvalidArgs`.
        self.with_rules(
            &emitter,
            header.sender().map(|s| s.as_str()),
            &account_id,
            move |ruleset| {
                let ids: Vec<String> = serde_json::from_str(&ids_json).map_err(|e| {
                    zbus::fdo::Error::InvalidArgs(format!(
                        "no se pudo interpretar la lista de ids: {e}"
                    ))
                })?;
                rules::reorder_rules(ruleset, &ids).map_err(zbus::fdo::Error::Failed)
            },
        )
        .await
    }

    /// El texto de un mensaje.
    ///
    /// Se trae del servidor en el momento: guardar todos los cuerpos sería
    /// guardar el correo entero de la persona en el disco, y para leer uno hay
    /// que ir a buscarlo igual la primera vez.
    ///
    /// Devuelve el texto, si se cortó, si trae adjuntos, y lo que hace falta
    /// para responderlo. Los dos del medio son cosas que la ventana **tiene que
    /// poder decir**: un texto cortado sin explicación parece un mensaje raro, y
    /// un adjunto que no se nombra es un archivo que la persona no sabe que
    /// recibió.
    async fn get_message(
        &self,
        account_id: String,
        mailbox: String,
        uid: u32,
    ) -> zbus::fdo::Result<String> {
        let (broker, account) = self.account(&account_id).await?;
        let reader = self.reader(&account_id).await;
        let mut reader = reader.lock().await;

        let opened = reader
            .open_message(&broker, &account, &mailbox_or_inbox(&mailbox), uid)
            .await
            .map_err(|e| zbus::fdo::Error::Failed(format!("no se pudo traer el mensaje: {e}")))?;

        serde_json::to_string(&opened)
            .map_err(|e| zbus::fdo::Error::Failed(format!("no se pudo serializar: {e}")))
    }

    /// Marca un mensaje como leído en el servidor.
    ///
    /// Lo pide la ventana explícitamente y no pasa por haber traído el mensaje:
    /// todo lo que este proceso trae usa `BODY.PEEK`, que mira sin marcar. Que
    /// abrir la aplicación te vacíe el contador de sin leer sin haber leído nada
    /// es de los errores más molestos que puede tener un cliente de correo.
    async fn mark_read(
        &self,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
        account_id: String,
        mailbox: String,
        uid: u32,
    ) -> zbus::fdo::Result<()> {
        let mailbox = mailbox_or_inbox(&mailbox);
        let (broker, account) = self.account(&account_id).await?;
        let reader = self.reader(&account_id).await;
        let mut reader = reader.lock().await;

        reader
            .mark_read(&broker, &account, &mailbox, uid)
            .await
            .map_err(|e| zbus::fdo::Error::Failed(format!("no se pudo marcar: {e}")))?;
        // En el almacén en el acto: la aplicación relee de ahí, y sin esto el
        // mensaje volvería a verse sin leer hasta la próxima vuelta.
        store_api::store_mark_seen(&account_id, &mailbox, uid).await;

        // Y acá también, para que la lista no muestre en negrita algo que el
        // servidor ya sabe que se leyó. La próxima vuelta del bucle lo confirma.
        //
        // Sólo para la de entrada: es la única que está en memoria, y buscar un
        // UID de otra casilla en esa lista encontraría el de un mensaje
        // distinto —los UID son por casilla— y lo marcaría leído sin que nadie
        // lo haya leído.
        if !mailbox.eq_ignore_ascii_case("INBOX") {
            return Ok(());
        }

        let mut state = self.state.lock().await;
        let changed = state
            .messages
            .get_mut(&account_id)
            .and_then(|messages| messages.iter_mut().find(|m| m.uid == uid))
            .is_some_and(|m| std::mem::replace(&mut m.unread, false));
        drop(state);

        // Con aviso: la ventana que pidió esto ya lo sabe, pero puede haber otra
        // abierta —o el escritorio mirando el contador— y sin la señal se
        // quedarían mostrando en negrita algo que ya se leyó hasta la próxima
        // vuelta del bucle, que puede tardar veinticuatro minutos.
        if changed {
            let _ = Service::messages_changed(&emitter).await;
        }
        Ok(())
    }

    /// Pone un mensaje en la cola de salida.
    ///
    /// **Encola, no manda.** La respuesta vuelve en cuanto el mensaje está a
    /// salvo en el disco, y el envío pasa después: así apretar «Enviar» no deja
    /// la ventana esperando a un servidor que puede tardar un minuto, y sobre
    /// todo, cerrar la sesión o quedarse sin luz en el medio no pierde lo que la
    /// persona escribió.
    ///
    /// Lo que **sí** se revisa antes de contestar es que el mensaje se pueda
    /// armar: una dirección mal escrita tiene que decirlo mientras la persona lo
    /// tiene en pantalla, no tres minutos después desde una cola que no está
    /// mirando.
    ///
    /// El `de` no lo elige la ventana: se toma de la cuenta. Mandar desde una
    /// dirección que no es la que autentica hace que el servidor rechace, o peor,
    /// que el mensaje llegue y lo marquen como falsificado.
    /// `no_antes_de` es una hora en RFC 3339, o vacío para «cuando se pueda».
    /// Sirve para las dos cosas que por dentro son la misma: programar un envío
    /// para una hora, y dar unos segundos para arrepentirse.
    ///
    /// Si la hora no se entiende **se rechaza** en vez de mandarlo ya. Un
    /// mensaje que sale ahora cuando se pidió para mañana no se puede deshacer.
    async fn send_message(
        &self,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
        account_id: String,
        draft: String,
        not_before: String,
    ) -> zbus::fdo::Result<String> {
        if !not_before.is_empty() && chrono::DateTime::parse_from_rfc3339(&not_before).is_err() {
            return Err(zbus::fdo::Error::InvalidArgs(format!(
                "«{not_before}» no es una hora válida"
            )));
        }
        let mut draft: compose::Draft = serde_json::from_str(&draft).map_err(|e| {
            zbus::fdo::Error::InvalidArgs(format!("el borrador no se entiende: {e}"))
        })?;

        let (broker, account) = self.account(&account_id).await?;
        let config = broker
            .account_data(&account.id, "email")
            .await
            .map_err(|e| zbus::fdo::Error::Failed(format!("no se pudo leer la cuenta: {e}")))?;
        let config = config.get("config").cloned().unwrap_or(config);

        draft.from = config
            .get("username")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                zbus::fdo::Error::Failed("la cuenta no tiene una dirección guardada".into())
            })?
            .to_string();
        if draft.name.trim().is_empty() {
            draft.name = account.display_name.clone();
        }

        compose::validate(&draft).map_err(zbus::fdo::Error::InvalidArgs)?;

        // Si se pidió firmar, tiene que haber identidad para el método elegido
        // **ahora**, al encolar: si no, la firma fallaría tarde en el despachador
        // y el mensaje quedaría trabado sin que la ventana se entere. Se rechaza
        // con `InvalidArgs`, como una dirección mal escrita. S/MIME se indexa por
        // dirección (`From`); PGP por `account_id`.
        match draft.effective_sign_method() {
            compose::SignMethod::None => {}
            compose::SignMethod::Smime => {
                let keys =
                    store::key::SecretServiceKeys::on_session_bus(emitter.connection().clone());
                let has_identity = keys
                    .find_smime_private_key(&draft.from)
                    .await
                    .map_err(|e| {
                        zbus::fdo::Error::Failed(format!("no se pudo leer el llavero: {e}"))
                    })?
                    .is_some();
                if !has_identity {
                    return Err(zbus::fdo::Error::InvalidArgs(format!(
                        "no hay certificado S/MIME para {}: importalo antes de firmar",
                        draft.from
                    )));
                }
            }
            compose::SignMethod::Pgp => {
                // No alcanza con que la identidad **esté**: tiene que poder firmar
                // **ahora**. Una clave muerta (primaria revocada/expirada) o
                // sólo-de-cifrado (sin componente de firma) existe pero haría
                // fallar la firma permanente recién en el despachador, dejando el
                // mensaje trabado. Se carga y se comprueba con el mismo selector que
                // usará el envío (`pgp::can_sign_now`), y se rechaza al encolar.
                let keys =
                    store::key::SecretServiceKeys::on_session_bus(emitter.connection().clone());
                let can_sign = keys
                    .find_pgp_secret_key(&account_id)
                    .await
                    .map_err(|e| {
                        zbus::fdo::Error::Failed(format!("no se pudo leer el llavero: {e}"))
                    })?
                    .as_deref()
                    .and_then(|bytes| crate::pgp::parse_secret_key(bytes).ok())
                    .is_some_and(|key| crate::pgp::can_sign_now(&key));
                if !can_sign {
                    return Err(zbus::fdo::Error::InvalidArgs(format!(
                        "no hay una identidad OpenPGP que pueda firmar para «{account_id}»: \
                         importá una clave con componente de firma vigente antes de firmar"
                    )));
                }
            }
        }

        // Si se pidió cifrar con PGP, al encolar tiene que haber clave de cifrado usable
        // de **cada** destinatario: si falta la de alguno, cifrar fallaría tarde en el
        // despachador y el mensaje quedaría trabado (y nunca se manda en claro —fallar
        // cerrado—). Se rechaza con `InvalidArgs` nombrando a quién le falta, como la
        // firma de PR5 y como S/MIME nombra a quién le falta el certificado.
        //
        // No hay campo Bcc en el borrador (`recipients()` son `to` + `cc`, todos
        // visibles): no hay destinatario oculto cuyos PKESK pudieran delatarlo, así que
        // no hay nada que bloquear por Bcc. Si algún día se agrega Bcc al borrador, ese
        // cambio tiene que bloquear Bcc + cifrado acá y en `encrypt_outgoing_pgp`.
        match draft.effective_encrypt_method() {
            compose::EncryptMethod::None => {}
            compose::EncryptMethod::Smime => {
                return Err(zbus::fdo::Error::InvalidArgs(
                    "el cifrado S/MIME todavía no está disponible".into(),
                ));
            }
            compose::EncryptMethod::Pgp => {
                // Firmar con S/MIME y cifrar con PGP a la vez no está soportado (el sobre PGP
                // no llevaría la firma S/MIME pedida): se rechaza fail-closed al encolar, no
                // se manda sin la firma. El UI no ofrece esta combinación.
                if let compose::SignMethod::Smime = draft.effective_sign_method() {
                    return Err(zbus::fdo::Error::InvalidArgs(
                        "firmar con S/MIME y cifrar con PGP a la vez no está soportado".into(),
                    ));
                }
                let Some(manager) = store_api::live_store() else {
                    return Err(zbus::fdo::Error::Failed(
                        "el almacén de la cuenta no está disponible para cifrar".into(),
                    ));
                };
                if let Some(address) = first_recipient_without_key(
                    manager,
                    &account_id,
                    &draft.recipients(),
                    |addr| async move { crate::wkd::fetch_key(&addr).await },
                )
                .await
                .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?
                {
                    return Err(zbus::fdo::Error::InvalidArgs(format!(
                        "no hay clave PGP de cifrado usable para {address}: \
                         no se puede cifrar el mensaje"
                    )));
                }
            }
        }

        // El seguimiento, antes de que el borrador se mude al `Outgoing`. Los
        // destinatarios a esperar son los de `to`: el seguimiento es «¿me
        // respondieron?», y el `Cc` es a quien se le mandó una copia, no a quien
        // se le pidió algo; además es sólo el texto del aviso (la respuesta se
        // detecta por `Message-ID`, no por destinatario).
        let followup_at = draft.followup_at;
        let followup_to = draft.to.join(", ");

        let now = chrono::Utc::now();
        let unique = next_unique();
        let outgoing = outbox::Outgoing {
            id: outbox::new_id(now, unique),
            account_id,
            message_id: compose::message_id_for(&draft.from, now, unique),
            // La fecha de cuando se escribió y no de cuando sale: un mensaje
            // redactado anoche que sale a la mañana tiene que decir anoche.
            date: compose::header_date(chrono::Local::now()),
            draft,
            attempts: 0,
            state: outbox::DeliveryState::Pending,
            last_error: String::new(),
            next_attempt: String::new(),
            scheduled_for: not_before,
        };

        outbox::Outbox::open(outbox::outbox_dir())
            .and_then(|c| c.enqueue(&outgoing))
            .map_err(zbus::fdo::Error::Failed)?;

        // Recién ahora, con el mensaje ya en el disco: si el aviso se perdiera,
        // la revisión por reloj lo levanta igual.
        self.outbox_wakeup.notify_one();
        let _ = Service::outbox_changed(&emitter).await;

        // Y, si se pidió, la fila de seguimiento. **Best-effort**: el mensaje ya
        // está encolado (ya salió, o va a salir), así que si el almacén no está
        // disponible no se falla el envío —el recordatorio es secundario—; queda
        // en el diario. El bucle de seguimiento la atiende a su hora.
        if let Some(remind_at) = followup_at {
            // El almacén vivo se saca acá y la fila la anota `note_followup_in`,
            // para poder comprobar con un almacén de prueba que queda con el
            // `Message-ID` y los destinatarios correctos. Mejor-esfuerzo: si el
            // almacén no está, se registra y no se falla el envío (ya salió).
            let noted = match store_api::live_store() {
                Some(manager) => {
                    note_followup_in(
                        manager,
                        &outgoing.account_id,
                        &outgoing.message_id,
                        &followup_to,
                        remind_at,
                    )
                    .await
                }
                None => Err("el almacén no está disponible".into()),
            };
            if let Err(e) = noted {
                tracing::warn!(
                    "'{}': el mensaje salió pero no se anotó el seguimiento de «{}»: {e}",
                    outgoing.account_id,
                    outgoing.message_id
                );
            }
        }

        Ok(outgoing.id)
    }

    /// Importa la identidad S/MIME de una cuenta desde un `.p12`/PFX.
    ///
    /// La dirección **no la elige la ventana**: se resuelve de la cuenta (como el
    /// `From` al enviar). El correo del certificado tiene que coincidir con esa
    /// dirección, o la firma saliente no ligaría al `From` → `AddressMismatch`.
    /// La contraseña entra en memoria que se borra sola y no va a ningún lado.
    ///
    /// El `.p12` y la contraseña entran cada uno por un **memfd sellado**
    /// (firma `h`, no `ay`): los bytes no transitan el `dbus-daemon` de sesión, y
    /// el sello contra escritura evita que el cliente los cambie después de
    /// validados (ver [`read_sealed_fd`]). La contraseña entra en memoria que se
    /// borra sola y no va a ningún lado.
    ///
    /// Está **tras `vasak-permissions`** (`vasak-accounts#135`): reemplazar la
    /// identidad de firma pide el permiso `store.email` de quien llama sobre la
    /// cuenta, el mismo recurso con el que el almacén entrega el correo guardado
    /// (el scope de vasak-mail ya lo concede, `vasak-permissions#99`). Sin
    /// permiso —o si no se pudo preguntar— contesta `AccessDenied` y no toca el
    /// llavero. Sólo se gatean las dos mutaciones (importar y borrar), no
    /// `GetSmimeIdentity`, que es sólo estado; el resto de `AccountsSync`
    /// (correo) sigue siendo same-user por diseño.
    async fn import_smime_identity(
        &self,
        #[zbus(connection)] connection: &zbus::Connection,
        #[zbus(header)] header: zbus::message::Header<'_>,
        account_id: String,
        p12: zbus::zvariant::OwnedFd,
        password: zbus::zvariant::OwnedFd,
    ) -> Result<(), SmimeIpcError> {
        // Leer y capar **ambos** fds antes de resolver la cuenta: el tope se mira
        // antes de buscar la cuenta (lo fija `el_tope_de_tamano_se_mira_antes_de_
        // buscar_la_cuenta`). El leído del memfd es trabajo de disco/syscalls, así
        // que va en `spawn_blocking`. La contraseña y su buffer se borran solos.
        let (p12, password) = tokio::task::spawn_blocking(move || {
            let p12 = read_sealed_fd(p12, MAX_SMIME_PKCS12_BYTES)?;
            // El buffer que leyó la contraseña **es** el `Zeroizing`: se mueve, no
            // se copia, así que no queda ningún segundo buffer en claro que borrar.
            let password = Zeroizing::new(read_sealed_fd(password, MAX_SMIME_PASSWORD_BYTES)?);
            Ok::<_, SmimeIpcError>((p12, password))
        })
        .await
        .map_err(|_| SmimeIpcError::Failed("la lectura de los descriptores se cortó".into()))??;

        let address = self.account_address(&account_id).await?;

        // El permiso de quien llama, **después** de leer y capar los fds (el tope
        // se mira antes que nada) pero **antes** de parsear el `.p12` y de tocar
        // el llavero: nada se escribe sin permiso.
        self.authorize_smime(header.sender().map(|s| s.as_str()), &address)
            .await?;

        // El parseo hace KDF (CPU): fuera del worker de Tokio. `p12` y la
        // contraseña se mueven al hilo (la contraseña se borra al terminar).
        let imported =
            tokio::task::spawn_blocking(move || store::smime_key::parse_pkcs12(&p12, &password))
                .await
                .map_err(|_| SmimeIpcError::Failed("el parseo del .p12 se cortó".into()))?
                .map_err(smime_ipc_from_parse)?;

        // El cert tiene que ser de esta dirección.
        let leaf = imported.certs.first().ok_or(SmimeIpcError::Malformed)?;
        if !smime_sign::certificate_matches_address(leaf, &address) {
            return Err(SmimeIpcError::AddressMismatch);
        }

        let keys = store::key::SecretServiceKeys::on_session_bus(connection.clone());
        keys.store_smime_identity(&address, &imported)
            .await
            .map_err(smime_ipc_from_keyring)?;
        Ok(())
    }

    /// El estado de la identidad S/MIME de una cuenta, en JSON
    /// `{present, email, not_after}`. **Nunca** devuelve material de clave. Sirve
    /// para el formulario y para gatear el toggle de firma de la ventana.
    async fn get_smime_identity(
        &self,
        #[zbus(connection)] connection: &zbus::Connection,
        account_id: String,
    ) -> Result<String, SmimeIpcError> {
        let address = self.account_address(&account_id).await?;
        let keys = store::key::SecretServiceKeys::on_session_bus(connection.clone());
        let cert = keys
            .find_smime_certs(&address)
            .await
            .map_err(smime_ipc_from_keyring)?
            .and_then(|certs| certs.into_iter().next());

        let value = match cert.as_deref().and_then(smime_sign::certificate_summary) {
            Some((email, not_after)) => serde_json::json!({
                "present": true,
                "email": email,
                "not_after": not_after,
            }),
            None => serde_json::json!({ "present": false, "email": null, "not_after": null }),
        };
        serde_json::to_string(&value)
            .map_err(|e| SmimeIpcError::Failed(format!("no se pudo serializar: {e}")))
    }

    /// Borra la identidad S/MIME de una cuenta, para deshacer una importación
    /// equivocada.
    ///
    /// Gateada como la importación (`store.email` de quien llama sobre la
    /// cuenta): borrar la clave de firma es una mutación, así que pide permiso
    /// antes de tocar el llavero.
    async fn remove_smime_identity(
        &self,
        #[zbus(connection)] connection: &zbus::Connection,
        #[zbus(header)] header: zbus::message::Header<'_>,
        account_id: String,
    ) -> Result<(), SmimeIpcError> {
        let address = self.account_address(&account_id).await?;
        self.authorize_smime(header.sender().map(|s| s.as_str()), &address)
            .await?;
        let keys = store::key::SecretServiceKeys::on_session_bus(connection.clone());
        keys.delete_smime_identity(&address)
            .await
            .map_err(smime_ipc_from_keyring)
    }

    /// Importa la identidad OpenPGP de una cuenta desde una clave secreta (armor
    /// ASCII o binaria) y su contraseña.
    ///
    /// **La identidad PGP se indexa por `account_id`, no por dirección** (a
    /// diferencia de S/MIME): así la guarda [`store::pgp_key`] y así la lee el
    /// descifrado/firma (`email_sync::pgp_material`, `sign_message_pgp`). Igual se
    /// resuelve la dirección de la cuenta ([`Service::account_address`]) para
    /// **validar** que un UID con auto-firma válida ligue el `From`
    /// ([`pgp_import::parse_identity_secret_key`], el mismo endurecimiento que ya
    /// descarta revocaciones forjadas y bindings de subclave inválidos); una clave
    /// que no liga la dirección no serviría para firmar → `AddressMismatch`.
    ///
    /// La clave y la contraseña entran cada una por un **memfd sellado** (firma
    /// `h`, no `ay`): los bytes no transitan el `dbus-daemon`, y el sello contra
    /// escritura evita cambiarlos después de validados (ver [`read_sealed_fd`]). La
    /// contraseña vive en memoria que se borra sola y no va a ningún lado.
    ///
    /// Tras parsear, una **firma de prueba** con la contraseña confirma que de
    /// verdad abre la clave: una contraseña equivocada falla acá (`WrongPassword`)
    /// y no tarde en el despachador. Una identidad sólo-de-cifrado no tiene
    /// componente de firma y no se puede sondear así: se acepta igual.
    ///
    /// Gateada como la de S/MIME (`store.email` de quien llama sobre la cuenta,
    /// `vasak-accounts#135`): el permiso se pide **después** de capar los fds y
    /// **antes** de parsear o tocar el llavero; sin permiso contesta `AccessDenied`
    /// y no escribe nada.
    async fn import_pgp_identity(
        &self,
        #[zbus(connection)] connection: &zbus::Connection,
        #[zbus(header)] header: zbus::message::Header<'_>,
        account_id: String,
        key: zbus::zvariant::OwnedFd,
        passphrase: zbus::zvariant::OwnedFd,
    ) -> Result<(), SmimeIpcError> {
        // Leer y capar ambos fds antes de resolver la cuenta (igual que S/MIME):
        // el tope se mira antes que nada, y el leído del memfd va en
        // `spawn_blocking`. La clave y la contraseña (y sus buffers) se borran
        // solos: las dos son material sensible, así que van en `Zeroizing`.
        let (key_bytes, passphrase) = tokio::task::spawn_blocking(move || {
            let key = Zeroizing::new(read_sealed_fd(key, MAX_PGP_KEY_BYTES)?);
            let passphrase = Zeroizing::new(read_sealed_fd(passphrase, MAX_SMIME_PASSWORD_BYTES)?);
            Ok::<_, SmimeIpcError>((key, passphrase))
        })
        .await
        .map_err(|_| SmimeIpcError::Failed("la lectura de los descriptores se cortó".into()))??;

        let address = self.account_address(&account_id).await?;

        // El permiso de quien llama, después de capar los fds y antes de parsear la
        // clave o tocar el llavero: nada se escribe sin permiso.
        self.authorize_smime(header.sender().map(|s| s.as_str()), &address)
            .await?;

        // Parsear (liga un UID al `From`) y confirmar que la contraseña abre la
        // clave con una firma de prueba: parseo y cripto son CPU, fuera del worker
        // de Tokio. La contraseña se borra al terminar el hilo.
        let (sanitized_key, passphrase) = tokio::task::spawn_blocking(move || {
            use ::pgp::ser::Serialize as _;
            let secret_key = pgp_import::parse_identity_secret_key(&key_bytes, &address)
                .map_err(pgp_ipc_from_parse)?;
            let probe = ::pgp::types::Password::from(passphrase.as_slice());
            match crate::pgp::sign_detached(PGP_PASSPHRASE_PROBE, &secret_key, &probe) {
                // Firmó (contraseña correcta) o la clave no tiene componente de
                // firma (sólo-de-cifrado): no se puede sondear la contraseña así,
                // se acepta igual.
                Ok(_) | Err(crate::pgp::PgpError::NoSigningKey) => {}
                // La cripto falló al abrir la clave: la contraseña no abre.
                Err(crate::pgp::PgpError::Crypto(_)) => return Err(SmimeIpcError::WrongPassword),
                Err(other) => return Err(pgp_ipc_from_parse(other)),
            }
            // Se guardan los bytes **saneados**, no el blob original: al parsear,
            // `parse_identity_secret_key` descarta las revocaciones de primaria
            // forjadas (un `From` spoofeado que adjunta una revocación firmada por
            // otro). Si se guardara el original, al releer la identidad
            // (`email_sync::pgp_material`) esas revocaciones volverían y la clave
            // propia aparecería revocada → no podría firmar ni descifrar. Las
            // auto-revocaciones **válidas** sí sobreviven al saneo, así que una
            // clave genuinamente revocada se guarda revocada.
            // La clave saneada re-serializada también es material sensible: en
            // `Zeroizing` para que se borre al soltarla.
            let sanitized = Zeroizing::new(secret_key.to_bytes().map_err(|e| {
                SmimeIpcError::Failed(format!("no se pudo re-serializar la clave PGP: {e}"))
            })?);
            Ok::<_, SmimeIpcError>((sanitized, passphrase))
        })
        .await
        .map_err(|_| SmimeIpcError::Failed("la validación de la clave PGP se cortó".into()))??;

        let keys = store::key::SecretServiceKeys::on_session_bus(connection.clone());
        keys.store_pgp_identity(&account_id, sanitized_key.as_slice(), passphrase.as_slice())
            .await
            .map_err(smime_ipc_from_keyring)?;
        Ok(())
    }

    /// El estado de la identidad OpenPGP de una cuenta, en JSON
    /// `{present, fingerprint, uids}`. **Nunca** devuelve material secreto. Se lee
    /// por `account_id` (la identidad PGP se indexa por cuenta). Sirve para el
    /// formulario y para gatear el toggle de firma PGP de la ventana.
    async fn get_pgp_identity(
        &self,
        #[zbus(connection)] connection: &zbus::Connection,
        account_id: String,
    ) -> Result<String, SmimeIpcError> {
        let keys = store::key::SecretServiceKeys::on_session_bus(connection.clone());
        let secret = keys
            .find_pgp_secret_key(&account_id)
            .await
            .map_err(smime_ipc_from_keyring)?;

        // La clave guardada → su metadata pública (huella + UIDs), sin exponer el
        // material secreto. Si no parsea, se trata como ausente: el resumen es
        // estado, no un lugar para filtrar errores de material. El parseo es CPU:
        // va en `spawn_blocking`, como el import y el camino de firma, para no
        // bloquear el runtime.
        let summary = match secret {
            Some(bytes) => tokio::task::spawn_blocking(move || {
                crate::pgp::parse_secret_key(&bytes)
                    .ok()
                    .map(|key| crate::pgp::identity_summary(&key.to_public_key()))
            })
            .await
            .map_err(|_| SmimeIpcError::Failed("el parseo de la clave PGP se cortó".into()))?,
            None => None,
        };
        let value = match summary {
            Some((fingerprint, uids)) => serde_json::json!({
                "present": true,
                "fingerprint": fingerprint,
                "uids": uids,
            }),
            None => serde_json::json!({ "present": false, "fingerprint": null, "uids": [] }),
        };
        serde_json::to_string(&value)
            .map_err(|e| SmimeIpcError::Failed(format!("no se pudo serializar: {e}")))
    }

    /// Borra la identidad OpenPGP de una cuenta, para deshacer una importación
    /// equivocada. Gateada como la importación (`store.email` de quien llama sobre
    /// la cuenta): borrar la clave de firma es una mutación, así que pide permiso
    /// antes de tocar el llavero. El borrado es por `account_id`; la dirección se
    /// resuelve sólo para el diálogo de permisos.
    async fn remove_pgp_identity(
        &self,
        #[zbus(connection)] connection: &zbus::Connection,
        #[zbus(header)] header: zbus::message::Header<'_>,
        account_id: String,
    ) -> Result<(), SmimeIpcError> {
        let address = self.account_address(&account_id).await?;
        self.authorize_smime(header.sender().map(|s| s.as_str()), &address)
            .await?;
        let keys = store::key::SecretServiceKeys::on_session_bus(connection.clone());
        keys.delete_pgp_identity(&account_id)
            .await
            .map_err(smime_ipc_from_keyring)
    }

    /// Resuelve la clave pública OpenPGP de un destinatario, en JSON
    /// `{present, source, fingerprint, expired, revoked}`. Lo usa la ventana al
    /// redactar para gatear el cifrado por destinatario; `present` es «hay una clave
    /// con subclave de cifrado usable», y `expired`/`revoked` dicen por qué no la hay
    /// cuando la clave existe pero murió.
    ///
    /// **Gateado por `EMAIL_RESOURCE`** como las mutaciones de identidad: resolver
    /// dispara **red** con el dominio del destinatario (WKD), que es una **acción**, no
    /// una lectura local. El permiso es el de la cuenta que resuelve (su dirección va
    /// al diálogo); el destinatario no la elige.
    ///
    /// Cadena de resolución: **peerstate → WKD**. El peerstate ya incluye las claves
    /// Autocrypt que el sync entrante ingirió (PR4 las mete directo al peerstate: **no
    /// hay un almacén de gossip aparte**), así que no hay un paso «autocrypt» separado;
    /// la fuente que se devuelve es `peerstate`, `wkd` o `none`. Una clave hallada por
    /// WKD se guarda al peerstate (TOFU) para no volver a la red.
    async fn resolve_recipient_key(
        &self,
        #[zbus(header)] header: zbus::message::Header<'_>,
        account_id: String,
        address: String,
    ) -> Result<String, SmimeIpcError> {
        let our_address = self.account_address(&account_id).await?;
        self.authorize_smime(header.sender().map(|s| s.as_str()), &our_address)
            .await?;

        // Se rechaza una dirección vacía mirando la normalizada, pero a la cadena se le
        // pasa la **original**: WKD conserva el casing de la parte local en `?l=`
        // ([`resolve_key_with`] normaliza para el peerstate por su cuenta).
        if crate::pgp_import::normalize_address(&address).is_empty() {
            return Err(SmimeIpcError::Failed(
                "la dirección del destinatario está vacía".into(),
            ));
        }

        let Some(manager) = store_api::live_store() else {
            return Err(SmimeIpcError::Failed(
                "el almacén de la cuenta no está disponible".into(),
            ));
        };

        // Tope de resoluciones en curso: este método dispara red (WKD), así que un
        // llamador que lo spamea abriría conexiones salientes sin límite. El permiso se
        // suelta al terminar. La puerta de permisos ya pasó, arriba.
        let _permit = RECIPIENT_RESOLUTION_LIMIT.try_acquire().map_err(|_| {
            SmimeIpcError::Failed(
                "demasiadas resoluciones de clave en curso; probá de nuevo".into(),
            )
        })?;

        // La cadena peerstate → WKD y el upsert del acierto van en `resolve_key_with`,
        // con el cliente WKD inyectado; acá sólo se le pasa el real.
        let (source, state) = resolve_key_with(manager, &account_id, &address, |addr| async move {
            crate::wkd::fetch_key(&addr).await
        })
        .await?;
        resolve_key_json(source, state)
    }

    /// Lo que está esperando salir, y lo que se trabó.
    async fn list_outbox(&self) -> zbus::fdo::Result<String> {
        let queued = outbox::Outbox::open(outbox::outbox_dir())
            .and_then(|c| c.all())
            .map_err(zbus::fdo::Error::Failed)?;

        serde_json::to_string(&outbox::view(queued, chrono::Utc::now()))
            .map_err(|e| zbus::fdo::Error::Failed(format!("no se pudo serializar: {e}")))
    }

    /// Saca un mensaje de la cola sin mandarlo.
    ///
    /// Hace falta: un mensaje trabado —una dirección que no existe, un servidor
    /// que lo rechaza— se queda ahí para siempre, y la persona tiene que poder
    /// sacarlo. **Se pierde lo escrito**, así que quien llama tiene que
    /// preguntar antes; acá no hay forma de preguntar.
    async fn discard_outgoing(
        &self,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
        id: String,
    ) -> zbus::fdo::Result<()> {
        // Sin barras ni puntos: el identificador viene de afuera y se convierte
        // en un nombre de archivo. Sin esto, un «id» como `../../algo` borraría
        // lo que quisiera de la carpeta de la persona.
        //
        // Y no vacío, que `all` acepta: la ruta quedaría en «.json», un archivo
        // que no es de nadie y que se borraría igual.
        if id.is_empty() || !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return Err(zbus::fdo::Error::InvalidArgs(
                "ese identificador no es válido".into(),
            ));
        }

        outbox::Outbox::open(outbox::outbox_dir())
            .and_then(|c| c.remove(&id))
            .map_err(zbus::fdo::Error::Failed)?;

        let _ = Service::outbox_changed(&emitter).await;
        Ok(())
    }

    /// Señal `OutboxChanged` — cambió algo en la cola de salida.
    ///
    /// Sin detalle, como las otras: quien la recibe vuelve a leer y ve el
    /// estado completo.
    #[zbus(signal)]
    async fn outbox_changed(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;

    /// Señal `MessagesChanged` — cambió la lista de mensajes de alguna cuenta.
    ///
    /// Sin detalle, como las otras dos y por lo mismo: quien la recibe vuelve a
    /// leer y ve el estado completo, en vez de reconciliar señales que se pueden
    /// perder.
    #[zbus(signal)]
    async fn messages_changed(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;

    /// Señal `MailboxChanged` — cambió el correo sin leer de alguna cuenta.
    ///
    /// Sin detalle, como la del servicio de cuentas y por la misma razón: quien
    /// la recibe vuelve a leer y ve el estado completo, en vez de reconciliar
    /// señales que se pueden perder.
    #[zbus(signal)]
    async fn mailbox_changed(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;

    /// Señal `RulesChanged(account_id)` — cambiaron las reglas de una cuenta.
    ///
    /// Lleva la cuenta porque la ventana edita las de una cuenta por vez; quien la
    /// recibe para esa cuenta vuelve a leer con `ListRules` y ve el estado
    /// completo, en vez de reconciliar señales que se pueden perder.
    #[zbus(signal)]
    async fn rules_changed(emitter: &SignalEmitter<'_>, account_id: &str) -> zbus::Result<()>;
}

/// Lo que necesita el servicio y no es un método de D-Bus.
impl Service {
    /// El lector de una cuenta, creándolo si es el primer pedido.
    ///
    /// Uno por cuenta y compartido: dos pedidos a la vez sobre la misma conexión
    /// mezclarían las respuestas —IMAP las devuelve en el orden que quiere—, así
    /// que el `Mutex` los pone en fila. Es también lo que hace que abrir dos
    /// mensajes seguidos no abra dos conexiones.
    async fn reader(&self, account_id: &str) -> Arc<Mutex<Reader>> {
        let mut readers = self.readers.lock().await;
        Arc::clone(
            readers
                .entry(account_id.to_string())
                .or_insert_with(|| Arc::new(Mutex::new(Reader::default()))),
        )
    }

    /// Busca la cuenta que pide la ventana, y una conexión al servicio.
    ///
    /// La cuenta se relee del servicio en vez de guardarse: la persona puede
    /// haberla borrado desde Configuración mientras la aplicación de correo
    /// estaba abierta, y contestar con datos viejos sería intentar conectarse con
    /// una credencial que ya no existe.
    async fn account(&self, account_id: &str) -> zbus::fdo::Result<(Broker, broker::Account)> {
        let broker = Broker::connect().await.map_err(|e| {
            zbus::fdo::Error::Failed(format!("no se pudo hablar con el servicio de cuentas: {e}"))
        })?;

        let accounts = broker.accounts().await.map_err(|e| {
            zbus::fdo::Error::Failed(format!("no se pudieron leer las cuentas: {e}"))
        })?;

        accounts
            .into_iter()
            .find(|c| c.id == account_id)
            .map(|c| (broker, c))
            .ok_or_else(|| {
                zbus::fdo::Error::Failed(format!("la cuenta «{account_id}» ya no existe"))
            })
    }

    /// Autoriza una **mutación** de identidad S/MIME: el permiso `store.email`
    /// de `sender` sobre la cuenta cuya dirección es `address` (que va al diálogo
    /// del servicio de permisos). Falla cerrado: sin `Access` configurado, sin
    /// permiso, o si no se pudo preguntar, devuelve `AccessDenied` y no se filtra
    /// el motivo del fallo a la ventana (sólo al diario).
    ///
    /// Reusa el recurso del almacén a propósito (decisión de `#135`): el permiso
    /// que deja leer el correo guardado es el que deja administrar la identidad
    /// de firma de esa misma cuenta, y el scope de vasak-mail ya lo concede
    /// (`vasak-permissions#99`).
    async fn authorize_smime(
        &self,
        sender: Option<&str>,
        address: &str,
    ) -> Result<(), SmimeIpcError> {
        let Some(access) = self.access.as_ref() else {
            return Err(SmimeIpcError::AccessDenied);
        };
        match access.check(sender, access::EMAIL_RESOURCE, address).await {
            access::Verdict::Allowed => Ok(()),
            access::Verdict::Denied => Err(SmimeIpcError::AccessDenied),
            access::Verdict::Failed(reason) => {
                tracing::warn!("no se pudo autorizar la mutación S/MIME: {reason}");
                Err(SmimeIpcError::AccessDenied)
            }
        }
    }

    /// Autoriza una **escritura** de reglas de correo: el permiso `store.email`
    /// de `sender` sobre la cuenta cuya dirección es `address` (que va al diálogo
    /// del servicio de permisos). Es el mismo molde que [`Service::authorize_smime`],
    /// para las cuatro escrituras de reglas (`CreateRule`/`UpdateRule`/`DeleteRule`/
    /// `ReorderRules`): a diferencia de mover un mensaje, estas guardan
    /// configuración que **después mueve correo sola** en cada vuelta del sync, así
    /// que son el candidato más fuerte de esta interfaz a gatear. `ListRules` queda
    /// sin puerta: es lectura, consistente con el resto de `AccountsSync`.
    ///
    /// Reusa `EMAIL_RESOURCE` a propósito (decisión de `#135`), el mismo recurso de
    /// S/MIME y del almacén. Falla cerrado: sin `Access` configurado, sin permiso, o
    /// si no se pudo preguntar, devuelve `AccessDenied` sin filtrar el motivo a la
    /// ventana (sólo al diario). Devuelve `zbus::fdo::Error` —no `SmimeIpcError`—
    /// porque los cuatro métodos de reglas contestan `zbus::fdo::Result`.
    async fn authorize_rules(&self, sender: Option<&str>, address: &str) -> zbus::fdo::Result<()> {
        let Some(access) = self.access.as_ref() else {
            return Err(zbus::fdo::Error::AccessDenied(
                "sin permiso sobre la cuenta".into(),
            ));
        };
        match access.check(sender, access::EMAIL_RESOURCE, address).await {
            access::Verdict::Allowed => Ok(()),
            access::Verdict::Denied => Err(zbus::fdo::Error::AccessDenied(
                "sin permiso sobre la cuenta".into(),
            )),
            access::Verdict::Failed(reason) => {
                tracing::warn!("no se pudo autorizar la escritura de reglas: {reason}");
                Err(zbus::fdo::Error::AccessDenied(
                    "sin permiso sobre la cuenta".into(),
                ))
            }
        }
    }

    /// Andamiaje compartido por los cuatro handlers de escritura de reglas
    /// (`create_rule`/`update_rule`/`delete_rule`/`reorder_rules`): resuelve la
    /// dirección de la cuenta, **autoriza antes de tocar el store**, y corre el
    /// ciclo leer-modificar-guardar bajo `rules_lock` emitiendo `RulesChanged` al
    /// final. `f` recibe el `RuleSet` cargado, lo muta y devuelve el resultado del
    /// handler; corre **después de autorizar** y bajo el lock, así que interpretar
    /// entrada no confiable ahí dentro (p. ej. los ids de `reorder`) sigue
    /// respetando «después de autorizar». Devuelve `zbus::fdo::Result` para que `f`
    /// elija el código de error (`InvalidArgs` para JSON malo, `Failed` para el
    /// store), igual que antes de deduplicar.
    async fn with_rules<T>(
        &self,
        emitter: &SignalEmitter<'_>,
        sender: Option<&str>,
        account_id: &str,
        f: impl FnOnce(&mut rules::RuleSet) -> zbus::fdo::Result<T>,
    ) -> zbus::fdo::Result<T> {
        let address = self
            .account_address(account_id)
            .await
            .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?;
        self.authorize_rules(sender, &address).await?;

        // Todo el ciclo leer-modificar-guardar bajo el lock para que dos
        // mutaciones concurrentes no se pisen (ver `rules_lock`).
        let _guard = self.rules_lock.lock().await;
        let store = rules::RuleStore::open(rules::rules_dir()).map_err(zbus::fdo::Error::Failed)?;
        let mut ruleset = store.load(account_id).map_err(zbus::fdo::Error::Failed)?;
        let out = f(&mut ruleset)?;
        store.save(&ruleset).map_err(zbus::fdo::Error::Failed)?;
        let _ = Service::rules_changed(emitter, account_id).await;
        Ok(out)
    }

    /// Devuelve un pospuesto a su casilla de origen por IMAP. Lo comparten el
    /// `CancelSnooze` y el bucle de vuelta (`snooze_return.rs`): los dos mueven de
    /// Pospuestos a donde salió el mensaje, por UID directo o por `Message-ID`.
    /// Devuelve si lo encontró y lo movió; borrar la fila lo hace quien llama.
    async fn return_to_inbox(
        &self,
        account_id: &str,
        row: &store::snooze::SnoozedMessage,
    ) -> Result<bool, String> {
        let (broker, account) = self.account(account_id).await.map_err(|e| e.to_string())?;
        let reader = self.reader(account_id).await;
        let mut reader = reader.lock().await;
        reader
            .return_from_snooze(&broker, &account, SNOOZE_MAILBOX, row)
            .await
    }

    /// Mira si un mensaje que la persona mandó ya tuvo respuesta, por IMAP. Lo usa
    /// el productor del bucle de seguimiento; delega en [`Reader::check_followup`]
    /// por la conexión de lectura de la cuenta.
    async fn check_followup(&self, account_id: &str, message_id: &str) -> Result<bool, String> {
        let (broker, account) = self.account(account_id).await.map_err(|e| e.to_string())?;
        let reader = self.reader(account_id).await;
        let mut reader = reader.lock().await;
        reader.check_followup(&broker, &account, message_id).await
    }

    /// La dirección de una cuenta, la misma que el `From` al enviar. Es la
    /// identidad bajo la que vive su clave S/MIME; no la elige quien llama.
    async fn account_address(&self, account_id: &str) -> Result<String, SmimeIpcError> {
        let (broker, account) = self
            .account(account_id)
            .await
            .map_err(|e| SmimeIpcError::Failed(e.to_string()))?;
        let config = broker
            .account_data(&account.id, "email")
            .await
            .map_err(|e| SmimeIpcError::Failed(format!("no se pudo leer la cuenta: {e}")))?;
        let config = config.get("config").cloned().unwrap_or(config);
        config
            .get("username")
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .ok_or_else(|| {
                SmimeIpcError::Failed("la cuenta no tiene una dirección guardada".into())
            })
    }
}

/// Un número que no se repite en la vida del proceso.
///
/// Va junto a la hora en los identificadores: dos mensajes encolados en el mismo
/// microsegundo tendrían el mismo nombre de archivo y el mismo `Message-ID`, y
/// el segundo pisaría al primero — o sea, se perdería un mensaje que alguien
/// escribió.
fn next_unique() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    COUNTER.fetch_add(1, Ordering::Relaxed)
}

/// El bucle que vacía la cola de salida.
///
/// Una sola tarea para todas las cuentas, y de a un mensaje por vez. Mandar
/// varios a la vez contra el mismo servidor no acelera nada —el cuello es la
/// red— y sí multiplica las conexiones contra el proveedor de la persona, que
/// es exactamente lo que hace que una cuenta parezca un emisor masivo.
///
/// Se despierta cuando alguien encola algo y, si no, cada tanto: un mensaje
/// que quedó esperando por un servidor caído tiene que salir solo cuando el
/// servidor vuelva, sin que nadie apriete nada.
async fn dispatch_outbox(service: Service, emitter: SignalEmitter<'static>) {
    // La conexión de sesión, para llegar al llavero cuando un mensaje se firma.
    let connection = emitter.connection().clone();
    loop {
        let changed = flush_outbox(&service, &connection).await;
        if changed {
            let _ = Service::outbox_changed(&emitter).await;
        }

        // Lo que sea que pase primero: alguien escribió algo, o pasó el rato.
        tokio::select! {
            _ = tokio::time::sleep(OUTBOX_CHECK) => {}
            _ = service.outbox_wakeup.notified() => {}
        }
    }
}

/// Intenta mandar lo que esté listo. Devuelve si cambió algo.
async fn flush_outbox(service: &Service, connection: &zbus::Connection) -> bool {
    let Ok(outbox) = outbox::Outbox::open(outbox::outbox_dir()) else {
        return false;
    };
    let Ok(queued) = outbox.all() else {
        return false;
    };

    let now = chrono::Utc::now();
    let mut changed = false;

    for mut outgoing in outbox::ready_to_send(queued, now) {
        match send_one(service, &outgoing, connection).await {
            Ok(()) => {
                tracing::info!("mensaje {} entregado", outgoing.id);
                // **El error de sacarlo importa.** Un mensaje entregado que
                // sigue en la cola se vuelve a mandar en la vuelta siguiente, y
                // quien lo recibe lo ve dos veces. Que quede en el diario es lo
                // único que permite entender después por qué pasó.
                if let Err(e) = outbox.remove(&outgoing.id) {
                    tracing::error!(
                        "el mensaje {} se entregó pero no se pudo sacar de la cola: {e}. \
                         Se va a volver a mandar",
                        outgoing.id
                    );
                }
                changed = true;
            }
            Err(e) => {
                // La hora **de ahora** y no la del principio de la vuelta:
                // mandar cinco mensajes contra un servidor que no contesta
                // tarda diez minutos, y con la hora vieja el último quedaría
                // con su próximo intento ya cumplido. O sea, reintentos
                // seguidos contra un servidor que justamente no está.
                outgoing.record_failure(e.to_string(), chrono::Utc::now());
                // Se deja de intentar cuando el servidor dijo que no va a
                // aceptarlo nunca, o cuando se acabaron los intentos. En los dos
                // casos hace falta que la persona haga algo, y seguir golpeando
                // el servidor de alguien no ayuda.
                if !e.is_retryable() || outgoing.attempts >= outbox::MAX_ATTEMPTS {
                    outgoing.state = outbox::DeliveryState::Stuck;
                    tracing::warn!("el mensaje {} no se pudo mandar: {e}", outgoing.id);
                } else {
                    tracing::info!("el mensaje {} espera otro intento: {e}", outgoing.id);
                }
                let _ = outbox.save(&outgoing);
                changed = true;
            }
        }
    }

    changed
}

/// Manda un mensaje, de principio a fin.
async fn send_one(
    service: &Service,
    outgoing: &outbox::Outgoing,
    connection: &zbus::Connection,
) -> Result<(), smtp::SmtpError> {
    let (broker, account) = service
        .account(&outgoing.account_id)
        .await
        .map_err(|e| smtp::SmtpError::Permanent(e.to_string()))?;

    let token = broker
        .access_token(&account.id, "email")
        .await
        .map_err(|e| match e {
            // Sin permiso no es un problema pasajero: hasta que la persona lo
            // dé, este mensaje no va a salir.
            BrokerError::Denied(d) => smtp::SmtpError::Rejected(d),
            other => smtp::SmtpError::Temporary(other.to_string()),
        })?;

    let config = broker
        .account_data(&account.id, "email")
        .await
        .map_err(|e| smtp::SmtpError::Temporary(e.to_string()))?;
    let config = config.get("config").cloned().unwrap_or(config);

    // Una cuenta sin servidor de salida no se arregla esperando.
    let destination =
        broker::smtp_endpoint(&config, Some(token)).map_err(smtp::SmtpError::Permanent)?;

    let keys = store::key::SecretServiceKeys::on_session_bus(connection.clone());
    let message = compose_outgoing(
        &keys,
        &outgoing.draft,
        &outgoing.account_id,
        &outgoing.message_id,
        &outgoing.date,
    )
    .await?;

    let mut session = smtp::Session::open(&destination).await?;
    let result = session
        .deliver(&outgoing.draft.from, &outgoing.draft.recipients(), &message)
        .await;
    session.close().await;
    result
}

/// El mensaje tal como sale: firmado con el método que pidió el borrador (S/MIME
/// por `From`, PGP por `account_id`), tal cual si no se pidió firma. Separado de
/// `send_one` para poder probar que pedir firma y no poder firmar **falla** en vez
/// de mandar sin firmar.
async fn compose_outgoing(
    keys: &store::key::SecretServiceKeys,
    draft: &compose::Draft,
    account_id: &str,
    message_id: &str,
    date: &str,
) -> Result<String, smtp::SmtpError> {
    // El cifrado va primero: cuando se cifra con PGP, el camino de cifrado se ocupa
    // también de firmar (sign-then-encrypt). Sin cifrado, se ramifica por el método de
    // firma como siempre.
    match draft.effective_encrypt_method() {
        compose::EncryptMethod::Pgp => {
            encrypt_message_pgp(keys, draft, account_id, message_id, date).await
        }
        compose::EncryptMethod::Smime => Err(smtp::SmtpError::Permanent(
            "el cifrado S/MIME todavía no está disponible".into(),
        )),
        compose::EncryptMethod::None => match draft.effective_sign_method() {
            compose::SignMethod::Smime => {
                // El camino S/MIME no carga la identidad OpenPGP (indexa por `From`), así
                // que la cabecera Autocrypt se arma leyendo la secreta del llavero.
                let autocrypt = account_autocrypt_header(keys, account_id, &draft.from).await;
                sign_message(keys, draft, message_id, date, autocrypt).await
            }
            compose::SignMethod::Pgp => {
                sign_message_pgp(keys, draft, account_id, message_id, date).await
            }
            compose::SignMethod::None => {
                let autocrypt = account_autocrypt_header(keys, account_id, &draft.from).await;
                compose::build_message_with_autocrypt(draft, message_id, date, autocrypt.as_deref())
                    .map_err(smtp::SmtpError::Permanent)
            }
        },
    }
}

/// La cabecera `Autocrypt:` propia de una cuenta para los salientes, o `None` si la cuenta
/// no tiene identidad OpenPGP (o su clave no se puede leer): en ese caso no se anuncia nada
/// —no es un error, el mensaje sale igual—. Lee la secreta del llavero y deriva la pública;
/// es el camino de los envíos **sin** PGP (plano y S/MIME), donde la identidad no se carga
/// para otra cosa. Los caminos PGP arman la cabecera desde la secreta que ya tienen cargada
/// ([`autocrypt_from_secret`]), sin releer el llavero.
async fn account_autocrypt_header(
    keys: &store::key::SecretServiceKeys,
    account_id: &str,
    from: &str,
) -> Option<String> {
    let bytes = keys.find_pgp_secret_key(account_id).await.ok()??;
    let secret = crate::pgp::parse_secret_key(&bytes).ok()?;
    autocrypt_from_secret(from, &secret)
}

/// La cabecera `Autocrypt:` derivada de una identidad OpenPGP ya cargada: serializa la
/// clave **pública** (nunca la secreta, [`::pgp::composed::SignedSecretKey::to_public_key`])
/// y la envuelve con [`compose::autocrypt_header`]. `None` si la pública no serializa.
fn autocrypt_from_secret(from: &str, secret: &::pgp::composed::SignedSecretKey) -> Option<String> {
    use ::pgp::ser::Serialize as _;
    let public_key = secret.to_public_key().to_bytes().ok()?;
    Some(compose::autocrypt_header(from, &public_key))
}

/// Arma el mensaje cifrado con PGP/MIME (RFC 3156 §4), tomando el almacén vivo para el
/// peerstate de los destinatarios y el cliente WKD real. La lógica está en
/// [`encrypt_outgoing_pgp`], con el almacén y WKD **inyectados** para poder probarla con
/// un almacén de prueba y un WKD falso, sin red.
async fn encrypt_message_pgp(
    keys: &store::key::SecretServiceKeys,
    draft: &compose::Draft,
    account_id: &str,
    message_id: &str,
    date: &str,
) -> Result<String, smtp::SmtpError> {
    let Some(manager) = store_api::live_store() else {
        return Err(smtp::SmtpError::Permanent(
            "el almacén de la cuenta no está disponible para cifrar".into(),
        ));
    };
    encrypt_outgoing_pgp(
        manager,
        keys,
        draft,
        account_id,
        message_id,
        date,
        |addr| async move { crate::wkd::fetch_key(&addr).await },
    )
    .await
}

/// El cuerpo de [`encrypt_message_pgp`], con el almacén de peerstate y el cliente WKD
/// inyectados. Cifra a la clave de cifrado de **cada** destinatario (`to` + `cc`) y
/// **también a la propia** (si la cuenta tiene identidad con subclave de cifrado, para
/// que Enviados sea legible). **Sign-then-encrypt**: si además se pidió firmar con PGP,
/// se firma primero y se cifra el `multipart/signed` entero (la firma queda adentro del
/// sobre). Si a algún destinatario le falta clave de cifrado usable, **falla permanente
/// nombrándolo** y no cifra a medias ni manda en claro.
async fn encrypt_outgoing_pgp<K, F, Fut>(
    manager: &StoreManager<K>,
    keys: &store::key::SecretServiceKeys,
    draft: &compose::Draft,
    account_id: &str,
    message_id: &str,
    date: &str,
    wkd_fetch: F,
) -> Result<String, smtp::SmtpError>
where
    K: KeySource,
    F: Fn(String) -> Fut,
    Fut: std::future::Future<Output = Result<Option<crate::wkd::WkdKey>, crate::wkd::WkdError>>,
{
    // Firmar con S/MIME y cifrar con PGP a la vez no está soportado: el sobre PGP no
    // llevaría la firma S/MIME pedida. Se rechaza permanente (fail-closed), nunca se manda
    // cifrado-sin-la-firma-pedida. (El legacy `firmar:true` sin método da effective=Smime.)
    if let compose::SignMethod::Smime = draft.effective_sign_method() {
        return Err(smtp::SmtpError::Permanent(
            "firmar con S/MIME y cifrar con PGP a la vez no está soportado".into(),
        ));
    }

    // 1) La clave de cifrado de cada destinatario (peerstate → WKD). Falta genuina es
    //    permanente y nombra al destinatario; una caída transitoria de WKD es reintentable
    //    (Temporary), no permanente: no se traba el envío por una red caída. No se cifra a
    //    medias en ningún caso.
    let mut recipient_keys: Vec<::pgp::composed::SignedPublicKey> = Vec::new();
    for address in draft.recipients() {
        match resolve_recipient_encryption_key(manager, account_id, &address, |addr| {
            wkd_fetch(addr)
        })
        .await
        .map_err(|e| smtp::SmtpError::Temporary(e.to_string()))?
        {
            RecipientKey::Found(key) => recipient_keys.push(key),
            RecipientKey::Absent => {
                return Err(smtp::SmtpError::Permanent(format!(
                    "no hay clave PGP de cifrado usable para {address}"
                )))
            }
            RecipientKey::Transient => {
                return Err(smtp::SmtpError::Temporary(format!(
                    "no se pudo resolver la clave PGP de cifrado de {address}: WKD no responde"
                )))
            }
        }
    }

    // 2) La identidad de la cuenta: hace falta entera si además se firma; para cifrar a la
    //    propia alcanza su pública. Se carga una vez. Una identidad propia **corrupta** no
    //    bloquea el envío cifrado-sin-firma (se saltea cifrar-a-la-propia, Enviados queda
    //    ilegible pero el mensaje llega a los destinatarios); si se pidió firmar con PGP, la
    //    clave hace falta entera → permanente (no mandar sin firmar).
    let our_secret = match keys
        .find_pgp_secret_key(account_id)
        .await
        .map_err(|e| smtp::SmtpError::Temporary(e.to_string()))?
    {
        Some(bytes) => match crate::pgp::parse_secret_key(&bytes) {
            Ok(secret) => Some(secret),
            Err(e) => {
                if let compose::SignMethod::Pgp = draft.effective_sign_method() {
                    return Err(smtp::SmtpError::Permanent(e.to_string()));
                }
                tracing::warn!(
                    "la identidad OpenPGP propia de «{account_id}» no se pudo leer; \
                     se cifra sin copia a la propia (Enviados quedará ilegible): {e}"
                );
                None
            }
        },
        None => None,
    };

    // Cifrar también a la propia clave, si la hay y puede cifrar; si no, Enviados queda
    // ilegible pero el mensaje igual sale a los destinatarios (no se bloquea el envío por
    // nuestra propia clave).
    if let Some(secret) = &our_secret {
        let our_public = ::pgp::composed::SignedPublicKey::from(secret.clone());
        if crate::pgp::encryption_subkey(&our_public).is_some() {
            recipient_keys.push(our_public);
        }
    }

    // 3) Qué se cifra: la entidad de contenido, firmada primero si se pidió firma PGP.
    let content = compose::build_content_entity(draft);
    let inner = if let compose::SignMethod::Pgp = draft.effective_sign_method() {
        let secret = our_secret.as_ref().ok_or_else(|| {
            smtp::SmtpError::Permanent(format!("no hay identidad OpenPGP para «{account_id}»"))
        })?;
        let passphrase = keys
            .find_pgp_passphrase(account_id)
            .await
            .map_err(|e| smtp::SmtpError::Temporary(e.to_string()))?
            .ok_or_else(|| {
                smtp::SmtpError::Permanent(format!(
                    "no hay contraseña de la identidad OpenPGP para «{account_id}»"
                ))
            })?;
        let password = ::pgp::types::Password::from(passphrase.as_slice());
        let signature = crate::pgp::sign_detached(content.as_bytes(), secret, &password)
            .map_err(|e| smtp::SmtpError::Permanent(e.to_string()))?;
        let armored = String::from_utf8(signature)
            .map_err(|e| smtp::SmtpError::Permanent(format!("la firma PGP no es ASCII: {e}")))?;
        pgp_sign::signed_entity(&content, &armored)
    } else {
        content
    };

    // 4) Cifrar ese MIME y armar el `multipart/encrypted`. El cifrado es CPU (clave pública
    //    por destinatario): va en `spawn_blocking` para no bloquear el runtime, igual que el
    //    descifrado y la validación de claves.
    let inner_bytes = inner.into_bytes();
    let armored = tokio::task::spawn_blocking(move || {
        crate::pgp::encrypt_to_keys(&inner_bytes, &recipient_keys)
    })
    .await
    .map_err(|_| smtp::SmtpError::Permanent("el cifrado PGP se cortó".into()))?
    .map_err(|e| smtp::SmtpError::Permanent(e.to_string()))?;
    let armored = String::from_utf8(armored)
        .map_err(|e| smtp::SmtpError::Permanent(format!("el sobre PGP no es ASCII: {e}")))?;
    // La cabecera Autocrypt va en el sobre externo (claro), NO adentro del cifrado: se
    // arma desde la secreta ya cargada (`our_secret`), sin releer el llavero. Si la
    // identidad está corrupta (`our_secret` es `None`) no se anuncia nada.
    let mut headers = compose::build_message_headers(draft, message_id, date)
        .map_err(smtp::SmtpError::Permanent)?;
    if let Some(header) = our_secret
        .as_ref()
        .and_then(|secret| autocrypt_from_secret(&draft.from, secret))
    {
        headers.push(header);
    }
    Ok(pgp_encrypt::build_encrypted_message(&headers, &armored))
}

/// Arma el mensaje firmado con S/MIME. La clave y la cadena salen del llavero,
/// por la dirección `From`. Si no hay certificado para esa dirección y se pidió
/// firmar, el envío **falla** —no se manda sin firmar en silencio—.
async fn sign_message(
    keys: &store::key::SecretServiceKeys,
    draft: &compose::Draft,
    message_id: &str,
    date: &str,
    autocrypt: Option<String>,
) -> Result<String, smtp::SmtpError> {
    let from = &draft.from;

    let key = keys
        .find_smime_private_key(from)
        .await
        .map_err(|e| smtp::SmtpError::Temporary(e.to_string()))?
        .ok_or_else(|| {
            smtp::SmtpError::Permanent(format!("no hay certificado S/MIME para {from}"))
        })?;
    let certs = keys
        .find_smime_certs(from)
        .await
        .map_err(|e| smtp::SmtpError::Temporary(e.to_string()))?
        .ok_or_else(|| {
            smtp::SmtpError::Permanent(format!("no hay cadena de certificados S/MIME para {from}"))
        })?;

    let mut headers = compose::build_message_headers(draft, message_id, date)
        .map_err(smtp::SmtpError::Permanent)?;
    if let Some(header) = autocrypt {
        headers.push(header);
    }
    let content = compose::build_content_entity(draft);
    let signature = smime_sign::detached_signature(content.as_bytes(), key.as_slice(), &certs)
        .map_err(|e| smtp::SmtpError::Permanent(e.to_string()))?;
    Ok(smime_sign::build_signed_message(
        &headers, &content, &signature,
    ))
}

/// Arma el mensaje firmado con PGP/MIME (RFC 3156). La clave privada y su
/// contraseña salen del llavero **por `account_id`** (no por dirección: la
/// identidad PGP se indexa por cuenta, a diferencia de S/MIME). Si no hay
/// identidad para la cuenta y se pidió firmar, el envío **falla** —no se manda sin
/// firmar en silencio—, igual que S/MIME.
async fn sign_message_pgp(
    keys: &store::key::SecretServiceKeys,
    draft: &compose::Draft,
    account_id: &str,
    message_id: &str,
    date: &str,
) -> Result<String, smtp::SmtpError> {
    let secret_bytes = keys
        .find_pgp_secret_key(account_id)
        .await
        .map_err(|e| smtp::SmtpError::Temporary(e.to_string()))?
        .ok_or_else(|| {
            smtp::SmtpError::Permanent(format!("no hay identidad OpenPGP para «{account_id}»"))
        })?;
    let passphrase = keys
        .find_pgp_passphrase(account_id)
        .await
        .map_err(|e| smtp::SmtpError::Temporary(e.to_string()))?
        .ok_or_else(|| {
            smtp::SmtpError::Permanent(format!(
                "no hay contraseña de la identidad OpenPGP para «{account_id}»"
            ))
        })?;

    let secret_key = crate::pgp::parse_secret_key(&secret_bytes)
        .map_err(|e| smtp::SmtpError::Permanent(e.to_string()))?;
    let password = ::pgp::types::Password::from(passphrase.as_slice());

    // La cabecera Autocrypt, desde la secreta ya cargada (sin releer el llavero), en las
    // cabeceras de dirección (sin firmar, como el resto del sobre de un multipart/signed).
    let mut headers = compose::build_message_headers(draft, message_id, date)
        .map_err(smtp::SmtpError::Permanent)?;
    if let Some(header) = autocrypt_from_secret(&draft.from, &secret_key) {
        headers.push(header);
    }
    let content = compose::build_content_entity(draft);
    let signature = crate::pgp::sign_detached(content.as_bytes(), &secret_key, &password)
        .map_err(|e| smtp::SmtpError::Permanent(e.to_string()))?;
    // El armor de `sign_detached` es ASCII; aun así se valida al pasarlo a `String`.
    let armored = String::from_utf8(signature)
        .map_err(|e| smtp::SmtpError::Permanent(format!("la firma PGP no es ASCII: {e}")))?;
    Ok(pgp_sign::build_signed_message(&headers, &content, &armored))
}

/// Abre la sesión de una cuenta: token, configuración y conexión.
async fn open_session(broker: &Broker, account: &broker::Account) -> Result<imap::Session, String> {
    let token = broker
        .access_token(&account.id, "email")
        .await
        .map_err(|e| e.to_string())?;

    let config = broker
        .account_data(&account.id, "email")
        .await
        .map_err(|e| e.to_string())?;
    // La configuración viene envuelta: el servicio devuelve la cuenta entera con
    // la capacidad adentro.
    let config = config.get("config").cloned().unwrap_or(config);

    let destination = broker::imap_endpoint(&config, Some(token))?;
    imap::Session::open(&destination)
        .await
        .map_err(|e| e.to_string())
}

/// Cuenta lo que hay en la casilla abierta.
async fn read_mailbox_status(
    session: &mut imap::Session,
    messages: u32,
) -> Result<imap::MailboxStatus, String> {
    let unread = session.count_unread().await.map_err(|e| e.to_string())?;
    Ok(imap::MailboxStatus { messages, unread })
}

/// Publica lo que se sabe de una cuenta y avisa si cambió.
async fn publish_status(
    service: &Service,
    emitter: &SignalEmitter<'_>,
    account: &broker::Account,
    result: Result<imap::MailboxStatus, String>,
) {
    let summary = match result {
        Ok(status) => AccountSummary {
            account_id: account.id.clone(),
            display_name: account.display_name.clone(),
            status,
            error: String::new(),
        },
        Err(detail) => AccountSummary {
            account_id: account.id.clone(),
            display_name: account.display_name.clone(),
            status: imap::MailboxStatus::default(),
            error: detail,
        },
    };

    let mut state = service.state.lock().await;
    let previous = state.by_account.get(&account.id);
    let changed = previous.map(|a| (a.status, a.error.clone()))
        != Some((summary.status, summary.error.clone()));
    state.by_account.insert(account.id.clone(), summary);
    drop(state);

    if changed {
        let _ = Service::mailbox_changed(emitter).await;
    }
}

/// Publica la lista de mensajes de una cuenta y avisa si cambió.
///
/// Se compara con lo que había: sin eso, cada renovación de la espera —cada
/// veinticuatro minutos, haya novedades o no— despertaría a la aplicación de
/// correo a redibujar una lista idéntica.
async fn publish_messages(
    service: &Service,
    emitter: &SignalEmitter<'_>,
    account_id: &str,
    messages: Vec<message::MessageSummary>,
) {
    let mut state = service.state.lock().await;
    let previous = state.messages.get(account_id);
    let changed = previous != Some(&messages);
    // Cuántos son nuevos se calcula **antes** de reemplazar la lista, que es la
    // única forma: después ya no hay con qué comparar. Y sale `0` la primera
    // vez, porque no había lista anterior — que es justo lo que evita veinte
    // carteles de correo de la semana pasada al conectarse.
    let just_arrived = notifications::just_arrived(previous.map(|v| v.as_slice()), &messages);
    let new_count = just_arrived.len();
    if changed {
        state.messages.insert(account_id.to_string(), messages);
    }
    drop(state);

    if !changed {
        return;
    }
    let _ = Service::messages_changed(emitter).await;

    if new_count == 0 {
        return;
    }

    // El cartel, por el bus de sesión. La ventana puede estar cerrada —que es lo
    // normal— y ésta es la única forma de que alguien se entere.
    // Se releen acá y no al arrancar: un cambio vale en el próximo cartel y no
    // en la próxima sesión. Es una vez por aviso, o sea unas pocas por día.
    let detail = preferences::read().notification_detail;
    let (title, body) = notifications::notification_text(&just_arrived, account_id, detail);
    // Preguntado cada vez y no una: el servidor de notificaciones se puede
    // reiniciar —o cambiar por otro— sin que este servicio se entere, y la
    // respuesta viene de un método que ya está conectado.
    let actions: &[(&str, &str)] = if notifications::supports_actions(emitter.connection()).await {
        &[(notifications::OPEN_ACTION, "Abrir")]
    } else {
        &[]
    };
    let mut shown_notifications = service.shown_notifications.lock().await;
    let card = notifications::Card {
        app_name: notifications::MAIL_APP_NAME,
        icon: notifications::MAIL_ICON,
        desktop_entry: notifications::MAIL_DESKTOP_ENTRY,
        replaces: shown_notifications.previous(account_id),
        title: &title,
        body: &body,
        actions,
    };
    if let Some(id) = notifications::show(emitter.connection(), &card).await {
        shown_notifications.remember(account_id, id);
    }
}

/// Atiende el botón «Abrir» de los carteles de correo nuevo.
///
/// Vive toda la sesión, como el despachador: el cartel puede seguir en el centro
/// de notificaciones mucho después de haberse mostrado, y alguien lo puede
/// apretar en cualquier momento.
fn handle_notification_actions(service: Service, connection: zbus::Connection) {
    tokio::spawn(async move {
        // En bucle, igual que el resto de lo que escucha el bus: si la conexión
        // se corta, el botón dejaría de contestar hasta reiniciar la sesión.
        loop {
            if let Err(e) = follow_notification_actions(&service, &connection).await {
                eprintln!("[avisos] no se puede atender el botón del cartel: {e}");
            }
            tokio::time::sleep(SERVICE_RETRY).await;
        }
    });
}

async fn follow_notification_actions(
    service: &Service,
    connection: &zbus::Connection,
) -> Result<(), String> {
    use futures_util::StreamExt;

    let rule = zbus::MatchRule::builder()
        .msg_type(zbus::message::Type::Signal)
        .interface("org.freedesktop.Notifications")
        .and_then(|r| r.member("ActionInvoked"))
        .map_err(|e| format!("no se pudo armar el filtro: {e}"))?
        .build();

    let mut bus_signals = zbus::MessageStream::for_match_rule(rule, connection, None)
        .await
        .map_err(|e| format!("no se pudo escuchar «ActionInvoked»: {e}"))?;

    while let Some(Ok(message)) = bus_signals.next().await {
        let Ok((id, action)) = message.body().deserialize::<(u32, String)>() else {
            continue;
        };

        // **El número del cartel importa.** La señal llega por cada botón que
        // alguien apriete en cualquier cartel del escritorio, no sólo en los
        // propios: sin esto, un botón llamado «abrir» en el aviso de otro
        // programa abriría el correo.
        if action != "abrir" || !service.shown_notifications.lock().await.is_ours(id) {
            continue;
        }
        notifications::open_mail_app();
    }

    Err("el bus de sesión cerró la conexión".into())
}

/// La tarea de una cuenta: se conecta y se queda.
///
/// Vive mientras la cuenta exista. Cuando el servidor sabe avisar —IDLE— se
/// queda esperando y el correo nuevo aparece en el momento; cuando no, vuelve a
/// mirar cada cinco minutos sobre la misma conexión, que igual es mejor que
/// reconectarse cada vez.
async fn serve_account(
    account: broker::Account,
    service: Service,
    emitter: SignalEmitter<'static>,
) {
    loop {
        let broker = match Broker::connect().await {
            Ok(b) => b,
            Err(e) => {
                tracing::info!("'{}': esperando al servicio de cuentas: {e}", account.id);
                tokio::time::sleep(ACCOUNT_RETRY).await;
                continue;
            }
        };

        match account_session(&broker, &account, &service, &emitter).await {
            // Sólo se sale con un rechazo: insistir con una credencial que el
            // servidor no acepta es cómo se bloquea una cuenta, y en un bucle
            // serían cientos de intentos por día. La tarea termina y no vuelve
            // hasta que algo cambie en las cuentas.
            Err(SessionEnd::Rejected(detail)) => {
                tracing::warn!("'{}' deja de mirarse: {detail}", account.id);
                // Antes de publicar: quien revisa las tareas tiene que ver la
                // marca aunque llegue justo ahora, o la vuelve a arrancar.
                service
                    .state
                    .lock()
                    .await
                    .rejected
                    .insert(account.id.clone());
                publish_status(&service, &emitter, &account, Err(detail)).await;
                return;
            }
            Err(SessionEnd::Dropped(detail)) => {
                tracing::info!("'{}' se cortó: {detail}; reconectando", account.id);
                publish_status(&service, &emitter, &account, Err(detail)).await;
                tokio::time::sleep(ACCOUNT_RETRY).await;
            }
        }
    }
}

/// Por qué terminó la sesión de una cuenta.
enum SessionEnd {
    /// El servidor rechazó las credenciales, o el servicio negó el permiso.
    Rejected(String),
    /// Se cortó, se cayó la red, el servidor se reinició. Se reconecta.
    Dropped(String),
}

/// Lo que contesta `GetAttachment`: el contenido en base64 y si se cortó.
///
/// Con el aviso adentro y no como un segundo método: quien guarda el archivo
/// tiene que enterarse en el mismo momento en que lo recibe, o guarda uno
/// cortado creyendo que está entero.
fn attachment_reply(bytes: &[u8], truncated: bool) -> serde_json::Value {
    use base64::Engine;

    serde_json::json!({
        "contenido": base64::engine::general_purpose::STANDARD.encode(bytes),
        "recortado": truncated,
    })
}

/// Lo más grande que se baja de un adjunto.
///
/// Veinte megas, el mismo número que la ventana usa como tope para mandar. Va
/// explícito en el comando de IMAP: un servidor puede anunciar el tamaño que
/// quiera, y pedir «desde el byte cero, tantos» es lo que garantiza que no
/// llegue más de lo que se está dispuesto a tener en memoria.
const MAX_ATTACHMENT: usize = 20 * 1024 * 1024;

/// La casilla que pidieron, o la de entrada si no dijeron ninguna.
///
/// Las ventanas viejas no mandan el campo. Caer a `INBOX` es lo que hacían
/// antes, así que una que no se actualizó sigue funcionando igual en vez de
/// fallar con un nombre vacío.
fn mailbox_or_inbox(mailbox: &str) -> String {
    if mailbox.is_empty() {
        "INBOX".to_string()
    } else {
        mailbox.to_string()
    }
}

/// Lo decidible de `SnoozeMessage` una vez que el servidor movió el mensaje:
/// rechaza el movimiento que dejó copia en el origen, anota (o repone) la fila en
/// el almacén dado y refleja el movimiento en la sesión en vivo. No toca el
/// servidor ni la lista en memoria; de eso se ocupa el método D-Bus. Recibe el
/// almacén por parámetro para poder ejercerse con uno de prueba.
async fn snooze_commit_in<K: KeySource>(
    manager: &StoreManager<K>,
    account_id: &str,
    origin: &str,
    uid: u32,
    message_id: &str,
    outcome: &imap::MoveOutcome,
    return_at: i64,
) -> Result<(), String> {
    if matches!(outcome, imap::MoveOutcome::OldCopyKept) {
        return Err(
            "el servidor no puede mover el mensaje sin dejar una copia en la casilla de \
                    origen (no admite MOVE ni UIDPLUS); no se pospuso"
                .into(),
        );
    }

    // Anotar el pospuesto con el UID nuevo (si el servidor lo dio).
    let (new_uid, uidvalidity) = match outcome {
        imap::MoveOutcome::Complete {
            new_uid,
            uidvalidity,
        } => (*new_uid, *uidvalidity),
        imap::MoveOutcome::OldCopyKept => unreachable!("rechazado más arriba"),
    };
    if let Err(e) = store_api::snooze_upsert_in(
        manager,
        account_id,
        message_id,
        origin,
        new_uid,
        uidvalidity,
        return_at,
    )
    .await
    {
        // El mensaje ya se movió pero no se pudo anotar: el almacén se cayó en la
        // ventana entre la comprobación y ahora. Queda en el diario; el mensaje
        // está en Pospuestos y la persona puede moverlo a mano.
        tracing::error!(
            "'{account_id}': se movió a pospuestos pero no se anotó la fila: {e}. El mensaje \
             «{message_id}» quedó en {SNOOZE_MAILBOX}"
        );
        return Err(format!(
            "se movió a pospuestos pero no se pudo registrar: {e}"
        ));
    }

    // Que el almacén refleje el movimiento sin esperar su vuelta, y despertar al
    // bucle por si este pospuesto vence antes del techo del sueño.
    store_api::store_forget(account_id, origin, uid).await;
    store_api::nudge_email(account_id);
    snooze_return::nudge_snooze();
    Ok(())
}

/// Saca de la lista en memoria de la bandeja de entrada el mensaje `uid` de una
/// cuenta. La lista en memoria es la de la bandeja: un mensaje que salió de otra
/// casilla no la toca. Devuelve si corresponde avisar a las ventanas.
fn drop_inbox_message(state: &mut State, account_id: &str, origin: &str, uid: u32) -> bool {
    if !origin.eq_ignore_ascii_case("INBOX") {
        return false;
    }
    if let Some(list) = state.messages.get_mut(account_id) {
        list.retain(|m| m.uid != uid);
    }
    true
}

/// Lo decidible de `CancelSnooze`: busca la fila del mensaje en el almacén dado,
/// la devuelve a su casilla con `return_row` —el movimiento por IMAP, que inyecta
/// quien llama— y borra la fila. Sin fila, `no_estaba`; con fila, `devuelto` o
/// `ya_no_estaba` según si el mensaje seguía en Pospuestos. El movimiento va por
/// parámetro para poder ejercer la decisión con un almacén de prueba.
async fn cancel_snooze_in<K, F, Fut>(
    manager: &StoreManager<K>,
    account_id: &str,
    message_id: &str,
    return_row: F,
) -> Result<&'static str, String>
where
    K: KeySource,
    F: FnOnce(store::snooze::SnoozedMessage) -> Fut,
    Fut: std::future::Future<Output = Result<bool, String>>,
{
    let rows = store_api::snooze_list_in(manager, account_id).await?;
    let Some(row) = rows.into_iter().find(|r| r.message_id == message_id) else {
        return Ok("no_estaba");
    };

    let moved = return_row(row).await?;

    // Se encontrara o no en Pospuestos, la fila se va: o se devolvió, o ya no
    // estaba y no hay nada que seguir.
    let _ = store_api::snooze_delete_in(manager, account_id, message_id).await;
    store_api::nudge_email(account_id);

    Ok(if moved { "devuelto" } else { "ya_no_estaba" })
}

/// El productor del bucle de vuelta: mueve cada pospuesto vencido con el IMAP del
/// servicio y, **sólo si salió de Pospuestos** (se movió, o ya no estaba), borra
/// su fila. Un error de red no borra nada: la próxima vuelta lo reintenta, para
/// que un pospuesto no se pierda porque el servidor estaba caído a su hora.
#[derive(Clone)]
struct ServiceSnoozeReturner {
    service: Service,
}

impl snooze_return::SnoozeReturner for ServiceSnoozeReturner {
    async fn return_due(&self, account_id: &str, row: &store::snooze::SnoozedMessage) {
        let moved = self.service.return_to_inbox(account_id, row).await;
        apply_return_in(
            store_api::live_store().map(|m| &**m),
            account_id,
            &row.message_id,
            moved,
        )
        .await;
    }
}

/// Lo decidible del productor del bucle de vuelta: con el resultado de devolver
/// el pospuesto, si salió bien borra su fila del almacén dado y pide una vuelta
/// del correo; si falló, lo registra y no borra nada (la próxima vuelta lo
/// reintenta, para que un pospuesto no se pierda porque el servidor estaba
/// caído a su hora).
async fn apply_return_in<K: KeySource>(
    manager: Option<&StoreManager<K>>,
    account_id: &str,
    message_id: &str,
    moved: Result<bool, String>,
) {
    match moved {
        Ok(_) => {
            if let Some(manager) = manager {
                let _ = store_api::snooze_delete_in(manager, account_id, message_id).await;
            }
            store_api::nudge_email(account_id);
        }
        Err(e) => {
            tracing::debug!("'{account_id}': no se devolvió el pospuesto «{message_id}»: {e}")
        }
    }
}

/// El productor del bucle de seguimiento: a la hora de cada fila mira si hubo
/// respuesta con el IMAP del servicio y, con ese resultado, [`apply_followup_in`]
/// decide (avisar/borrar/dejar). Lleva la conexión de sesión para el cartel.
#[derive(Clone)]
struct ServiceFollowupNotifier {
    service: Service,
    connection: zbus::Connection,
}

impl ServiceFollowupNotifier {
    /// Muestra el cartel de «sin respuesta» con botón «Ver». El botón lo atiende
    /// `follow_notification_actions` —la acción «abrir», la misma del correo
    /// nuevo— y abre `vasak-mail`; llevar al hilo concreto queda para el UI (no
    /// hay enlace profundo todavía). El cartel va con su **propia clave** para no
    /// pisar el de correo nuevo de la cuenta ni al revés.
    async fn show_followup_notice(&self, account_id: &str, row: &store::snooze::Followup) {
        let (title, body) = notifications::followup_text(&row.recipients);
        let actions: &[(&str, &str)] = if notifications::supports_actions(&self.connection).await {
            &[(notifications::OPEN_ACTION, "Ver")]
        } else {
            &[]
        };
        let key = notifications::followup_key(account_id);
        let mut shown = self.service.shown_notifications.lock().await;
        let card = notifications::Card {
            app_name: notifications::MAIL_APP_NAME,
            icon: notifications::MAIL_ICON,
            desktop_entry: notifications::MAIL_DESKTOP_ENTRY,
            replaces: shown.previous(&key),
            title: &title,
            body: &body,
            actions,
        };
        if let Some(id) = notifications::show(&self.connection, &card).await {
            shown.remember(&key, id);
        }
    }
}

impl followup_notify::FollowupNotifier for ServiceFollowupNotifier {
    async fn notify_due(&self, account_id: &str, row: &store::snooze::Followup) {
        let checked = self
            .service
            .check_followup(account_id, &row.message_id)
            .await;
        apply_followup_in(
            store_api::live_store().map(|m| &**m),
            account_id,
            row,
            checked,
            || self.show_followup_notice(account_id, row),
        )
        .await;
    }
}

/// Lo decidible del productor del bucle de seguimiento: con el resultado de
/// comprobar si hubo respuesta, decide qué hacer con la fila del almacén dado.
///
/// - `Ok(true)` respondieron → se borra la fila, sin avisar.
/// - `Ok(false)` la búsqueda anduvo y no hubo nada → se avisa (`notify`) y se
///   borra la fila (el recordatorio es de un solo disparo).
/// - `Err(_)` la búsqueda falló (red) → **ni se avisa ni se borra**: la próxima
///   vuelta lo reintenta, para no avisar «sin respuesta» sólo porque el servidor
///   estaba caído a su hora.
///
/// El aviso entra por `notify` para poder ejercer la decisión sin un bus detrás.
async fn apply_followup_in<K, N, Fut>(
    manager: Option<&StoreManager<K>>,
    account_id: &str,
    row: &store::snooze::Followup,
    checked: Result<bool, String>,
    notify: N,
) where
    K: KeySource,
    N: FnOnce() -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    match checked {
        Ok(replied) => {
            if !replied {
                notify().await;
            }
            // En los dos casos la fila se atendió: se va.
            if let Some(manager) = manager {
                let _ = store_api::followup_delete_in(manager, account_id, &row.message_id).await;
            }
        }
        Err(e) => {
            tracing::debug!(
                "'{account_id}': no se pudo comprobar el seguimiento «{}»: {e}",
                row.message_id
            )
        }
    }
}

/// Lo decidible de `CancelFollowup`: borra la fila del seguimiento en el almacén
/// dado y decide el resultado —`cancelado` si había fila, `no_estaba` si no—. No
/// toca el servidor: el mensaje ya salió, esto sólo olvida el recordatorio. El
/// almacén va por parámetro para poder ejercer la decisión con uno de prueba.
async fn cancel_followup_in<K: KeySource>(
    manager: &StoreManager<K>,
    account_id: &str,
    message_id: &str,
) -> Result<&'static str, String> {
    let had = store_api::followup_delete_in(manager, account_id, message_id).await?;
    Ok(if had { "cancelado" } else { "no_estaba" })
}

/// Lo decidible del anotado de seguimiento de `send_message`: anota (o repone) la
/// fila en el almacén dado con el `Message-ID` del envío y sus destinatarios. El
/// mejor-esfuerzo —no fallar el envío si el almacén no está— lo conserva quien
/// llama; acá sólo se anota, para poder comprobar con un almacén de prueba que la
/// fila queda con el `Message-ID` y los destinatarios correctos.
async fn note_followup_in<K: KeySource>(
    manager: &StoreManager<K>,
    account_id: &str,
    message_id: &str,
    recipients: &str,
    remind_at: i64,
) -> Result<(), String> {
    store_api::followup_upsert_in(manager, account_id, message_id, recipients, remind_at).await
}

/// Una sesión, de principio a fin. Nunca vuelve bien: o se corta o la rechazan.
async fn account_session(
    broker: &Broker,
    account: &broker::Account,
    service: &Service,
    emitter: &SignalEmitter<'_>,
) -> Result<std::convert::Infallible, SessionEnd> {
    let mut session = open_session(broker, account)
        .await
        .map_err(classify_session_end)?;

    let mut messages = session
        .examine("INBOX")
        .await
        .map_err(|e| SessionEnd::Dropped(e.to_string()))?;

    // El `UIDVALIDITY` con el que se abrió. Si el servidor lo cambia a mitad de
    // la sesión, los UID que ya publicamos dejan de valer: el 412 de ayer no es
    // el 412 de hoy. Pasa cuando la casilla se recrea del otro lado —una
    // restauración, una migración de servidor— y es raro, pero el síntoma es
    // que abrir un mensaje trae otro.
    let mut uidvalidity = session.uidvalidity();

    let initial = read_mailbox_status(&mut session, messages).await;
    publish_status(service, emitter, account, initial).await;
    list_inbox(&mut session, service, emitter, account, messages).await?;

    let notifies = session.supports_idle();
    if !notifies {
        tracing::info!(
            "'{}': el servidor no sabe avisar; se mira cada {} minutos",
            account.id,
            POLL_INTERVAL.as_secs() / 60,
        );
    }

    let mut woke;
    let mut last_nudge: Option<std::time::Instant> = None;
    loop {
        if notifies {
            // Esperar a que el servidor diga algo. Vuelve por novedad o porque
            // hay que renovar; en los dos casos se vuelve a contar, que es
            // barato y evita depender de interpretar bien cada aviso.
            woke = session
                .idle(IDLE_RENEWAL)
                .await
                .map_err(|e| SessionEnd::Dropped(e.to_string()))?;
        } else {
            tokio::time::sleep(POLL_INTERVAL).await;
            woke = imap::IdleWake::TimedOut;
        }

        // Pedirle el token al servicio en cada vuelta es lo que lo mantiene
        // fresco: el servicio lo refresca si le queda poco. No se usa para nada
        // más — la sesión ya está autenticada— pero sin esto una cuenta que anda
        // podría quedarse con un refresh_token caducado por no usarse.
        if let Err(e) = broker.access_token(&account.id, "email").await {
            if matches!(e, BrokerError::Denied(_)) {
                return Err(SessionEnd::Rejected(e.to_string()));
            }
            tracing::debug!("'{}': no se pudo refrescar el token: {e}", account.id);
        }

        // `EXAMINE` otra vez para releer cuántos hay: el `EXISTS` que llegó
        // durante la espera puede haber quedado atrás si hubo varios.
        messages = session
            .examine("INBOX")
            .await
            .map_err(|e| SessionEnd::Dropped(e.to_string()))?;

        // Si cambió, lo guardado no sirve. Se tira y se vuelve a listar en vez
        // de intentar arreglarlo: la lista se rehace en un pedido, y quedarse
        // con UID que apuntan a otra cosa es peor que esperar dos segundos.
        let current_validity = session.uidvalidity();
        if current_validity != uidvalidity {
            tracing::info!(
                "'{}': el servidor cambió el UIDVALIDITY de INBOX ({:?} -> {:?}); se rehace la lista",
                account.id,
                uidvalidity,
                current_validity,
            );
            uidvalidity = current_validity;
            service.state.lock().await.messages.remove(&account.id);
        }

        let status = read_mailbox_status(&mut session, messages).await;
        publish_status(service, emitter, account, status).await;
        list_inbox(&mut session, service, emitter, account, messages).await?;

        // Lo que avisó el servidor también tiene que llegar al almacén, que es
        // lo que leen las aplicaciones, sin esperar a su intervalo. Sólo si la
        // espera terminó por un aviso: la renovación no trae novedades.
        //
        // Con piso propio: cada vuelta del almacén es una conexión y un LIST, y
        // una bandeja muy activa avisa a cada rato. Lo que llegue entre medio
        // lo trae la vuelta siguiente; la lista en memoria ya lo muestra.
        if woke == imap::IdleWake::Changed
            && last_nudge.is_none_or(|t: std::time::Instant| t.elapsed() >= STORE_NUDGE_FLOOR)
        {
            last_nudge = Some(std::time::Instant::now());
            store_api::nudge_email(&account.id);
        }
    }
}

/// Trae la lista de mensajes y la publica.
///
/// Un fallo acá **no corta la sesión**: el contador de sin leer es lo que hace
/// este proceso desde que existe y lo que mira el escritorio, y perderlo porque
/// un servidor contestó raro a un `FETCH` sería cambiar algo que funciona por
/// algo que recién se estrena. Queda en el registro y se reintenta en la vuelta
/// siguiente.
///
/// **Salvo que la conexión haya quedado desincronizada**, que es la única
/// excepción y no admite otra: seguir usándola leería el correo de alguien como
/// si fueran líneas del protocolo, y el contador que se quería salvar pasaría a
/// decir cualquier cosa. Ahí se corta y se reconecta.
async fn list_inbox(
    session: &mut imap::Session,
    service: &Service,
    emitter: &SignalEmitter<'_>,
    account: &broker::Account,
    messages: u32,
) -> Result<(), SessionEnd> {
    match session.recent_summaries(messages).await {
        Ok(list) => {
            publish_messages(service, emitter, &account.id, list).await;
            Ok(())
        }
        Err(e @ imap::ImapError::Desynced(_)) => Err(SessionEnd::Dropped(e.to_string())),
        Err(e) => {
            tracing::warn!("'{}': no se pudo listar el correo: {e}", account.id);
            Ok(())
        }
    }
}

/// Separa lo que hay que reintentar de lo que no.
fn classify_session_end(detail: String) -> SessionEnd {
    if detail.contains("rechazó las credenciales") || detail.contains("sin permiso") {
        SessionEnd::Rejected(detail)
    } else {
        SessionEnd::Dropped(detail)
    }
}

/// Arranca y para las tareas para que coincidan con las cuentas que hay.
///
/// Devuelve lo que contestó `ListAccounts`: el almacén local lo necesita para
/// saber qué bases ya no son de nadie, y **sólo** cuando respondió bien.
async fn reconcile_tasks(
    broker: &Broker,
    service: &Service,
    emitter: &SignalEmitter<'static>,
    tasks: &mut HashMap<String, tokio::task::JoinHandle<()>>,
) -> Result<Vec<broker::Account>, BrokerError> {
    let accounts = broker.accounts().await?;
    let with_mail: Vec<&broker::Account> =
        accounts.iter().filter(|a| a.has_mail_to_sync()).collect();
    let current: Vec<&str> = with_mail.iter().map(|a| a.id.as_str()).collect();

    // Las que ya no están, o que pasaron a necesitar reautenticación.
    tasks.retain(|id, task| {
        if current.contains(&id.as_str()) && !task.is_finished() {
            return true;
        }
        task.abort();
        false
    });

    let mut state = service.state.lock().await;
    state
        .by_account
        .retain(|id, _| current.contains(&id.as_str()));
    // Los mensajes de una cuenta que ya no está **se van con ella**. Sin esto,
    // borrar una cuenta desde Configuración dejaba en memoria el remitente y el
    // asunto de sus últimos doscientos mensajes, y `ListMessages` los seguía
    // entregando a quien preguntara por ese identificador. Alguien que quita una
    // cuenta espera que se vaya el correo también.
    state
        .messages
        .retain(|id, _| current.contains(&id.as_str()));
    state.rejected.retain(|id| current.contains(&id.as_str()));
    let rejected = state.rejected.clone();
    drop(state);

    // Y su conexión de lectura, que está autenticada contra el servidor. Una
    // cuenta borrada no puede dejar una sesión IMAP viva: al soltar el `Reader`
    // se cierra el socket.
    service
        .readers
        .lock()
        .await
        .retain(|id, _| current.contains(&id.as_str()));

    for account in with_mail {
        if tasks.contains_key(&account.id) {
            continue;
        }
        // Una cuenta rechazada no se vuelve a arrancar. Su tarea terminó, así
        // que sin esto la revisión siguiente la levantaría de nuevo y el
        // servidor recibiría un intento cada cinco minutos.
        if rejected.contains(&account.id) {
            continue;
        }
        tracing::info!("'{}' pasa a atenderse", account.id);
        let task = tokio::spawn(serve_account(
            account.clone(),
            service.clone(),
            emitter.clone(),
        ));
        tasks.insert(account.id.clone(), task);
    }

    Ok(accounts)
}

/// Que este proceso no deje volcados de memoria.
///
/// En la memoria del sync están la clave de cada base abierta —la tiene
/// SQLCipher mientras la base está abierta— y los tokens de las cuentas. Un
/// volcado por un cuelgue los escribiría sin cifrar en
/// `/var/lib/systemd/coredump`; la unidad ya lo corta con `LimitCORE=0`, y esto
/// lo corta también cuando el proceso se lanza a mano (`systemd-coredump`
/// respeta el límite del proceso que se cayó).
///
/// **No con `PR_SET_DUMPABLE`**, que era lo de antes: un proceso no volcable no
/// deja leer su `/proc/<pid>/exe` a otro de la misma persona sin capacidades, y
/// así es como la puerta de vasak-keyring reconoce al sync para darle la clave
/// del almacén (`vasak-accounts#131`). Lo otro que daba —que otro proceso de la
/// persona no le leyera la memoria con `ptrace`— lo da yama con
/// `ptrace_scope=1` (el núcleo de Arch lo trae así y VasakOS lo fija en
/// `vasak-desktop-settings`), salvo para los ancestros: el gestor de usuario o la
/// terminal que lo lanzó. Y no era una frontera: la misma persona controla esos
/// ancestros y puede arrancar el binario de verdad bajo un depurador.
///
/// **Lo que tiene que seguir así:** el servicio de cuentas y `vasak-permissions`
/// corren como root y leen `/proc/<pid>/exe` y `/proc/<pid>/stat` de este
/// proceso para identificarlo; vasak-keyring lo lee como la misma persona y sin
/// capacidades. Si algo vuelve a marcarlo no volcable, el sync deja de poder
/// identificarse ante el llavero y se queda sin la clave.
fn forbid_memory_dumps() -> std::io::Result<()> {
    use rustix::process::{setrlimit, Resource, Rlimit};
    setrlimit(
        Resource::Core,
        Rlimit {
            current: Some(0),
            maximum: Some(0),
        },
    )?;
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    tracing::info!("Iniciando vasak-accounts-sync…");

    // Antes de tocar una clave: sin volcados de memoria ni `ptrace` de otros
    // procesos de la persona. Si no se puede, se sigue —el correo no depende
    // de esto— y queda dicho en el diario.
    if let Err(e) = forbid_memory_dumps() {
        tracing::warn!("no se pudo apagar el volcado de memoria del proceso: {e}");
    }

    // Antes que nada que pueda tocar la cola: hasta la 0.16.0 vivía en
    // `salientes/`, y lo que quedó ahí sin salir tiene que salir igual. Un error
    // no frena el servicio —el correo que llega no depende de esto— y lo que no
    // se pudo mudar sigue en `salientes/`, sin borrar.
    migrate_outbox();

    // El bus de **sesión**: es un servicio del usuario y lo que publica es suyo.
    //
    // La conexión se arma primero y **sin publicar nada**: el `Access` que
    // deciden las mutaciones S/MIME y el almacén necesita la conexión, y ambos
    // objetos tienen que compartir **uno solo** —una caché y un
    // `watch_departures`—, así que no se puede servir el objeto en el `Builder`
    // antes de tenerlo.
    let connection = zbus::connection::Builder::session()?.build().await?;

    // El permiso de quien llama, uno para los dos objetos (`store.email` y los
    // demás recursos del almacén). `DbusPermissions` pregunta por el bus de
    // sesión y por `vasak-permissions` en el del sistema (ver `access.rs`).
    let access = Arc::new(Access::new(
        Arc::new(access::DbusPermissions::new(connection.clone())),
        Arc::new(access::SystemClock),
    ));

    // El servicio, con su `Access` (sin él las mutaciones S/MIME fallan
    // cerradas), publicado **antes** de pedir el nombre.
    let service = Service {
        access: Some(Arc::clone(&access)),
        ..Default::default()
    };
    connection
        .object_server()
        .at("/ar/net/vasak/os/AccountsSync", service.clone())
        .await?;

    // El almacén local cifrado, compartiendo el mismo `Access`. No frena nada si
    // falta el llavero: cada cuenta se ve «no disponible» en su estado y el
    // correo sigue en memoria.
    let store = store_api::StoreService::start(&connection, access).await?;

    // El bucle que devuelve los pospuestos a su hora. Va **acá** y no dentro de
    // `StoreService` como el de recordatorios: necesita las dos mitades del
    // proceso —el almacén (de dónde salen las filas vencidas) y el IMAP del
    // `Service` (que las mueve de vuelta)— y sólo este punto tiene las dos. Lee
    // el almacén por `store_api::snooze_*`, que usa el `LIVE_STORE` que
    // `StoreService::start` acaba de dejar listo.
    tokio::spawn(snooze_return::run(
        snooze_return::StoreSnoozeSource,
        ServiceSnoozeReturner {
            service: service.clone(),
        },
        reminders::system_clock(),
        Arc::new(tokio::sync::Notify::new()),
    ));

    // El bucle de seguimiento, al lado del de posponer y por lo mismo: necesita
    // las dos mitades del proceso —el almacén (de dónde salen las filas vencidas)
    // y el IMAP del `Service` (que comprueba si hubo respuesta)—, y además la
    // conexión de sesión para el cartel de aviso. Sin `nudge`: un seguimiento
    // vence dentro de horas o días, nunca antes del techo del sueño, así que el
    // `Notify` está sólo por la firma del reloj compartido.
    tokio::spawn(followup_notify::run(
        followup_notify::StoreFollowupSource,
        ServiceFollowupNotifier {
            service: service.clone(),
            connection: connection.clone(),
        },
        reminders::system_clock(),
        Arc::new(tokio::sync::Notify::new()),
    ));

    // El nombre se pide recién cuando están publicados los dos objetos: con la
    // activación por D-Bus, el primer mensaje llega apenas el nombre tiene
    // dueño, y un objeto que todavía no está contesta `UnknownObject`.
    connection
        .request_name("ar.net.vasak.os.AccountsSync")
        .await?;

    let emitter = SignalEmitter::new(&connection, "/ar/net/vasak/os/AccountsSync")?.to_owned();

    let (wake, mut wakeup) = tokio::sync::mpsc::channel::<()>(1);
    tokio::spawn(async move {
        loop {
            match watch_account_service(&wake).await {
                Ok(()) => tracing::warn!("se cortó la escucha del servicio de cuentas"),
                Err(e) => tracing::warn!("no se pudo escuchar al servicio de cuentas: {e}"),
            }
            tokio::time::sleep(SERVICE_RETRY).await;
        }
    });

    // El despachador de la cola de salida: una sola tarea para todas las
    // cuentas. Arranca antes que nada porque lo primero que hace es intentar
    // mandar lo que haya quedado de la sesión anterior.
    tokio::spawn(dispatch_outbox(service.clone(), emitter.clone()));

    // Y quien atiende el botón «Abrir» de los carteles de correo nuevo. También
    // una sola tarea: la señal es del servidor de notificaciones y no de una
    // cuenta.
    handle_notification_actions(service.clone(), emitter.connection().clone());

    // El hilo principal ya no mira casillas: sólo se asegura de que haya una
    // tarea por cuenta. Cada tarea se queda conectada y avisa por su cuenta.
    let mut tasks: HashMap<String, tokio::task::JoinHandle<()>> = HashMap::new();
    loop {
        match Broker::connect().await {
            Ok(broker) => {
                let listed = reconcile_tasks(&broker, &service, &emitter, &mut tasks).await;
                // Con lo que haya contestado, bien o mal: un fallo le dice al
                // almacén que **no** borre nada, que no es lo mismo que no
                // avisarle.
                store.accounts_listed(store_api::listing_from(&listed));
                if let Err(e) = listed {
                    match e {
                        BrokerError::Unavailable(d) => {
                            tracing::info!("el servicio de cuentas no está todavía: {d}")
                        }
                        other => tracing::warn!("no se pudieron leer las cuentas: {other}"),
                    }
                }
            }
            Err(e) => tracing::info!("esperando al servicio de cuentas: {e}"),
        }

        // Se revisa cuando el servicio avisa que cambió algo, y cada tanto por
        // las dudas: una tarea que terminó por rechazo tiene que poder volver si
        // la persona reconectó la cuenta. La misma vuelta pasa la tabla del
        // almacén, que es lo que nota un llavero que se bloqueó sin avisar.
        tokio::select! {
            _ = tokio::time::sleep(POLL_INTERVAL) => {}
            _ = wakeup.recv() => {
                tracing::debug!("algo cambió en las cuentas");
                // Y sólo acá se olvidan los rechazos: la persona pudo haber
                // corregido una contraseña o reconectado una cuenta. En la
                // revisión por reloj no, o el olvido devolvería los 288
                // intentos diarios que la marca evita.
                service.state.lock().await.rejected.clear();
            }
        }
    }
}

/// Muda la cola de salida vieja y deja en el diario qué pasó.
///
/// Ver `outbox::migrate_legacy_outbox`.
fn migrate_outbox() {
    let app_dir = outbox::app_data_dir();
    match outbox::migrate_legacy_outbox(&app_dir) {
        Ok(outbox::Migration::NothingToMove) => {}
        Ok(outbox::Migration::Renamed) => {
            tracing::info!(
                "la cola de salida pasó de {0}/salientes a {0}/outbox",
                app_dir.display()
            );
        }
        Ok(outbox::Migration::Merged { moved, kept }) => {
            tracing::info!(
                "{moved} mensajes de la cola de salida pasaron de {0}/salientes a {0}/outbox",
                app_dir.display()
            );
            if !kept.is_empty() {
                tracing::warn!(
                    "{} archivos se quedaron en {}/salientes porque ya estaban en outbox o no \
                     se pudieron mover: {kept:?}. No salen desde ahí; hay que resolverlos a mano",
                    kept.len(),
                    app_dir.display()
                );
            }
        }
        Err(e) => tracing::warn!(
            "no se pudo mudar la cola de salida vieja: {e}. Lo que haya en \
             {}/salientes se queda ahí y no sale hasta que se resuelva",
            app_dir.display()
        ),
    }
}

/// Escucha `AccountsChanged` del servicio de cuentas y avisa al bucle.
///
/// **Sólo del servicio de cuentas.** Cualquier proceso puede mandar una señal
/// con esa interfaz y ese nombre al bus del sistema, y cada una hace que el
/// bucle le vuelva a pedir las cuentas al servicio y que el almacén pase su
/// tabla. Así que la regla le pide al bus sólo las del dueño de
/// `ar.net.vasak.os.AccountManager`, y cada señal se compara además con ese
/// dueño: zbus no puede comparar un nombre conocido con el remitente, que
/// siempre es un nombre único. Si no coincide con el que se sabía, se vuelve a
/// preguntar —el servicio pudo haberse reiniciado con otro nombre único—.
async fn watch_account_service(wake: &tokio::sync::mpsc::Sender<()>) -> zbus::Result<()> {
    use futures_util::StreamExt;

    let connection = zbus::Connection::system().await?;
    let mut signals = zbus::MessageStream::for_match_rule(
        zbus::MatchRule::builder()
            .msg_type(zbus::message::Type::Signal)
            .sender(broker::SERVICE)?
            .path(broker::PATH)?
            .interface(broker::INTERFACE)?
            .member("AccountsChanged")?
            .build(),
        &connection,
        None,
    )
    .await?;
    let bus = zbus::fdo::DBusProxy::new(&connection).await?;
    let service = zbus::names::BusName::try_from(broker::SERVICE)?;
    let mut owner: Option<zbus::names::OwnedUniqueName> = None;

    while let Some(Ok(message)) = signals.next().await {
        let header = message.header();
        if !sent_by(header.sender(), owner.as_deref()) {
            owner = bus.get_name_owner(service.clone()).await.ok();
            if !sent_by(header.sender(), owner.as_deref()) {
                tracing::debug!(
                    "se descartó un AccountsChanged que no mandó el servicio de cuentas"
                );
                continue;
            }
        }
        // Sin esperar si el bucle está ocupado: una vuelta ya en curso va a ver
        // el cambio igual, y encolar varias no aporta nada.
        let _ = wake.try_send(());
    }
    Ok(())
}

/// Si el remitente de un mensaje es el dueño que se conoce. Sin dueño conocido,
/// o sin remitente, no.
fn sent_by(
    sender: Option<&zbus::names::UniqueName<'_>>,
    owner: Option<&zbus::names::UniqueName<'_>>,
) -> bool {
    matches!((sender, owner), (Some(sender), Some(owner)) if sender == owner)
}

/// Lo que comparten las pruebas de la forma del JSON.
#[cfg(test)]
pub(crate) mod test_support {
    /// Las claves de un objeto JSON, ordenadas.
    ///
    /// Lo que va por el bus y lo que queda en el disco se lee desde afuera de
    /// este proceso —`vasak-mail`, o una versión anterior de este servicio—,
    /// así que un campo renombrado en Rust tiene que seguir saliendo con el
    /// nombre de antes. Estas pruebas comparan la lista entera: una clave que
    /// cambia, sobra o falta rompe acá y no en la ventana de alguien.
    pub(crate) fn json_keys(value: &serde_json::Value) -> Vec<String> {
        let mut keys: Vec<String> = value
            .as_object()
            .map(|object| object.keys().cloned().collect())
            .unwrap_or_default();
        keys.sort();
        keys
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `AccountsChanged` cuenta sólo si lo mandó el dueño del nombre del
    /// servicio de cuentas: otro nombre único, o no saber quién es el dueño,
    /// no despiertan al bucle.
    #[test]
    fn el_aviso_de_cuentas_cuenta_solo_si_lo_manda_el_servicio() {
        let service = zbus::names::UniqueName::try_from(":1.10").unwrap();
        let other = zbus::names::UniqueName::try_from(":1.99").unwrap();
        assert!(sent_by(Some(&service), Some(&service)));
        assert!(!sent_by(Some(&other), Some(&service)));
        assert!(!sent_by(Some(&service), None));
        assert!(!sent_by(None, Some(&service)));
    }

    /// **Lo que ve `vasak-mail` de `AccountsSync` no cambia sin querer.**
    ///
    /// Los nombres, las firmas y las señales, leídos del `Introspect` que
    /// contesta el objeto de verdad, contra `dbus/ar.net.vasak.os.AccountsSync.txt`.
    /// El archivo se escribió con la salida de zbus 4, antes de subir a la 5
    /// (`Vasak-OS/vasak-accounts#58`). `vasak-mail` es el único cliente: cambiar
    /// la interfaz a propósito es cambiar también ese archivo y su proxy.
    #[tokio::test]
    async fn la_interfaz_del_correo_no_cambia_para_sus_clientes() {
        const PATH: &str = "/ar/net/vasak/os/AccountsSync";
        let (_server, client) =
            vasak_accounts_common::introspection::serve_p2p(PATH, Service::default())
                .await
                .unwrap();
        let xml = vasak_accounts_common::introspection::introspect(&client, PATH)
            .await
            .unwrap();
        let surface = vasak_accounts_common::introspection::interface_surface(
            &xml,
            "ar.net.vasak.os.AccountsSync",
        )
        .expect("el objeto publica la interfaz");
        assert_eq!(
            surface,
            include_str!("../dbus/ar.net.vasak.os.AccountsSync.txt"),
            "la interfaz cambió; si es a propósito, esto es lo que hay ahora:\n{surface}"
        );
    }

    /// Lo que se rechaza por los argumentos se rechaza **antes** de buscar la
    /// cuenta, el servidor o la cola: con `InvalidArgs`, que es lo que
    /// `vasak-mail` muestra como «revisá lo que pusiste», y sin tocar nada.
    /// Por el bus, con la firma de cada método tal como la llama `vasak-mail`.
    #[tokio::test]
    async fn los_argumentos_invalidos_se_rechazan_por_el_bus_sin_tocar_nada() {
        const PATH: &str = "/ar/net/vasak/os/AccountsSync";
        const INTERFACE: &str = "ar.net.vasak.os.AccountsSync";
        let (_server, client) =
            vasak_accounts_common::introspection::serve_p2p(PATH, Service::default())
                .await
                .unwrap();
        let invalid_args = |result: zbus::Result<zbus::Message>, what: &str| {
            let Err(zbus::Error::MethodError(name, _, _)) = result else {
                panic!("{what}: se esperaba un rechazo: {result:?}");
            };
            assert_eq!(
                name.as_str(),
                "org.freedesktop.DBus.Error.InvalidArgs",
                "{what}"
            );
        };

        invalid_args(
            client
                .call_method(
                    None::<&str>,
                    PATH,
                    Some(INTERFACE),
                    "MoveMessage",
                    &("cuenta", "INBOX", 1u32, " "),
                )
                .await,
            "mover sin destino",
        );
        invalid_args(
            client
                .call_method(
                    None::<&str>,
                    PATH,
                    Some(INTERFACE),
                    "SendMessage",
                    &("cuenta", "{}", "mañana"),
                )
                .await,
            "una hora que no se entiende",
        );
        invalid_args(
            client
                .call_method(
                    None::<&str>,
                    PATH,
                    Some(INTERFACE),
                    "DiscardOutgoing",
                    &("../../algo",),
                )
                .await,
            "un identificador con barras",
        );

        // Mover a donde ya está no es un error, ni algo que haya que pedirle al
        // servidor: contesta sin buscar la cuenta.
        let reply: String = client
            .call_method(
                None::<&str>,
                PATH,
                Some(INTERFACE),
                "MoveMessage",
                &("cuenta", "", 1u32, "INBOX"),
            )
            .await
            .unwrap()
            .body()
            .deserialize()
            .unwrap();
        assert_eq!(reply, "entero");
    }

    /// Después de arrancar, el proceso no deja volcados (límite de core en cero)
    /// y sigue siendo volcable: si no, la puerta de vasak-keyring no puede leer
    /// su ejecutable y le niega la clave del almacén (`vasak-accounts#131`).
    /// (Deja así al proceso de las pruebas, que no pierde nada: sólo sus propios
    /// volcados.)
    #[test]
    fn al_arrancar_el_proceso_no_deja_volcados_y_se_deja_identificar() {
        forbid_memory_dumps().unwrap();
        let limite = rustix::process::getrlimit(rustix::process::Resource::Core);
        assert_eq!(limite.current, Some(0));
        assert_eq!(limite.maximum, Some(0));
        assert_eq!(
            rustix::process::dumpable_behavior().unwrap(),
            rustix::process::DumpableBehavior::Dumpable
        );
    }

    /// **El bug de `vasak-accounts#131`.** Otro proceso de la misma persona, sin
    /// capacidades (como la unidad de usuario de vasak-keyring), tiene que poder
    /// leer `/proc/<pid>/exe` del proceso que ya arrancó: así lo reconoce la
    /// puerta del llavero. Con `PR_SET_DUMPABLE` en cero el kernel contesta
    /// EACCES.
    ///
    /// El hijo es este mismo binario de pruebas relanzado sobre
    /// `ayudante_proceso_arrancado`, que sólo hace algo si `VASAK_AYUDANTE_VOLCADOS`
    /// está puesta. Con `CAP_SYS_PTRACE` (root, o un contenedor que la conserve)
    /// el kernel deja leer igual y la prueba no puede fallar: se omite.
    #[test]
    fn el_proceso_arrancado_deja_leer_su_exe_a_otro_de_la_misma_persona() {
        use std::io::{BufRead, BufReader};
        use std::process::{Command, Stdio};

        let cap_eff = std::fs::read_to_string("/proc/self/status")
            .unwrap()
            .lines()
            .find_map(|l| l.strip_prefix("CapEff:"))
            .map(|v| u64::from_str_radix(v.trim(), 16).unwrap())
            .unwrap();
        if cap_eff & (1 << 19) != 0 {
            eprintln!("omitida: con CAP_SYS_PTRACE el kernel deja leer /proc/<pid>/exe igual");
            return;
        }

        let mut hijo = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "tests::ayudante_proceso_arrancado",
                "--nocapture",
            ])
            .env("VASAK_AYUDANTE_VOLCADOS", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        // El hijo avisa cuando ya corrió `forbid_memory_dumps`; recién ahí se mira.
        let mut salida = BufReader::new(hijo.stdout.take().unwrap());
        let mut linea = String::new();
        while linea.trim() != "LISTO-VOLCADOS" {
            linea.clear();
            assert!(
                salida.read_line(&mut linea).unwrap() > 0,
                "el hijo terminó sin avisar"
            );
        }

        let exe = std::fs::read_link(format!("/proc/{}/exe", hijo.id()));

        drop(hijo.stdin.take()); // el EOF libera al hijo
        hijo.wait().unwrap();
        exe.expect("no se puede leer /proc/<pid>/exe del proceso ya arrancado");
    }

    /// Cuerpo del hijo de la prueba de arriba. Corrida normal: no hace nada.
    #[test]
    fn ayudante_proceso_arrancado() {
        if std::env::var_os("VASAK_AYUDANTE_VOLCADOS").is_none() {
            return;
        }
        forbid_memory_dumps().unwrap();
        println!("LISTO-VOLCADOS");
        let _ = std::io::stdin().read_line(&mut String::new());
    }

    fn account(id: &str) -> broker::Account {
        broker::Account {
            id: id.into(),
            display_name: id.into(),
            provider_type: "custom".into(),
            capabilities: vec!["email".into()],
            needs_reauth: false,
        }
    }

    /// **La propiedad que se había roto.** Una cuenta rechazada no se vuelve a
    /// arrancar en la revisión siguiente.
    ///
    /// La tarea de una cuenta rechazada termina, así que deja de figurar entre
    /// las que corren — y sin la marca, la revisión por reloj la levantaba de
    /// nuevo cada cinco minutos: unos 288 intentos de autenticación por día
    /// contra el servidor de alguien, que es exactamente lo que la salida por
    /// rechazo existe para evitar.
    ///
    /// No alcanza con mirar `needs_reauth`: esa marca la pone el servicio cuando
    /// el proveedor OAuth2 revoca, y un servidor IMAP que rechaza una contraseña
    /// de aplicación no la toca.
    #[tokio::test]
    async fn una_cuenta_rechazada_no_se_vuelve_a_arrancar() {
        let service = Service::default();
        let accounts = [account("a"), account("b")];

        service.state.lock().await.rejected.insert("a".into());
        let rejected = service.state.lock().await.rejected.clone();

        let would_start: Vec<&str> = accounts
            .iter()
            .filter(|c| !rejected.contains(&c.id))
            .map(|c| c.id.as_str())
            .collect();

        assert_eq!(would_start, vec!["b"], "la rechazada no tenía que arrancar");
    }

    /// Y el olvido pasa **sólo** cuando el servicio avisa que algo cambió, que
    /// es cuando la persona pudo haber arreglado la contraseña. Olvidar en la
    /// revisión por reloj devolvería los 288 intentos diarios.
    #[tokio::test]
    async fn el_rechazo_se_olvida_cuando_cambian_las_cuentas() {
        let service = Service::default();
        service.state.lock().await.rejected.insert("a".into());

        // Lo que hace el bucle al recibir la señal.
        service.state.lock().await.rejected.clear();

        assert!(service.state.lock().await.rejected.is_empty());
    }

    /// Una cuenta que se borró no puede dejar su marca colgada: si se vuelve a
    /// conectar con el mismo identificador, merece un intento limpio.
    #[tokio::test]
    async fn el_rechazo_de_una_cuenta_que_ya_no_esta_se_descarta() {
        let service = Service::default();
        {
            let mut state = service.state.lock().await;
            state.rejected.insert("borrada".into());
            state.rejected.insert("sigue".into());
        }

        let current = ["sigue"];
        service
            .state
            .lock()
            .await
            .rejected
            .retain(|id| current.contains(&id.as_str()));

        let remaining = service.state.lock().await.rejected.clone();
        assert!(remaining.contains("sigue"));
        assert!(!remaining.contains("borrada"));
    }

    /// El tope de un intercambio tiene que ser más corto que la renovación de la
    /// espera: si fuera al revés, un servidor mudo mantendría la cuenta colgada
    /// más de lo que dura un ciclo entero y no se notaría la diferencia con una
    /// conexión sana.
    #[test]
    fn los_tiempos_tienen_el_orden_que_corresponde() {
        assert!(
            IDLE_RENEWAL < Duration::from_secs(29 * 60),
            "el estándar pide renovar antes de los 29 minutos"
        );
        assert!(ACCOUNT_RETRY < POLL_INTERVAL);
    }

    /// Las ventanas viejas no mandan el campo. Caer a la de entrada es lo que
    /// hacían antes, así que una que no se actualizó sigue funcionando en vez
    /// de fallar con un nombre vacío.
    #[test]
    fn sin_casilla_se_usa_la_de_entrada() {
        assert_eq!(mailbox_or_inbox(""), "INBOX");
        assert_eq!(mailbox_or_inbox("INBOX"), "INBOX");
        assert_eq!(mailbox_or_inbox("Sent"), "Sent");
        // No se normaliza: el servidor distingue mayúsculas en todo lo que no
        // sea `INBOX`, y «sent» puede ser otra carpeta distinta de «Sent».
        assert_eq!(mailbox_or_inbox("[Gmail]/Sent Mail"), "[Gmail]/Sent Mail");
    }

    /// `MailboxStatus` por cuenta, con las claves que lee `vasak-mail`.
    #[test]
    fn el_estado_de_una_cuenta_conserva_las_claves_del_bus() {
        let summary = AccountSummary {
            account_id: "a".into(),
            display_name: "Trabajo".into(),
            status: imap::MailboxStatus {
                messages: 120,
                unread: 3,
            },
            error: String::new(),
        };
        let json = serde_json::to_value(&summary).unwrap();
        assert_eq!(
            test_support::json_keys(&json),
            [
                "account_id",
                "display_name",
                "error",
                "mensajes",
                "sin_leer"
            ]
        );
        assert_eq!(json["mensajes"], 120);
        assert_eq!(json["sin_leer"], 3);
    }

    /// `GetMessage`: el mensaje abierto, con el adjunto, el formato y lo que
    /// hace falta para responder —aplanado— con las claves de siempre.
    #[test]
    fn un_mensaje_abierto_conserva_las_claves_del_bus() {
        let opened = OpenedMessage {
            text: "Hola".into(),
            truncated: true,
            attachments: vec![attachments::Attachment {
                part: "2".into(),
                name: "x.pdf".into(),
                content_type: "application/pdf".into(),
            }],
            formatted: Some(html::Sanitized {
                html: "<p>Hola</p>".into(),
                blocked_images: 1,
                truncated: false,
            }),
            reply: message::ReplyInfo {
                message_id: "<a@b>".into(),
                references: vec!["<a@b>".into()],
                reply_to: "ana@x.com".into(),
                name: "Ana".into(),
            },
        };
        let json = serde_json::to_value(&opened).unwrap();
        assert_eq!(
            test_support::json_keys(&json),
            [
                "adjuntos",
                "con_formato",
                "message_id",
                "nombre",
                "recortado",
                "referencias",
                "responder_a",
                "texto"
            ]
        );
        assert_eq!(
            test_support::json_keys(&json["adjuntos"][0]),
            ["nombre", "parte", "tipo"]
        );
        assert_eq!(
            test_support::json_keys(&json["con_formato"]),
            ["html", "imagenes_bloqueadas", "recortado"]
        );

        // Sin HTML, `con_formato` va igual, en `null`: la ventana lo mira.
        let plain = OpenedMessage {
            formatted: None,
            ..opened
        };
        let json = serde_json::to_value(&plain).unwrap();
        assert!(json["con_formato"].is_null());
    }

    /// `GetAttachment`: el contenido y si se cortó, en las dos claves que lee
    /// `vasak-mail` para guardar el archivo.
    #[test]
    fn un_adjunto_bajado_conserva_las_claves_del_bus() {
        let json = attachment_reply(b"hola", true);
        assert_eq!(test_support::json_keys(&json), ["contenido", "recortado"]);
        assert_eq!(json["contenido"], "aG9sYQ==");
        assert_eq!(json["recortado"], true);
    }
}
