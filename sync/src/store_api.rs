//! `ar.net.vasak.os.AccountsStore` — el almacén local, por D-Bus.
//!
//! Una interfaz aparte y no métodos nuevos en `AccountsSync`: lo que se lee del
//! almacén pide permiso por área, y `AccountsSync` no lo pide a propósito.
//! Mezclarlas obligaría a que cada método explique cuál de los dos regímenes le
//! toca.
//!
//! Vive en el mismo nombre de bus que el resto del servicio
//! (`ar.net.vasak.os.AccountsSync`), en `/ar/net/vasak/os/AccountsStore`.
//! Respuestas en JSON, como `AccountsSync`.
//!
//! ── Qué hay ─────────────────────────────────────────────────────────────────
//!
//! - **Lecturas de contactos**, con el permiso `store.contacts` de quien llama
//!   (ver `access.rs`): `ListAddressBooks`, `ListContacts`, `SearchContacts`,
//!   `GetContact`. Sin permiso contestan `AccessDenied` y **ningún dato**. La
//!   primera lectura de una cuenta **enciende** su área de contactos —después
//!   de que el permiso dijo que sí—, y desde ahí se sincroniza sola.
//! - **Lecturas del calendario**, con `store.calendar`: `ListCalendars`,
//!   `ListOccurrences`, `GetEvent`, `ListTasks`. Igual que los contactos, salvo
//!   que **juntan todas las cuentas** con calendario —el permiso es por
//!   aplicación y no por cuenta, y un widget quiere la semana entera—, con
//!   identificadores globales (`"<cuenta>/<número>"`). La primera lectura
//!   enciende el calendario de todas las cuentas que lo tienen.
//! - **Estado**: `GetStatus` y la señal `StatusChanged`. Lo ve cualquiera de la
//!   sesión, recortado (ver [`visible_status`]).
//! - **Control**: `SetStoreEnabled`, `ClearStore`, `RequestSync`, con un límite
//!   por llamante ([`crate::access::CallerLimits`]). `RequestSync` que
//!   encendería un área pide además su permiso (`store.contacts`,
//!   `store.calendar`).
//! - **La señal `Changed(area, account_id, generation)`**: un lote de la
//!   sincronización cambió lo guardado de un área. Dice **cuándo**, no
//!   **qué**; `generation` sólo crece, así que quien la recibe dos veces o
//!   fuera de orden sabe cuál es la última.
//!
//! **Las lecturas pueden tardar**: la primera de cada aplicación puede abrir un
//! diálogo de `vasak-permissions`, y la respuesta llega cuando la persona lo
//! cierra. Quien llama tiene que esperar con un tiempo largo —minutos, no los
//! 25 s por omisión de libdbus o GDBus— o su llamada vence antes.

use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::mpsc;
use zbus::interface;
use zbus::message::Header;
use zbus::object_server::SignalEmitter;

use serde::Serialize;

use crate::access::{
    self, Access, ControlAction, Refusal, CALENDAR_RESOURCE, CONTACTS_RESOURCE,
    EMAIL_INTERACTIONS_RESOURCE, EMAIL_RESOURCE,
};
use crate::broker::{self, BrokerError};
use crate::calendar_sync::{CalendarScheduler, CalendarSync, CALENDAR_TICK};
use crate::contacts_sync::{ContactsScheduler, ContactsSync, CONTACTS_TICK};
use crate::dav::webdav::{is_calendar_color, HttpPolicy, Limits};
use crate::dav_sync::BrokerCredentials;
use crate::email_sync::{EmailScheduler, EmailSync, MailboxToken, EMAIL_TICK};
use crate::ical::recurrence::ExpansionLimits;
use crate::reminders;
use crate::serialize::ical::{
    DateSpec, EventPatch, Partstat, SerializeError, TaskPatch, TodoStatus,
};
use crate::serialize::vcard::{ContactPatch, LabeledValue, PostalAddress, Relation};
use crate::serialize::{ical as ical_write, vcard as vcard_write, Change};
use crate::store::calendar::{derive_with_occurrences, ObjectRow, Window};
use crate::store::calendar_read::{self, GlobalId, ListCursor, Range};
use crate::store::conflict_read;
use crate::store::contacts::ContactRow;
use crate::store::contacts_read::{self, Cursor, InvalidArgument};
use crate::store::email_read::{self, Cursor as EmailCursor};
use crate::store::key::{self, KeyError, KeySource, SecretServiceKeys};
use crate::store::lifecycle::{
    AccountListing, AreaAccount, Consent, ListedAccount, Locations, Status, StoreManager,
    CALENDAR_AREA, CONTACTS_AREA, EMAIL_AREA, SYNCED_AREAS,
};
use crate::store::queue::ConflictChoice;
use crate::store::snooze::{self, Followup, SnoozedMessage};
use crate::store::{paths, Store, StoreError};

/// Dónde se publica la interfaz.
pub const PATH: &str = "/ar/net/vasak/os/AccountsStore";

/// Cuánto se espera para volver a escuchar al llavero, o al bus, si se cortó.
const RETRY: Duration = Duration::from_secs(15);

/// Cuánto se espera después de un aviso del llavero antes de pasar la tabla.
///
/// Junta en una sola vuelta los avisos que llegan de a varios —uno por
/// colección, o un desbloqueo seguido de otro cambio— y pone un techo a cuántas
/// veces por segundo el sync le vuelve a preguntar al llavero, aunque alguien
/// le mande señales sin parar.
const SETTLE: Duration = Duration::from_secs(1);

/// Cuántos `RequestSync` pueden esperar su vuelta. Uno de más se descarta: la
/// cuenta ya tiene uno en la fila, o la revisión de siempre la va a alcanzar.
const PENDING_REQUESTS: usize = 16;

/// Cada área y el recurso de su permiso.
const AREA_RESOURCES: [(&str, &str); 3] = [
    (EMAIL_AREA, EMAIL_RESOURCE),
    (CONTACTS_AREA, CONTACTS_RESOURCE),
    (CALENDAR_AREA, CALENDAR_RESOURCE),
];

/// Hasta cuánto del nombre de las cuentas va al diálogo de permiso de una
/// lectura que junta todas.
const MAX_DIALOG_DETAIL: usize = 256;

/// Por donde se le pide a la sincronización de correo una vuelta de una
/// cuenta desde fuera de esta interfaz: la sesión en vivo de la bandeja de
/// entrada, cuando el servidor avisa por IDLE, o cuando la aplicación marcó,
/// movió o borró algo.
static EMAIL_NUDGE: std::sync::OnceLock<mpsc::Sender<String>> = std::sync::OnceLock::new();

/// Pide una vuelta del correo de una cuenta, sin esperar. Si la fila está
/// llena, se descarta: la cuenta ya tiene una vuelta pedida, o la revisión de
/// siempre la va a alcanzar.
pub fn nudge_email(account_id: &str) {
    if let Some(queue) = EMAIL_NUDGE.get() {
        enqueue(queue, EMAIL_AREA, account_id);
    }
}

/// Los pedidos que esperan lugar en una fila llena, por área y cuenta.
static WAITING: std::sync::Mutex<Vec<(&'static str, String)>> = std::sync::Mutex::new(Vec::new());

/// Pone a una cuenta en la fila de su área sin bloquear. Si la fila está
/// llena —otra cuenta está tardando—, el pedido **no se pierde**: espera su
/// lugar en una tarea aparte. Uno solo por área y cuenta, así que un aluvión
/// de avisos de la misma cuenta no junta tareas.
fn enqueue(queue: &mpsc::Sender<String>, area: &'static str, account_id: &str) {
    match queue.try_send(account_id.to_string()) {
        Ok(()) | Err(mpsc::error::TrySendError::Closed(_)) => {}
        Err(mpsc::error::TrySendError::Full(account)) => {
            // Sin runtime no hay quién espere: pasa sólo fuera del servicio.
            let Ok(runtime) = tokio::runtime::Handle::try_current() else {
                return;
            };
            {
                let Ok(mut waiting) = WAITING.lock() else {
                    return;
                };
                if waiting.iter().any(|(a, id)| *a == area && *id == account) {
                    return;
                }
                waiting.push((area, account.clone()));
            }
            let queue = queue.clone();
            runtime.spawn(async move {
                let _ = queue.send(account.clone()).await;
                if let Ok(mut waiting) = WAITING.lock() {
                    waiting.retain(|(a, id)| !(*a == area && *id == account));
                }
            });
        }
    }
}

/// El almacén de verdad, para reflejar en el acto lo que la sesión en vivo
/// hizo en el servidor —marcar como leído, mover— sin esperar a una vuelta.
static LIVE_STORE: std::sync::OnceLock<Arc<StoreManager<SecretServiceKeys>>> =
    std::sync::OnceLock::new();

/// El almacén de la sesión en vivo, si ya está disponible. Lo usa `main.rs` para
/// pasarle el `StoreManager` por parámetro a la lógica de posponer, y así poder
/// ejercerla con un almacén de prueba en vez de alcanzarlo sólo por este global.
pub(crate) fn live_store() -> Option<&'static Arc<StoreManager<SecretServiceKeys>>> {
    LIVE_STORE.get()
}

/// Marca como leído en el almacén un mensaje que se acaba de marcar en el
/// servidor. Si la cuenta no tiene almacén, o el mensaje no está guardado, no
/// hace nada: la próxima vuelta lo pone al día igual.
pub async fn store_mark_seen(account_id: &str, mailbox: &str, uid: u32) {
    let Some(manager) = LIVE_STORE.get() else {
        return;
    };
    let mailbox = mailbox.to_string();
    if let Err(e) = manager
        .with_store(account_id, move |s| s.mark_seen(&mailbox, u64::from(uid)))
        .await
    {
        tracing::debug!("'{account_id}': no se reflejó la lectura en el almacén: {e}");
    }
}

/// Saca del almacén un mensaje que se acaba de mover o borrar en el servidor.
pub async fn store_forget(account_id: &str, mailbox: &str, uid: u32) {
    let Some(manager) = LIVE_STORE.get() else {
        return;
    };
    let mailbox = mailbox.to_string();
    if let Err(e) = manager
        .with_store(account_id, move |s| {
            s.forget_message(&mailbox, u64::from(uid))
        })
        .await
    {
        tracing::debug!("'{account_id}': no se reflejó el movimiento en el almacén: {e}");
    }
}

/// El estado guardado de INBOX de una cuenta, decodificado.
///
/// `None` si la cuenta no tiene almacén, si INBOX todavía no se sincronizó, o si
/// el token guardado no se entiende. Lo usa `CreateRule` para fijar la marca de
/// agua de las reglas en el borde de lo ya sincronizado (ver
/// [`crate::rules::ensure_watermark`]).
pub async fn inbox_token(account_id: &str) -> Option<MailboxToken> {
    match LIVE_STORE.get() {
        Some(manager) => inbox_token_in(manager, account_id).await,
        None => None,
    }
}

/// El cuerpo de [`inbox_token`] sobre un almacén dado: la costura para probarlo
/// con un `StoreManager` de prueba sin pasar por [`LIVE_STORE`].
pub(crate) async fn inbox_token_in<K: KeySource>(
    manager: &StoreManager<K>,
    account_id: &str,
) -> Option<MailboxToken> {
    let modseq = manager
        .with_store(account_id, |store| store.mailbox_modseq("INBOX"))
        .await
        .ok()??;
    MailboxToken::decode(&modseq)
}

/// Un error de lectura del almacén que no es «cerrado» ni «bloqueado»: esos dos
/// son el estado normal mientras nadie desbloqueó la sesión y llenarían el
/// diario. Igual que [`crate::reminders`].
fn log_snooze_error(account_id: &str, error: StoreError) {
    if !matches!(error, StoreError::Missing | StoreError::Key(_)) {
        tracing::debug!("pospuestos de «{account_id}»: {error}");
    }
}

/// Si el almacén de una cuenta se puede escribir **ahora**: antes de mover un
/// mensaje a Pospuestos se comprueba, para no moverlo y después no poder anotar
/// la fila que lo trae de vuelta. Una lectura de nada basta: abre el grupo de
/// lectura releyendo el llavero, y falla igual que fallaría la escritura.
pub async fn snooze_store_ready(account_id: &str) -> bool {
    match LIVE_STORE.get() {
        Some(manager) => snooze_store_ready_in(manager, account_id).await,
        None => false,
    }
}

/// El cuerpo de [`snooze_store_ready`] sobre un almacén dado: la costura para
/// probarlo con un `StoreManager` de prueba sin pasar por [`LIVE_STORE`].
pub(crate) async fn snooze_store_ready_in<K: KeySource>(
    manager: &StoreManager<K>,
    account_id: &str,
) -> bool {
    manager
        .read(account_id, |_| Ok::<(), StoreError>(()))
        .await
        .is_ok()
}

/// Anota (o repone) un pospuesto en el almacén de una cuenta. `new_uid` y
/// `uidvalidity` son los del `COPYUID` del movimiento, o `None` si el servidor
/// no lo dio (sin `UIDPLUS`): ahí la vuelta re-ubica por `Message-ID`.
///
/// `main.rs` le pasa ahora el manager por parámetro (vía [`snooze_upsert_in`]),
/// así que en producción nadie entra por acá; la deja viva la prueba de «sin
/// almacén», que comprueba el camino `None`. Por eso el `allow`.
#[allow(dead_code)]
pub async fn snooze_upsert(
    account_id: &str,
    message_id: &str,
    origin_mailbox: &str,
    new_uid: Option<u32>,
    uidvalidity: Option<u32>,
    return_at: i64,
) -> Result<(), String> {
    let Some(manager) = LIVE_STORE.get() else {
        return Err("el almacén no está disponible".into());
    };
    snooze_upsert_in(
        manager,
        account_id,
        message_id,
        origin_mailbox,
        new_uid,
        uidvalidity,
        return_at,
    )
    .await
}

/// El cuerpo de [`snooze_upsert`] sobre un almacén dado.
pub(crate) async fn snooze_upsert_in<K: KeySource>(
    manager: &StoreManager<K>,
    account_id: &str,
    message_id: &str,
    origin_mailbox: &str,
    new_uid: Option<u32>,
    uidvalidity: Option<u32>,
    return_at: i64,
) -> Result<(), String> {
    let message_id = message_id.to_string();
    let origin_mailbox = origin_mailbox.to_string();
    let created_at = chrono::Utc::now().timestamp();
    manager
        .with_store(account_id, move |store| {
            store.upsert_snooze(
                &message_id,
                &origin_mailbox,
                new_uid.map(i64::from),
                uidvalidity.map(i64::from),
                return_at,
                created_at,
            )
        })
        .await
        .map_err(|e| e.to_string())
}

/// Borra el pospuesto de un mensaje. Devuelve si había fila.
///
/// Como [`snooze_upsert`], en producción se entra por [`snooze_delete_in`] con el
/// manager inyectado; esta forma la deja viva la prueba de «sin almacén».
#[allow(dead_code)]
pub async fn snooze_delete(account_id: &str, message_id: &str) -> Result<bool, String> {
    let Some(manager) = LIVE_STORE.get() else {
        return Err("el almacén no está disponible".into());
    };
    snooze_delete_in(manager, account_id, message_id).await
}

/// El cuerpo de [`snooze_delete`] sobre un almacén dado.
pub(crate) async fn snooze_delete_in<K: KeySource>(
    manager: &StoreManager<K>,
    account_id: &str,
    message_id: &str,
) -> Result<bool, String> {
    let message_id = message_id.to_string();
    manager
        .with_store(account_id, move |store| store.delete_snooze(&message_id))
        .await
        .map_err(|e| e.to_string())
}

/// Todos los pospuestos de una cuenta, para `ListSnoozed`.
pub async fn snooze_list(account_id: &str) -> Result<Vec<SnoozedMessage>, String> {
    let Some(manager) = LIVE_STORE.get() else {
        return Err("el almacén no está disponible".into());
    };
    snooze_list_in(manager, account_id).await
}

/// El cuerpo de [`snooze_list`] sobre un almacén dado.
pub(crate) async fn snooze_list_in<K: KeySource>(
    manager: &StoreManager<K>,
    account_id: &str,
) -> Result<Vec<SnoozedMessage>, String> {
    manager
        .read(account_id, snooze::list_snoozed)
        .await
        .map_err(|e| e.to_string())
}

/// Los pospuestos vencidos de **todas** las cuentas con correo encendido, hasta
/// `limit`, ordenados por hora de vuelta. Salta la base cerrada o la cuenta
/// apagada, como el planificador de recordatorios.
pub async fn snooze_due_all(now: i64, limit: usize) -> Vec<(String, SnoozedMessage)> {
    match LIVE_STORE.get() {
        Some(manager) => snooze_due_all_in(manager, now, limit).await,
        None => Vec::new(),
    }
}

/// El cuerpo de [`snooze_due_all`] sobre un almacén dado.
pub(crate) async fn snooze_due_all_in<K: KeySource>(
    manager: &StoreManager<K>,
    now: i64,
    limit: usize,
) -> Vec<(String, SnoozedMessage)> {
    let mut out: Vec<(String, SnoozedMessage)> = Vec::new();
    for (account_id, account) in manager.area_accounts(EMAIL_AREA).await {
        if !account.active {
            continue;
        }
        match manager
            .read(&account_id, move |connection| {
                snooze::due_snoozed(connection, now)
            })
            .await
        {
            Ok(rows) => out.extend(rows.into_iter().map(|row| (account_id.clone(), row))),
            Err(error) => log_snooze_error(&account_id, error),
        }
    }
    out.sort_by_key(|(_, row)| row.return_at);
    out.truncate(limit);
    out
}

/// La próxima hora de vuelta después de `now` entre todas las cuentas, o nada: el
/// techo del sueño del bucle de vuelta.
pub async fn snooze_next_after(now: i64) -> Option<i64> {
    snooze_next_after_in(LIVE_STORE.get()?, now).await
}

/// El cuerpo de [`snooze_next_after`] sobre un almacén dado.
pub(crate) async fn snooze_next_after_in<K: KeySource>(
    manager: &StoreManager<K>,
    now: i64,
) -> Option<i64> {
    let mut soonest: Option<i64> = None;
    for (account_id, account) in manager.area_accounts(EMAIL_AREA).await {
        if !account.active {
            continue;
        }
        match manager
            .read(&account_id, move |connection| {
                snooze::next_snooze_at(connection, now)
            })
            .await
        {
            Ok(Some(at)) => soonest = Some(soonest.map_or(at, |s| s.min(at))),
            Ok(None) => {}
            Err(error) => log_snooze_error(&account_id, error),
        }
    }
    soonest
}

// ── Seguimientos ────────────────────────────────────────────────────────────
//
// El espejo de los pospuestos sobre la otra cola de `store::snooze` (tabla
// `followups`, misma migración V13). Las dos capas calcadas a propósito: el
// wrapper fino que alcanza el `LIVE_STORE` del proceso y el **core `*_in` sobre
// un `&StoreManager<K>`** que recibe el almacén por parámetro, para que las
// pruebas lo ejerzan con uno de prueba sin pasar por el global. Lo escribe el
// bucle de aviso (`followup_notify`) y los métodos D-Bus `ListFollowups`/
// `CancelFollowup`; la fila la pone `send_message` al encolar un envío que pidió
// seguimiento.

/// Como [`log_snooze_error`], para los seguimientos: «cerrado» y «bloqueado» son
/// el estado normal sin la sesión desbloqueada y no van al diario.
fn log_followup_error(account_id: &str, error: StoreError) {
    if !matches!(error, StoreError::Missing | StoreError::Key(_)) {
        tracing::debug!("seguimientos de «{account_id}»: {error}");
    }
}

/// Anota (o repone) un seguimiento en el almacén de una cuenta. `send_message` le
/// pasa ahora el manager por parámetro (vía [`followup_upsert_in`]), así que en
/// producción nadie entra por acá; la deja viva la prueba de «sin almacén», que
/// comprueba el camino `None`. Por eso el `allow`.
#[allow(dead_code)]
pub async fn followup_upsert(
    account_id: &str,
    message_id: &str,
    recipients: &str,
    remind_at: i64,
) -> Result<(), String> {
    let Some(manager) = LIVE_STORE.get() else {
        return Err("el almacén no está disponible".into());
    };
    followup_upsert_in(manager, account_id, message_id, recipients, remind_at).await
}

/// El cuerpo de [`followup_upsert`] sobre un almacén dado.
pub(crate) async fn followup_upsert_in<K: KeySource>(
    manager: &StoreManager<K>,
    account_id: &str,
    message_id: &str,
    recipients: &str,
    remind_at: i64,
) -> Result<(), String> {
    let message_id = message_id.to_string();
    let recipients = recipients.to_string();
    let created_at = chrono::Utc::now().timestamp();
    manager
        .with_store(account_id, move |store| {
            store.upsert_followup(&message_id, &recipients, remind_at, created_at)
        })
        .await
        .map_err(|e| e.to_string())
}

/// Borra el seguimiento de un mensaje. Devuelve si había fila. Como
/// [`followup_upsert`], en producción se entra por [`followup_delete_in`] con el
/// manager inyectado (`CancelFollowup` y el bucle de aviso); esta forma la deja
/// viva la prueba de «sin almacén».
#[allow(dead_code)]
pub async fn followup_delete(account_id: &str, message_id: &str) -> Result<bool, String> {
    let Some(manager) = LIVE_STORE.get() else {
        return Err("el almacén no está disponible".into());
    };
    followup_delete_in(manager, account_id, message_id).await
}

/// El cuerpo de [`followup_delete`] sobre un almacén dado.
pub(crate) async fn followup_delete_in<K: KeySource>(
    manager: &StoreManager<K>,
    account_id: &str,
    message_id: &str,
) -> Result<bool, String> {
    let message_id = message_id.to_string();
    manager
        .with_store(account_id, move |store| store.delete_followup(&message_id))
        .await
        .map_err(|e| e.to_string())
}

/// Todos los seguimientos de una cuenta, para `ListFollowups`.
pub async fn followup_list(account_id: &str) -> Result<Vec<Followup>, String> {
    let Some(manager) = LIVE_STORE.get() else {
        return Err("el almacén no está disponible".into());
    };
    followup_list_in(manager, account_id).await
}

/// El cuerpo de [`followup_list`] sobre un almacén dado.
pub(crate) async fn followup_list_in<K: KeySource>(
    manager: &StoreManager<K>,
    account_id: &str,
) -> Result<Vec<Followup>, String> {
    manager
        .read(account_id, snooze::list_followups)
        .await
        .map_err(|e| e.to_string())
}

/// Los seguimientos vencidos de **todas** las cuentas con correo encendido, hasta
/// `limit`, ordenados por hora de aviso. Salta la base cerrada o la cuenta
/// apagada, como los pospuestos.
pub async fn followup_due_all(now: i64, limit: usize) -> Vec<(String, Followup)> {
    match LIVE_STORE.get() {
        Some(manager) => followup_due_all_in(manager, now, limit).await,
        None => Vec::new(),
    }
}

/// El cuerpo de [`followup_due_all`] sobre un almacén dado.
pub(crate) async fn followup_due_all_in<K: KeySource>(
    manager: &StoreManager<K>,
    now: i64,
    limit: usize,
) -> Vec<(String, Followup)> {
    let mut out: Vec<(String, Followup)> = Vec::new();
    for (account_id, account) in manager.area_accounts(EMAIL_AREA).await {
        if !account.active {
            continue;
        }
        match manager
            .read(&account_id, move |connection| {
                snooze::due_followups(connection, now)
            })
            .await
        {
            Ok(rows) => out.extend(rows.into_iter().map(|row| (account_id.clone(), row))),
            Err(error) => log_followup_error(&account_id, error),
        }
    }
    out.sort_by_key(|(_, row)| row.remind_at);
    out.truncate(limit);
    out
}

/// La próxima hora de aviso después de `now` entre todas las cuentas, o nada: el
/// techo del sueño del bucle de seguimiento.
pub async fn followup_next_after(now: i64) -> Option<i64> {
    followup_next_after_in(LIVE_STORE.get()?, now).await
}

/// El cuerpo de [`followup_next_after`] sobre un almacén dado.
pub(crate) async fn followup_next_after_in<K: KeySource>(
    manager: &StoreManager<K>,
    now: i64,
) -> Option<i64> {
    let mut soonest: Option<i64> = None;
    for (account_id, account) in manager.area_accounts(EMAIL_AREA).await {
        if !account.active {
            continue;
        }
        match manager
            .read(&account_id, move |connection| {
                snooze::next_followup_at(connection, now)
            })
            .await
        {
            Ok(Some(at)) => soonest = Some(soonest.map_or(at, |s| s.min(at))),
            Ok(None) => {}
            Err(error) => log_followup_error(&account_id, error),
        }
    }
    soonest
}

/// El objeto de D-Bus.
pub struct StoreApi<K: KeySource> {
    manager: Arc<StoreManager<K>>,
    /// Por donde se le pide a la sincronización de correo que atienda una
    /// cuenta ya.
    email: Option<mpsc::Sender<String>>,
    /// Por donde se le pide a la sincronización de contactos que atienda una
    /// cuenta ya.
    contacts: Option<mpsc::Sender<String>>,
    /// Lo mismo, a la del calendario.
    calendar: Option<mpsc::Sender<String>>,
    /// El permiso de quien llama, y el límite de los comandos.
    access: Arc<Access>,
}

#[interface(name = "ar.net.vasak.os.AccountsStore")]
impl<K: KeySource> StoreApi<K> {
    /// El estado del almacén, **recortado según quién pregunta**.
    ///
    /// Cualquiera de la sesión ve el estado del llavero y, por cuenta, en qué
    /// está su base (`locked`, `open`, `rebuilt`, `disabled`, `unavailable`) y
    /// en qué está cada área —contactos, calendario— (`off`, `pending`,
    /// `syncing`, `synced`, `unavailable`, `failed`): códigos fijos, nada más.
    /// El texto que explica la base y cuánto ocupa (`detail`, `size_bytes`) los
    /// ve quien tiene concedido el permiso de **alguna** de las áreas de esa
    /// cuenta; el texto de un área y cuándo terminó bien su última vuelta
    /// (`last_synced_at`), quien tiene el permiso de **esa** área. **No abre
    /// ningún diálogo**: mira la respuesta que quedó guardada de una lectura de
    /// los últimos 30 s; sin ella, se ve la parte pública. Ver
    /// [`visible_status`].
    async fn get_status(&self, #[zbus(header)] header: Header<'_>) -> zbus::fdo::Result<String> {
        let status = self.manager.status().await;
        let sender = sender_of(&header);
        let allowed: Vec<&str> = AREA_RESOURCES
            .into_iter()
            .filter(|(_, resource)| self.access.cached(sender.as_deref(), resource) == Some(true))
            .map(|(area, _)| area)
            .collect();
        serde_json::to_string(&visible_status(&status, &allowed))
            .map_err(|e| zbus::fdo::Error::Failed(format!("no se pudo serializar: {e}")))
    }

    /// Enciende o apaga la base de una cuenta. Apagarla la borra: la clave del
    /// llavero primero, después los archivos.
    ///
    /// **Apagar una cuenta con correo pide el permiso `store.email` de quien
    /// llama** (ver [`Self::authorize_store_reset`]): borrar la base se lleva las
    /// anclas de confianza S/MIME, que gobiernan qué firma es «válida»
    /// (`vasak-accounts#198`). Encender no pide ese permiso: crea una base vacía
    /// nueva, sin anclas que perder.
    ///
    /// Sólo para una cuenta del último `ListAccounts` bueno; con otra —o antes
    /// del primero— contesta `InvalidArgs`. Con el límite por llamante, y sin
    /// permiso `AccessDenied` sin tocar la base.
    async fn set_store_enabled(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
        account_id: String,
        enabled: bool,
    ) -> zbus::fdo::Result<()> {
        let action = if enabled {
            ControlAction::Enable
        } else {
            ControlAction::Disable
        };
        self.admit_control(&header, &account_id, action).await?;
        // El ciclo de vida de la cuenta, capturado antes de la espera del permiso:
        // el almacén rechaza como `Stale` si otra transición recreó o borró la base
        // mientras se preguntaba —p. ej. un encendido que adelanta a este apagado
        // pendiente— (`vasak-accounts#198`).
        let epoch = self.manager.lifecycle_epoch(&account_id).await;
        // Apagar borra la base de la cuenta y, con ella, las anclas de confianza
        // S/MIME: pide `store.email` si la cuenta tiene correo
        // (`vasak-accounts#198`). Encender crea una base vacía nueva, sin anclas
        // que perder, así que no pide nada (y pasa `true`: no hay nada que
        // revalidar bajo la cerradura).
        let email_authorized = if enabled {
            true
        } else {
            self.authorize_store_reset(&header, &account_id).await?
        };
        let mut result = self
            .manager
            .set_enabled(&account_id, enabled, email_authorized, Some(epoch))
            .await;
        // Igual que en `ClearStore`: una cuenta sin área de correo con anclas
        // inertes necesita `store.email` para apagarse; se pide y se reintenta
        // autorizado (`vasak-accounts#198`).
        if !email_authorized && matches!(result, Err(StoreError::PermissionRequired)) {
            let name = self
                .manager
                .account_display_name(&account_id)
                .await
                .unwrap_or_default();
            let retry_epoch = self.manager.lifecycle_epoch(&account_id).await;
            self.authorize(&header, EMAIL_RESOURCE, &name).await?;
            result = self
                .manager
                .set_enabled(&account_id, enabled, true, Some(retry_epoch))
                .await;
        }
        let _ = Self::status_changed(&emitter).await;
        result.map_err(reset_error)
    }

    /// El `authserv-id` de **confianza** de una cuenta: el que estampa su
    /// servidor de entrada en `Authentication-Results`. Cadena vacía si no está
    /// configurado.
    ///
    /// Es lo que la ventana (vasak-mail) compara, sin distinguir mayúsculas,
    /// contra el authserv-id **observado** de cada mensaje (que llega con
    /// `GetMessage`, en `authentication.authserv_id`): sólo si coinciden la
    /// cabecera la estampó el servidor de la persona y un `pass` se puede creer.
    /// Vacío es fail-safe: sin con qué comparar, nada es «autenticado»
    /// (`vasak-mail#101`). Sólo estado, no material sensible: no abre diálogo,
    /// como `GetSmimeIdentity`. Sólo para una cuenta del último `ListAccounts`
    /// bueno; con otra contesta `InvalidArgs`.
    async fn get_trusted_authserv_id(&self, account_id: String) -> zbus::fdo::Result<String> {
        self.manager
            .trusted_authserv_id(&account_id)
            .await
            .map(|id| id.unwrap_or_default())
            .map_err(to_fdo)
    }

    /// Configura el `authserv-id` de confianza de una cuenta. Una cadena vacía
    /// (o todo espacios) lo **borra**: vuelve al estado fail-safe «no
    /// verificable», no deja un valor vacío que ninguna cabecera igualaría.
    ///
    /// Queda anotado en `stores.json` y sigue después de reiniciar. Se guarda
    /// recortado y tal cual (no se pasa a minúsculas): la comparación insensible
    /// a mayúsculas la hace la ventana.
    ///
    /// **Pide el permiso `store.email` de quien llama sobre la cuenta**, el mismo
    /// con que se lee el correo guardado. No es un toggle operativo cualquiera:
    /// este campo es el **ancla de confianza** contra la que la ventana decide
    /// mostrar «Remitente autenticado», así que corromperlo (apuntarlo al
    /// authserv-id de un atacante que forjó una `Authentication-Results`) fabrica
    /// un falso positivo. Leer el correo —y con él el authserv-id observado— ya
    /// pide `store.email`; cambiar el ancla que esa lectura consume no puede pedir
    /// menos. Mismo criterio que las mutaciones de identidad S/MIME, que están
    /// tras `vasak-permissions` por gobernar la autenticidad de la firma
    /// (`vasak-accounts#135`). Se pide el permiso **sin encender el área** (no es
    /// una orden de bajar correo), por eso `authorize` directo y no
    /// `authorize_email`. El `GetTrustedAuthservId` queda same-user: es sólo
    /// estado, como `GetSmimeIdentity`.
    ///
    /// Sólo para una cuenta del último `ListAccounts` bueno; con otra contesta
    /// `InvalidArgs`. Con el límite por llamante, y sin permiso `AccessDenied`
    /// sin tocar `stores.json`.
    async fn set_trusted_authserv_id(
        &self,
        #[zbus(header)] header: Header<'_>,
        account_id: String,
        authserv_id: String,
    ) -> zbus::fdo::Result<()> {
        // El límite por llamante y que la cuenta exista se miran antes del
        // diálogo (una cuenta inválida o desconocida da `InvalidArgs` acá, no un
        // diálogo que no tiene sentido abrir).
        self.admit_control(&header, &account_id, ControlAction::Write)
            .await?;
        // El permiso `store.email` sobre la cuenta, antes de escribir nada.
        let account = self
            .manager
            .area_account(EMAIL_AREA, &account_id)
            .await
            .map_err(to_fdo)?;
        self.authorize(&header, EMAIL_RESOURCE, &account.display_name)
            .await?;
        self.manager
            .set_trusted_authserv_id(&account_id, &authserv_id)
            .await
            .map_err(to_fdo)
    }

    /// Agrega un certificado ancla de confianza S/MIME a una cuenta: una raíz (o
    /// intermedia anclada) contra la que la ventana valida la cadena X.509 de una
    /// firma (`vasak-mail#100`). `certificate` es el DER del certificado.
    /// Devuelve `true` si se agregó y `false` si ya estaba (misma huella). Un DER
    /// que no es un certificado válido da `InvalidArgs`.
    ///
    /// **Pide el permiso `store.email` de quien llama sobre la cuenta**, el mismo
    /// con que se lee el correo y el mismo gating que `SetTrustedAuthservId`. No
    /// es un toggle operativo: el almacén de anclas es lo que decide si una firma
    /// es «válida», así que corromperlo (anclar el certificado de un atacante)
    /// fabrica un falso positivo. Leer el correo ya pide `store.email`; cambiar
    /// las anclas que esa validación consume no puede pedir menos. Se pide el
    /// permiso **sin encender el área** (no es una orden de bajar correo), por eso
    /// `authorize` directo y no `authorize_email`.
    ///
    /// Sólo para una cuenta del último `ListAccounts` bueno; con otra contesta
    /// `InvalidArgs`. Con el límite por llamante, y sin permiso `AccessDenied`
    /// sin tocar nada.
    async fn add_smime_trust_anchor(
        &self,
        #[zbus(header)] header: Header<'_>,
        account_id: String,
        certificate: Vec<u8>,
    ) -> zbus::fdo::Result<bool> {
        self.admit_control(&header, &account_id, ControlAction::Write)
            .await?;
        let account = self
            .manager
            .area_account(EMAIL_AREA, &account_id)
            .await
            .map_err(to_fdo)?;
        self.authorize(&header, EMAIL_RESOURCE, &account.display_name)
            .await?;
        self.manager
            .add_smime_trust_anchor(&account_id, &certificate)
            .await
            // Un DER que no es un certificado es un argumento inválido del llamante,
            // no un fallo interno del almacén: `InvalidArgs`, como promete el doc y
            // como el resto de los argumentos mal formados (ver `invalid`). El único
            // `InvalidArgument` que este camino produce es el del certificado ilegible.
            .map_err(|e| match e {
                StoreError::InvalidArgument(detail) => zbus::fdo::Error::InvalidArgs(detail),
                other => to_fdo(other),
            })
    }

    /// Borra la ancla de confianza S/MIME de una huella en una cuenta. `true` si
    /// borró una, `false` si no había ninguna con esa huella. Mismo gating que
    /// `AddSmimeTrustAnchor`: quitar un ancla cambia qué firmas se creen válidas,
    /// así que pide el mismo permiso que agregarla.
    ///
    /// Sólo para una cuenta del último `ListAccounts` bueno; con otra contesta
    /// `InvalidArgs`. Con el límite por llamante, y sin permiso `AccessDenied`
    /// sin tocar nada.
    async fn remove_smime_trust_anchor(
        &self,
        #[zbus(header)] header: Header<'_>,
        account_id: String,
        fingerprint: String,
    ) -> zbus::fdo::Result<bool> {
        self.admit_control(&header, &account_id, ControlAction::Write)
            .await?;
        let account = self
            .manager
            .area_account(EMAIL_AREA, &account_id)
            .await
            .map_err(to_fdo)?;
        self.authorize(&header, EMAIL_RESOURCE, &account.display_name)
            .await?;
        self.manager
            .remove_smime_trust_anchor(&account_id, &fingerprint)
            .await
            .map_err(to_fdo)
    }

    /// Las anclas de confianza S/MIME de una cuenta, para mostrar: una tupla
    /// `(huella, Subject, vencimiento)` por ancla, en orden de inserción.
    /// **Vacío por defecto** (fail-safe). Sólo estado público, no material
    /// sensible: no abre diálogo, same-user como `GetTrustedAuthservId`. Sólo
    /// para una cuenta del último `ListAccounts` bueno; con otra contesta
    /// `InvalidArgs`.
    async fn list_smime_trust_anchors(
        &self,
        account_id: String,
    ) -> zbus::fdo::Result<Vec<(String, String, String)>> {
        self.manager
            .list_smime_trust_anchors(&account_id)
            .await
            .map(|anchors| {
                anchors
                    .into_iter()
                    .map(|a| (a.fingerprint, a.subject, a.not_after))
                    .collect()
            })
            .map_err(to_fdo)
    }

    /// Vacía la base de una cuenta: la borra —clave y archivos— y, si está
    /// encendida, la vuelve a crear vacía con una clave nueva.
    ///
    /// **Lo que había se pierde** y se vuelve a traer del servidor, ahí mismo
    /// en cada área encendida. Quien llama tiene que preguntar antes; acá no
    /// hay cómo. Sale un `Changed` por área encendida: lo que alguien tenía
    /// leído ya no está.
    ///
    /// **En una cuenta con correo pide el permiso `store.email` de quien llama**
    /// (ver [`Self::authorize_store_reset`]): rehacer la base vacía se lleva las
    /// anclas de confianza S/MIME, que no vuelven con el resync y gobiernan qué
    /// firma es «válida» (`vasak-accounts#198`).
    ///
    /// Sólo para una cuenta del último `ListAccounts` bueno. Con el límite por
    /// llamante, y sin permiso `AccessDenied` sin tocar la base.
    async fn clear_store(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
        account_id: String,
    ) -> zbus::fdo::Result<()> {
        self.admit_control(&header, &account_id, ControlAction::Clear)
            .await?;
        // El ciclo de vida de la cuenta, capturado **antes** de la espera del
        // permiso: el almacén lo revalida bajo su cerradura y rechaza el vaciado
        // como `Stale` si otra transición recreó o borró la base mientras se
        // preguntaba (`vasak-accounts#198`).
        let epoch = self.manager.lifecycle_epoch(&account_id).await;
        // Vaciar rehace la base vacía y, con ella, borra las anclas de confianza
        // S/MIME: pide `store.email` si la cuenta tiene correo
        // (`vasak-accounts#198`). El almacén revalida ese «sin correo» bajo su
        // cerradura antes de borrar nada.
        let email_authorized = self.authorize_store_reset(&header, &account_id).await?;
        let mut result = self
            .manager
            .clear(&account_id, email_authorized, Some(epoch))
            .await;
        // Una cuenta sin área de correo pero con anclas inertes en su base abierta:
        // no se pidió `store.email` arriba, pero el almacén lo exige. Se pide ahora
        // —sin encender el correo—, se recaptura el ciclo de vida antes de la
        // espera, y se reintenta autorizado (`vasak-accounts#198`).
        if !email_authorized && matches!(result, Err(StoreError::PermissionRequired)) {
            let name = self
                .manager
                .account_display_name(&account_id)
                .await
                .unwrap_or_default();
            let retry_epoch = self.manager.lifecycle_epoch(&account_id).await;
            self.authorize(&header, EMAIL_RESOURCE, &name).await?;
            result = self
                .manager
                .clear(&account_id, true, Some(retry_epoch))
                .await;
        }
        if result.is_ok() {
            self.manager.announce_cleared(&account_id).await;
            for area in SYNCED_AREAS {
                if matches!(self.manager.area_account(area, &account_id).await, Ok(a) if a.active && a.syncable)
                {
                    self.ask_for_sync(area, &account_id);
                }
            }
        }
        let _ = Self::status_changed(&emitter).await;
        result.map_err(reset_error)
    }

    /// Pide que la base de una cuenta se ponga al día. Lo llama una aplicación
    /// al abrirse.
    ///
    /// Pasa la tabla del ciclo de vida por esa cuenta y le pide una vuelta ya
    /// a cada área que tenga. **Si un área todavía no estaba encendida,
    /// encenderla pide su permiso** (`store.contacts`, `store.calendar`) a
    /// quien llama: encender es empezar a guardar, y sólo lo puede pedir quien
    /// después lo va a poder leer. Un área cuyo permiso dice que no queda
    /// apagada; si se preguntó por alguna y ninguna dijo que sí, y no había
    /// ninguna encendida, `AccessDenied`.
    ///
    /// No espera a que la vuelta termine: el resultado se ve en `GetStatus`,
    /// con `StatusChanged`. Con el límite por llamante, y uno por cuenta cada
    /// [`access::SYNC_FLOOR`] de cualquier llamante.
    async fn request_sync(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
        account_id: String,
    ) -> zbus::fdo::Result<()> {
        self.admit_control(&header, &account_id, ControlAction::Sync)
            .await?;
        // Si hace falta preguntar se mira acá, pero **encender lo decide
        // `activate_area`** con lo que haya en ese momento, y sin un «sí»
        // no enciende: si la cuenta cambia en el medio —un `ListAccounts`
        // mientras se pasa la tabla—, no se enciende nada sin permiso, y el
        // próximo `RequestSync` pregunta.
        let mut consents = Vec::new();
        let mut refused = None;
        let mut asked_granted = false;
        let mut active = false;
        for (area, resource) in AREA_RESOURCES {
            let mut consent = Consent::NotAsked;
            if let Ok(account) = self.manager.area_account(area, &account_id).await {
                active |= account.active;
                if account.syncable && !account.active {
                    match self
                        .authorize(&header, resource, &account.display_name)
                        .await
                    {
                        Ok(()) => {
                            consent = Consent::Granted;
                            asked_granted = true;
                        }
                        Err(e) => {
                            refused.get_or_insert(e);
                        }
                    }
                }
            }
            consents.push((area, consent));
        }
        if let Some(refusal) = refused {
            if !asked_granted && !active {
                let _ = Self::status_changed(&emitter).await;
                return Err(refusal);
            }
        }
        let result = self.manager.request_sync(&account_id).await;
        if result.is_ok() {
            for (area, consent) in consents {
                match self.manager.activate_area(area, &account_id, consent).await {
                    Ok(true) => self.ask_for_sync(area, &account_id),
                    Ok(false) => {}
                    Err(e) => tracing::warn!("no se pudo encender un área: {e}"),
                }
            }
        }
        let _ = Self::status_changed(&emitter).await;
        result.map_err(to_fdo)
    }

    /// Las libretas de una cuenta: `[{id, display_name, contacts}]`, con
    /// cuántos contactos se ven en cada una.
    ///
    /// Pide `store.contacts`.
    async fn list_address_books(
        &self,
        #[zbus(header)] header: Header<'_>,
        account_id: String,
    ) -> zbus::fdo::Result<String> {
        self.authorize_contacts(&header, &account_id).await?;
        let books = self
            .manager
            .read(&account_id, contacts_read::list_address_books)
            .await
            .map_err(read_error)?;
        contacts_read::to_capped_json(&books, contacts_read::MAX_PAGE_BYTES).map_err(read_error)
    }

    /// Una página de contactos, por nombre: de todas las libretas
    /// (`address_book_id` vacío) o de una. `{items: [{id, address_book_id,
    /// display_name, email, phone}], next_cursor}`: `next_cursor` es lo que se
    /// pasa como `cursor` para la siguiente —vacío para la primera—, y `null`
    /// cuando no hay más. **El final es `next_cursor == null`**, no una página
    /// vacía: si todas las filas de una página se saltearon porque solas no
    /// entraban, vuelve sin ninguna y con cursor, y la siguiente trae lo que
    /// sigue. `limit` 0 pide 100, y nada pasa de 1000.
    ///
    /// Pide `store.contacts`.
    async fn list_contacts(
        &self,
        #[zbus(header)] header: Header<'_>,
        account_id: String,
        address_book_id: String,
        cursor: String,
        limit: u32,
    ) -> zbus::fdo::Result<String> {
        let (book, after, limit) = page_args(&address_book_id, &cursor, limit)?;
        self.authorize_contacts(&header, &account_id).await?;
        let page = self
            .manager
            .read(&account_id, move |c| {
                contacts_read::list_contacts(c, book, after.as_ref(), limit)
            })
            .await
            .map_err(read_error)?;
        contacts_read::to_capped_json(&page, contacts_read::MAX_PAGE_REPLY_BYTES)
            .map_err(read_error)
    }

    /// Una página de tarjetas crudas: `{items: [{id, address_book_id, href,
    /// vcard}], next_cursor}`, en el orden y con el cursor de `ListContacts`.
    /// Es para quien interpreta la vCard entera —la aplicación de
    /// contactos—; el texto es el que mandó el servidor.
    ///
    /// Pide `store.contacts`.
    async fn list_contact_cards(
        &self,
        #[zbus(header)] header: Header<'_>,
        account_id: String,
        address_book_id: String,
        cursor: String,
        limit: u32,
    ) -> zbus::fdo::Result<String> {
        let (book, after, limit) = page_args(&address_book_id, &cursor, limit)?;
        self.authorize_contacts(&header, &account_id).await?;
        let page = self
            .manager
            .read(&account_id, move |c| {
                contacts_read::list_cards(c, book, after.as_ref(), limit)
            })
            .await
            .map_err(read_error)?;
        contacts_read::to_capped_json(&page, contacts_read::MAX_PAGE_REPLY_BYTES)
            .map_err(read_error)
    }

    /// Una página de la búsqueda, con la misma forma y el mismo cursor que
    /// `ListContacts`. Busca por el principio de cada palabra, sin acentos ni
    /// mayúsculas, en el nombre, los correos, los teléfonos y la organización;
    /// todas las palabras tienen que estar. Lo que se escribe es texto, nunca
    /// lenguaje de consulta. Vacía, de más de 256 bytes o de más de 8
    /// palabras: `InvalidArgs`.
    ///
    /// Pide `store.contacts`.
    async fn search_contacts(
        &self,
        #[zbus(header)] header: Header<'_>,
        account_id: String,
        query: String,
        cursor: String,
        limit: u32,
    ) -> zbus::fdo::Result<String> {
        let fts = contacts_read::fts_query(&query).map_err(invalid)?;
        let after = Cursor::decode(&cursor).map_err(invalid)?;
        let limit = contacts_read::page_limit(limit);
        self.authorize_contacts(&header, &account_id).await?;
        let page = match fts {
            Some(fts) => self
                .manager
                .read(&account_id, move |c| {
                    contacts_read::search_contacts(c, &fts, after.as_ref(), limit)
                })
                .await
                .map_err(read_error)?,
            // Sólo signos: nada que buscar. Igual con la base abierta, para
            // que la respuesta no dependa de qué se escribió.
            None => self
                .manager
                .read(&account_id, |_| {
                    Ok(contacts_read::Page::<contacts_read::ContactSummary> {
                        items: Vec::new(),
                        next_cursor: None,
                    })
                })
                .await
                .map_err(read_error)?,
        };
        contacts_read::to_capped_json(&page, contacts_read::MAX_PAGE_REPLY_BYTES)
            .map_err(read_error)
    }

    /// Un contacto entero, leído de su tarjeta en el momento: `{id,
    /// address_book_id, uid, display_name, emails, phones, addresses,
    /// organization, notes, related, truncated}`, cada correo, teléfono o
    /// relación como `{label, value}`, y cada dirección como `{label, po_box,
    /// extended, street, city, region, postal_code, country}`. `null` si ya no
    /// está. Nunca la tarjeta cruda. Uno que no entra en 1 MiB llega recortado
    /// —sin sus últimas direcciones, relaciones, teléfonos y correos— y con
    /// `truncated: true`.
    ///
    /// Pide `store.contacts`.
    async fn get_contact(
        &self,
        #[zbus(header)] header: Header<'_>,
        account_id: String,
        contact_id: String,
    ) -> zbus::fdo::Result<String> {
        let id = contacts_read::parse_id(&contact_id).map_err(invalid)?;
        self.authorize_contacts(&header, &account_id).await?;
        let contact = self
            .manager
            .read(&account_id, move |c| contacts_read::get_contact(c, id))
            .await
            .map_err(read_error)?;
        contacts_read::to_capped_json(&contact, contacts_read::MAX_CONTACT_BYTES)
            .map_err(read_error)
    }

    /// Los calendarios de **todas las cuentas** con calendario:
    /// `[{id, account_id, display_name, color, components}]`, con `id` global
    /// (`"<cuenta>/<número>"`) y `components` entre `VEVENT` y `VTODO`.
    ///
    /// Pide `store.calendar`.
    async fn list_calendars(
        &self,
        #[zbus(header)] header: Header<'_>,
    ) -> zbus::fdo::Result<String> {
        let accounts = self.authorize_calendar_accounts(&header).await?;
        let mut calendars = Vec::new();
        for account_id in accounts {
            let id = account_id.clone();
            match self
                .manager
                .read(&account_id, move |c| calendar_read::list_calendars(c, &id))
                .await
            {
                Ok(items) => calendars.extend(items),
                Err(StoreError::Missing) => {}
                Err(e) => return Err(read_error(e)),
            }
        }
        contacts_read::to_capped_json(&calendars, contacts_read::MAX_PAGE_BYTES).map_err(read_error)
    }

    /// **Lo que muestra un widget**: las veces de los eventos de todas las
    /// cuentas con calendario que se ven en `[from, to)` (RFC 3339, como mucho
    /// 400 días), de los calendarios de `calendar_ids` (vacío: todos), por
    /// comienzo. `{items: [{event_id, occurrence_id, calendar_id, title, start,
    /// end, all_day, floating, color, categories, event_color}], next_cursor,
    /// truncated}`: `start` y `end` en UTC —un día completo, a medianoche UTC y
    /// con `all_day`—, `floating` si la hora es la de quien mira. `color` es el
    /// del calendario (la marca al costado); `categories` las etiquetas del
    /// evento y `event_color` su color propio (`COLOR`, RFC 7986), o `null`.
    /// Fuera de la ventana del
    /// almacén se expande en el momento, con topes: `truncated` dice que algo
    /// quedó afuera. El cursor y los topes son los de `ListContacts`: `limit` 0
    /// pide 100, nada pasa de 1000, y **el final es `next_cursor == null`**.
    ///
    /// Pide `store.calendar`.
    async fn list_occurrences(
        &self,
        #[zbus(header)] header: Header<'_>,
        from: String,
        to: String,
        calendar_ids: Vec<String>,
        cursor: String,
        limit: u32,
    ) -> zbus::fdo::Result<String> {
        let range = Range::parse(&from, &to).map_err(invalid)?;
        let calendars = calendar_read::parse_calendar_ids(&calendar_ids).map_err(invalid)?;
        let after = ListCursor::decode(&cursor).map_err(invalid)?;
        let limit = contacts_read::page_limit(limit);
        let accounts = self.authorize_calendar_accounts(&header).await?;
        let mut rows = Vec::new();
        let mut truncated = false;
        for account_id in accounts {
            let Some(filter) = filter_for(&calendars, &account_id) else {
                continue;
            };
            let (id, after) = (account_id.clone(), after.clone());
            match self
                .manager
                .read_in_parts(&account_id, move |pool| {
                    calendar_read::account_occurrences(
                        pool,
                        &id,
                        range,
                        filter.as_deref(),
                        after.as_ref(),
                        limit,
                        &ExpansionLimits::DEFAULT,
                    )
                })
                .await
            {
                Ok(found) => {
                    truncated |= found.truncated;
                    rows.extend(found.rows);
                }
                Err(StoreError::Missing) => {}
                Err(e) => return Err(read_error(e)),
            }
        }
        let (items, next_cursor) = paginate(rows, limit);
        contacts_read::to_capped_json(
            &OccurrencePage {
                items,
                next_cursor,
                truncated,
            },
            contacts_read::MAX_PAGE_REPLY_BYTES,
        )
        .map_err(read_error)
    }

    /// Un evento entero, leído de su iCalendar en el momento: `{event_id,
    /// occurrence_id, calendar_id, uid, title, description, location, start,
    /// end, all_day, timezone, timezone_unknown, floating, status, categories,
    /// event_color, recurrence, alarms, organizer, attendees, truncated}`.
    /// `categories` son las etiquetas del evento y `event_color` su color propio
    /// (`COLOR`, RFC 7986), o `null`. Con `occurrence_id` vacío, el
    /// evento; con el de una vez, esa vez —la excepción, si la tiene—. `null`
    /// si no está. Nunca el iCalendar crudo ni la dirección en el servidor. Uno
    /// que no entra en 1 MiB llega recortado, con `truncated: true`.
    ///
    /// Pide `store.calendar`.
    async fn get_event(
        &self,
        #[zbus(header)] header: Header<'_>,
        event_id: String,
        occurrence_id: String,
    ) -> zbus::fdo::Result<String> {
        let id = GlobalId::parse(&event_id).map_err(invalid)?;
        let occurrence = calendar_read::parse_occurrence_id(&occurrence_id).map_err(invalid)?;
        let account = self
            .manager
            .area_account(CALENDAR_AREA, &id.account_id)
            .await
            .map_err(to_fdo)?;
        self.authorize(&header, CALENDAR_RESOURCE, &account.display_name)
            .await?;
        self.activate_after_read(CALENDAR_AREA, &id.account_id, &account)
            .await;
        // Para marcar cuál asistente soy yo y mi estado en el detalle.
        let my_address = self.calendar_address(&id.account_id).await;
        let account_id = id.account_id.clone();
        let event = self
            .manager
            .read_in_parts(&id.account_id, move |pool| {
                calendar_read::get_event(
                    pool,
                    &account_id,
                    id.id,
                    occurrence,
                    &my_address,
                    &ExpansionLimits::DEFAULT,
                )
            })
            .await
            .map_err(read_error)?;
        contacts_read::to_capped_json(&event, calendar_read::MAX_EVENT_BYTES).map_err(read_error)
    }

    /// Las tareas (`VTODO`) de todas las cuentas con calendario, de los
    /// calendarios de `calendar_ids` (vacío: todas), por vencimiento —las que
    /// no tienen, al final—, y sin las hechas salvo con `include_completed`.
    /// `{items: [{task_id, calendar_id, title, due, all_day, status, priority,
    /// completed, done, color}], next_cursor}`, con el cursor y los topes de
    /// `ListOccurrences`.
    ///
    /// Pide `store.calendar`.
    async fn list_tasks(
        &self,
        #[zbus(header)] header: Header<'_>,
        calendar_ids: Vec<String>,
        include_completed: bool,
        cursor: String,
        limit: u32,
    ) -> zbus::fdo::Result<String> {
        let calendars = calendar_read::parse_calendar_ids(&calendar_ids).map_err(invalid)?;
        let after = ListCursor::decode(&cursor).map_err(invalid)?;
        let limit = contacts_read::page_limit(limit);
        let accounts = self.authorize_calendar_accounts(&header).await?;
        let mut rows = Vec::new();
        for account_id in accounts {
            let Some(filter) = filter_for(&calendars, &account_id) else {
                continue;
            };
            let (id, after) = (account_id.clone(), after.clone());
            match self
                .manager
                .read(&account_id, move |c| {
                    calendar_read::account_tasks(
                        c,
                        &id,
                        filter.as_deref(),
                        include_completed,
                        after.as_ref(),
                        limit,
                    )
                })
                .await
            {
                Ok(found) => rows.extend(found.rows),
                Err(StoreError::Missing) => {}
                Err(e) => return Err(read_error(e)),
            }
        }
        let (items, next_cursor) = paginate(rows, limit);
        contacts_read::to_capped_json(
            &contacts_read::Page { items, next_cursor },
            contacts_read::MAX_PAGE_REPLY_BYTES,
        )
        .map_err(read_error)
    }

    /// Las casillas de una cuenta.
    ///
    /// Pide `store.email`.
    async fn list_mailboxes(
        &self,
        #[zbus(header)] header: Header<'_>,
        account_id: String,
    ) -> zbus::fdo::Result<String> {
        self.authorize_email(&header, &account_id).await?;
        let boxes = self
            .manager
            .read_store(&account_id, |s| s.list_mailboxes())
            .await
            .map_err(read_error)?;
        email_read::to_capped_json(&boxes, email_read::MAX_MAILBOXES_BYTES).map_err(read_error)
    }

    /// Una página de mensajes de una casilla.
    ///
    /// `mailbox_id` 0 significa "todas las casillas". `after` es el cursor
    /// devuelto por la página anterior.
    ///
    /// Pide `store.email`.
    async fn list_messages(
        &self,
        #[zbus(header)] header: Header<'_>,
        account_id: String,
        mailbox_id: i64,
        cursor: String,
        limit: u32,
    ) -> zbus::fdo::Result<String> {
        let after = EmailCursor::decode(&cursor)
            .map_err(|e| zbus::fdo::Error::InvalidArgs(e.0))?
            .map(Some)
            .unwrap_or(None);
        let limit = email_read::page_limit(limit);
        // Validate arguments before permission check
        self.authorize_email(&header, &account_id).await?;
        let page = self
            .manager
            .read_store(&account_id, move |s| {
                s.list_messages(mailbox_id, after.as_ref(), limit)
            })
            .await
            .map_err(read_error)?;
        email_read::to_capped_json(&page, email_read::MAX_PAGE_REPLY_BYTES).map_err(read_error)
    }

    /// Busca mensajes en una casilla.
    ///
    /// Pide `store.email`.
    async fn search_messages(
        &self,
        #[zbus(header)] header: Header<'_>,
        account_id: String,
        query: String,
        mailbox_id: i64,
        cursor: String,
        limit: u32,
    ) -> zbus::fdo::Result<String> {
        let fts = email_read::fts_query_str(&query).ok_or_else(|| {
            zbus::fdo::Error::InvalidArgs("consulta vacía, muy larga o con muchas palabras".into())
        })?;
        let after = EmailCursor::decode(&cursor)
            .map_err(|e| zbus::fdo::Error::InvalidArgs(e.0))?
            .map(Some)
            .unwrap_or(None);
        let limit = email_read::page_limit(limit);
        self.authorize_email(&header, &account_id).await?;
        let page = self
            .manager
            .read_store(&account_id, move |s| {
                s.search_messages(&fts, mailbox_id, after.as_ref(), limit)
            })
            .await
            .map_err(read_error)?;
        email_read::to_capped_json(&page, email_read::MAX_PAGE_REPLY_BYTES).map_err(read_error)
    }

    /// Un mensaje entero.
    ///
    /// Pide `store.email`.
    async fn get_message(
        &self,
        #[zbus(header)] header: Header<'_>,
        account_id: String,
        message_id: i64,
    ) -> zbus::fdo::Result<String> {
        self.authorize_email(&header, &account_id).await?;
        let mut msg = self
            .manager
            .read_store(&account_id, move |s| s.get_message(message_id))
            .await
            .map_err(read_error)?;

        // Truncate large text_body and html_body fields to prevent oversized responses
        if let Some(ref mut body) = msg.as_mut() {
            const MAX_BODY_SIZE: usize = 256 * 1024; // 256 KB

            for field in [&mut body.text_body, &mut body.html_body]
                .into_iter()
                .flatten()
            {
                if truncate_at_char(field, MAX_BODY_SIZE) {
                    body.truncated = true;
                }
            }
        }

        email_read::to_capped_json(&msg, email_read::MAX_MESSAGE_BYTES).map_err(read_error)
    }

    /// Los adjuntos de un mensaje.
    ///
    /// Pide `store.email`.
    async fn list_attachments(
        &self,
        #[zbus(header)] header: Header<'_>,
        account_id: String,
        message_id: i64,
    ) -> zbus::fdo::Result<String> {
        self.authorize_email(&header, &account_id).await?;
        let attachments = self
            .manager
            .read_store(&account_id, move |s| s.list_attachments(message_id))
            .await
            .map_err(read_error)?;
        email_read::to_capped_json(&attachments, email_read::MAX_PAGE_REPLY_BYTES)
            .map_err(read_error)
    }

    /// El historial de correo con una dirección: los últimos `n` mensajes que se
    /// intercambiaron con `address` —los que mandó y los que recibió—, de todas
    /// las casillas de la cuenta, más nuevos primero. Lo pide la libreta de
    /// direcciones para la ficha de un contacto.
    ///
    /// Devuelve metadatos acotados (fecha, asunto, remitente y UID), **nunca el
    /// cuerpo**. `address` se compara entera, no como subcadena: el historial con
    /// una persona no incluye el de otra de un dominio parecido.
    ///
    /// Pide **`store.email.interactions`**, no `store.email`: es un permiso más
    /// angosto, y la libreta no llega a leer todo el correo guardado. Y **no
    /// enciende** el correo de la cuenta —lee lo que ya haya—: sin correo
    /// sincronizado contesta una lista vacía, nunca dispara la sincronización
    /// completa. Un permiso angosto no es una puerta para bajar todo el correo.
    async fn messages_with(
        &self,
        #[zbus(header)] header: Header<'_>,
        account_id: String,
        address: String,
        n: u32,
    ) -> zbus::fdo::Result<String> {
        let limit = email_read::page_limit(n);
        self.authorize_email_interactions(&header, &account_id)
            .await?;
        let items = self
            .manager
            .read_store(&account_id, move |s| s.messages_with(&address, limit))
            .await
            .map_err(read_error)?;
        email_read::to_capped_json(&items, email_read::MAX_PAGE_REPLY_BYTES).map_err(read_error)
    }

    /// Crea o edita un evento o una tarea de un calendario, **encolándolo** hacia
    /// el servidor (no espera a la red): escribe el crudo optimista, lo marca y
    /// suma la op (ver `store/queue.rs`). La señal `Changed` del área sale sola.
    ///
    /// - `calendar_id`: el número del calendario (el de su `id` global de
    ///   `ListCalendars`), dentro de `account_id`.
    /// - `if_match` vacío: **crear**. El `payload` no lleva `id`; se genera un
    ///   `UID` y un `href` nuevos, y la op va sin precondición de ETag
    ///   (`Precondition::Create`).
    /// - `if_match` con un ETag: **editar** el evento cuyo `id` (número local) va
    ///   en el `payload`, con ese ETag de precondición. La edición es
    ///   conservadora: se parte del crudo guardado y se toca sólo lo que el
    ///   parche nombra (decisión 3).
    /// - `payload`: un objeto JSON. Cada campo ausente **no se toca**, `null` lo
    ///   **saca**, y un valor lo **fija**: `summary`, `description`, `location`
    ///   de texto; `start`, `end` como `{"value": "...", "params": ["..."]}`;
    ///   `categories` como una lista de textos (vacía o `null` las saca). Al
    ///   editar, `id` identifica el evento.
    ///
    /// Devuelve `{"event_id": "<cuenta>/<id>"}`. **No devuelve el `href`**: la
    /// dirección del recurso en el servidor no sale del almacén (igual que
    /// `GetEvent`), y el `event_id` ya alcanza para volver a leerlo. Un `payload`
    /// mal formado —una fecha que no es iCalendar, un parámetro que inyectaría una
    /// línea— da `InvalidArgs` sin tocar nada, nunca un pánico.
    ///
    /// Autoriza con `store.calendar` **antes** de actuar, y respeta el límite por
    /// llamante.
    async fn put_event(
        &self,
        #[zbus(header)] header: Header<'_>,
        account_id: String,
        calendar_id: String,
        payload: String,
        if_match: String,
    ) -> zbus::fdo::Result<String> {
        self.put_calendar_object(
            &header,
            CalendarObjectKind::Event,
            account_id,
            calendar_id,
            payload,
            if_match,
        )
        .await
    }

    /// Borra un evento o una tarea, **encolando** el borrado hacia el servidor:
    /// marca la fila guardada —se queda hasta confirmar— y suma la op. La señal
    /// `Changed` del área sale sola.
    ///
    /// `event_id` es el número local del objeto. `if_match` vacío borra sin
    /// precondición; con un ETag, sólo si el recurso no cambió desde él.
    ///
    /// Autoriza con `store.calendar` antes de actuar, y respeta el límite por
    /// llamante. Devuelve `{}`.
    async fn delete_event(
        &self,
        #[zbus(header)] header: Header<'_>,
        account_id: String,
        event_id: String,
        if_match: String,
    ) -> zbus::fdo::Result<String> {
        self.delete_calendar_object(
            &header,
            account_id,
            event_id,
            if_match,
            "el evento no existe",
        )
        .await
    }

    /// Crea o edita una tarea (`VTODO`) de un calendario, **encolándola** hacia
    /// el servidor. Espejo de [`Self::put_event`] para una tarea: las tareas
    /// viven en la misma colección de calendario, así que el `calendar_id`, el
    /// `if_match` (vacío crea, con ETag edita el objeto cuyo `id` va en el
    /// `payload`) y el encolado son los mismos. La UI de tareas de `vasak-calendar`
    /// consume este método.
    ///
    /// `payload`: un objeto JSON. Cada campo ausente **no se toca**, `null` lo
    /// **saca**, un valor lo **fija**: `summary`, `description` de texto; `due`
    /// como `{"value": "...", "params": ["..."]}` (el vencimiento); `status` uno
    /// de `NEEDS-ACTION`/`COMPLETED`/`IN-PROCESS`/`CANCELLED`; `percent_complete`
    /// un entero de 0 a 100; `priority` un entero de 0 a 9. Al editar, `id`
    /// identifica la tarea. Devuelve `{"task_id": "<cuenta>/<id>"}`, sin el
    /// `href` (igual que `PutEvent`). Un `payload` mal formado —una fecha que no
    /// es iCalendar, un estado desconocido, un número fuera de rango— da
    /// `InvalidArgs` sin tocar nada, nunca un pánico.
    ///
    /// Autoriza con `store.calendar` **antes** de actuar, y respeta el límite por
    /// llamante.
    async fn put_task(
        &self,
        #[zbus(header)] header: Header<'_>,
        account_id: String,
        calendar_id: String,
        payload: String,
        if_match: String,
    ) -> zbus::fdo::Result<String> {
        self.put_calendar_object(
            &header,
            CalendarObjectKind::Task,
            account_id,
            calendar_id,
            payload,
            if_match,
        )
        .await
    }

    /// Fija el color de un calendario, **encolándolo** hacia el servidor con
    /// `PROPPATCH` (`calendar-color`). Actualiza el color local en el acto —la
    /// ventana lo refleja sin esperar la red— y la señal `Changed` del área sale
    /// sola; el empuje lo lleva al servidor en la próxima vuelta. Es
    /// last-write-wins: no exige precondición de ETag (una colección no tiene un
    /// ETag por recurso) y, si choca con un cambio del servidor, una bajada
    /// posterior trae el color real y reconcilia —un color no es dato que se pierda—.
    ///
    /// `color` es `#RRGGBB` o `#RRGGBBAA`; cualquier otra cosa da `InvalidArgs` sin
    /// tocar nada —no hay forma de que un valor libre llegue al servidor—.
    /// `calendar_id` es el número local del calendario. Devuelve `{}`.
    ///
    /// Autoriza con `store.calendar` **antes** de actuar, y respeta el límite por
    /// llamante.
    async fn set_calendar_color(
        &self,
        #[zbus(header)] header: Header<'_>,
        account_id: String,
        calendar_id: String,
        color: String,
    ) -> zbus::fdo::Result<String> {
        let calendar_id = contacts_read::parse_id(&calendar_id).map_err(invalid)?;
        // Se valida **antes** de autorizar o tocar la base: un color que no es un
        // hexadecimal no llega nunca al servidor ni a la columna local.
        if !is_calendar_color(&color) {
            return Err(invalid(InvalidArgument("el color es #RRGGBB o #RRGGBBAA")));
        }
        let account = self
            .manager
            .area_account(CALENDAR_AREA, &account_id)
            .await
            .map_err(to_fdo)?;
        self.authorize(&header, CALENDAR_RESOURCE, &account.display_name)
            .await?;
        self.caller_limit(&header, &account_id)?;
        self.activate_after_read(CALENDAR_AREA, &account_id, &account)
            .await;
        self.manager
            .with_store(&account_id, move |store| {
                store.enqueue_set_color(calendar_id, &color)
            })
            .await
            .map_err(read_error)?;
        self.ask_for_sync(CALENDAR_AREA, &account_id);
        Ok("{}".to_string())
    }

    /// Borra una tarea, **encolando** el borrado hacia el servidor. Un `VTODO` se
    /// identifica y se borra como cualquier objeto de calendario —`event_target`
    /// no filtra por componente—, así que comparte la lógica de
    /// [`Self::delete_event`]; el método propio existe para la claridad del
    /// contrato (la UI de tareas borra por acá). `task_id` es el número local;
    /// `if_match` vacío borra sin precondición, con un ETag sólo si no cambió.
    /// Devuelve `{}`.
    async fn delete_task(
        &self,
        #[zbus(header)] header: Header<'_>,
        account_id: String,
        task_id: String,
        if_match: String,
    ) -> zbus::fdo::Result<String> {
        self.delete_calendar_object(&header, account_id, task_id, if_match, "la tarea no existe")
            .await
    }

    /// Crea o edita un contacto de una libreta, **encolándolo** hacia el
    /// servidor. Como [`Self::put_event`], pero con vCard: `if_match` vacío crea
    /// (sin `id` en el `payload`), con ETag edita el contacto cuyo `id` va en el
    /// `payload`.
    ///
    /// `payload`: un objeto JSON. Los campos de texto `full_name`,
    /// `organization`, `note` (ausente no toca, `null` saca, un texto fija); las
    /// listas `emails`, `phones`, `addresses` y `related` (ausente no toca,
    /// `null` las saca todas, una lista fija el conjunto entero). Cada correo o
    /// teléfono es `{"value": "...", "label": "..."}` —la etiqueta («casa»,
    /// «trabajo») va en `label` o, si no, en `type`, y es opcional—; cada
    /// relación, `{"label": "...", "value": "..."}`; cada dirección,
    /// `{"label": "...", "po_box": "...", "extended": "...", "street": "...",
    /// "city": "...", "region": "...", "postal_code": "...", "country": "..."}`,
    /// con todos los componentes opcionales. Al editar, `id` identifica el
    /// contacto. Devuelve `{"contact_id": <id>}`, sin el `href` (la dirección en
    /// el servidor no sale del almacén; el `contact_id` ya alcanza).
    ///
    /// Un valor o una etiqueta que inyectaría una línea o un parámetro se escapa
    /// o se sanea al serializar; un `payload` mal formado da `InvalidArgs` con un
    /// texto fijo, sin tocar nada y sin pánico.
    ///
    /// Autoriza con `store.contacts` antes de actuar, y respeta el límite por
    /// llamante.
    async fn put_contact(
        &self,
        #[zbus(header)] header: Header<'_>,
        account_id: String,
        address_book_id: String,
        payload: String,
        if_match: String,
    ) -> zbus::fdo::Result<String> {
        let address_book_id = contacts_read::parse_id(&address_book_id).map_err(invalid)?;
        let account = self
            .manager
            .area_account(CONTACTS_AREA, &account_id)
            .await
            .map_err(to_fdo)?;
        self.authorize(&header, CONTACTS_RESOURCE, &account.display_name)
            .await?;
        self.caller_limit(&header, &account_id)?;
        self.activate_after_read(CONTACTS_AREA, &account_id, &account)
            .await;
        let uid = if if_match.is_empty() {
            Some(new_uid()?)
        } else {
            None
        };
        // El `href` sólo se usa para resolver el `id` nuevo; no sale por el bus.
        let (id, _href) = self
            .manager
            .with_store(&account_id, move |store| {
                put_contact_in_store(store, address_book_id, &payload, &if_match, uid)
            })
            .await
            .map_err(read_error)?;
        self.ask_for_sync(CONTACTS_AREA, &account_id);
        serde_json::to_string(&serde_json::json!({ "contact_id": id }))
            .map_err(|e| zbus::fdo::Error::Failed(format!("no se pudo serializar: {e}")))
    }

    /// Borra un contacto, **encolando** el borrado hacia el servidor. Como
    /// [`Self::delete_event`], pero con `store.contacts` y una libreta. Devuelve
    /// `{}`.
    async fn delete_contact(
        &self,
        #[zbus(header)] header: Header<'_>,
        account_id: String,
        contact_id: String,
        if_match: String,
    ) -> zbus::fdo::Result<String> {
        let contact_id = contacts_read::parse_id(&contact_id).map_err(invalid)?;
        let account = self
            .manager
            .area_account(CONTACTS_AREA, &account_id)
            .await
            .map_err(to_fdo)?;
        self.authorize(&header, CONTACTS_RESOURCE, &account.display_name)
            .await?;
        self.caller_limit(&header, &account_id)?;
        self.activate_after_read(CONTACTS_AREA, &account_id, &account)
            .await;
        let base_etag = (!if_match.is_empty()).then_some(if_match);
        self.manager
            .with_store(&account_id, move |store| {
                let (book, href, _raw) = store
                    .contact_target(contact_id)?
                    .ok_or_else(|| StoreError::InvalidArgument("el contacto no existe".into()))?;
                store.enqueue_delete(CONTACTS_AREA, &book.href, &href, base_etag.as_deref())
            })
            .await
            .map_err(read_error)?;
        self.ask_for_sync(CONTACTS_AREA, &account_id);
        Ok("{}".to_string())
    }

    /// Los objetos de un área (`calendar`, `contacts`) de una cuenta que están
    /// en conflicto: un cambio local chocó con el servidor y espera que la
    /// persona lo resuelva. `{items: [{id, op, summary, has_server_copy}]}`, con
    /// `id` el número local del objeto (el de `GetEvent`/`GetContact`), `op`
    /// `put` o `delete`, y `has_server_copy` si ya se trajo la copia del servidor
    /// para comparar. Sólo los del área y la cuenta pedidas; nada si no hay.
    /// Nunca el `href` ni los crudos: para la comparación, `GetConflict`.
    ///
    /// `area` que no sea `calendar` o `contacts`: `InvalidArgs`, antes de
    /// preguntar nada. Autoriza con el permiso de **lectura** del área
    /// (`store.calendar` / `store.contacts`) antes de actuar, y respeta el límite
    /// por llamante.
    async fn list_conflicts(
        &self,
        #[zbus(header)] header: Header<'_>,
        account_id: String,
        area: String,
    ) -> zbus::fdo::Result<String> {
        let (area_static, resource) = conflict_area(&area)?;
        let account = self
            .manager
            .area_account(area_static, &account_id)
            .await
            .map_err(to_fdo)?;
        self.authorize(&header, resource, &account.display_name)
            .await?;
        self.caller_limit(&header, &account_id)?;
        self.activate_after_read(area_static, &account_id, &account)
            .await;
        let items = self
            .manager
            .read(&account_id, move |c| {
                conflict_read::list_conflicts(c, area_static)
            })
            .await
            .map_err(read_error)?;
        contacts_read::to_capped_json(
            &serde_json::json!({ "items": items }),
            contacts_read::MAX_PAGE_REPLY_BYTES,
        )
        .map_err(read_error)
    }

    /// La comparación «la mía / la del servidor» de un objeto en conflicto, por
    /// su número local: `{id, op, local, server, server_etag, server_unavailable}`.
    /// `local` es el crudo local sin confirmar (ausente si el cambio local es un
    /// borrado); `server` y `server_etag`, la copia del servidor que trajo A3.
    /// Si esa copia todavía no entró, `server` es `null` y `server_unavailable`
    /// es `true` —«copia del servidor no disponible»— en vez de fallar. `null`
    /// si ese id no está en conflicto en esa área.
    ///
    /// `area` que no sea `calendar` o `contacts`, o un `id` que no sea un número
    /// local válido: `InvalidArgs`, antes de preguntar nada. Expone datos
    /// privados —el crudo local y el del servidor—, así que autoriza con el
    /// permiso de **lectura** del área antes de actuar, y respeta el límite por
    /// llamante.
    async fn get_conflict(
        &self,
        #[zbus(header)] header: Header<'_>,
        account_id: String,
        area: String,
        id: String,
    ) -> zbus::fdo::Result<String> {
        let (area_static, resource) = conflict_area(&area)?;
        let id = contacts_read::parse_id(&id).map_err(invalid)?;
        let account = self
            .manager
            .area_account(area_static, &account_id)
            .await
            .map_err(to_fdo)?;
        self.authorize(&header, resource, &account.display_name)
            .await?;
        self.caller_limit(&header, &account_id)?;
        self.activate_after_read(area_static, &account_id, &account)
            .await;
        let conflict = self
            .manager
            .read(&account_id, move |c| {
                conflict_read::get_conflict(c, area_static, id)
            })
            .await
            .map_err(read_error)?;
        contacts_read::to_capped_json(&conflict, contacts_read::MAX_CONTACT_BYTES)
            .map_err(read_error)
    }

    /// Aplica la decisión de la persona sobre un objeto en conflicto: `keep_local`
    /// —la versión local gana y se vuelve a subir, pisando el servidor— o
    /// `take_server` —el servidor gana, su copia se adopta en la base y el cambio
    /// local se descarta—. Devuelve `{}`.
    ///
    /// `id` es el número local del objeto (el de `GetConflict`). El orden es
    /// estricto: se validan `area`, `id` y `choice` **antes de preguntar nada**;
    /// después se autoriza y se aplica el límite por llamante; recién entonces se
    /// actúa. Un `area` que no sea `calendar` o `contacts`, un `id` que no sea un
    /// número local válido, o un `choice` que no sea `keep_local` ni `take_server`
    /// dan `InvalidArgs` sin tocar disco.
    ///
    /// Muta el almacén y, con `keep_local`, re-dispara la escritura remota, así
    /// que autoriza con el permiso de **lectura** del área (`store.calendar` /
    /// `store.contacts`) antes de actuar: desde M2 ese permiso significa «ver y
    /// cambiar». `keep_local` sin la copia del servidor todavía traída, o
    /// `take_server` sin ella, da `InvalidArgs` sin escribir nada —no se pisa el
    /// servidor a ciegas ni se descarta el cambio local sin la copia—. Si el
    /// objeto ya no está en conflicto (otra resolución o una edición nueva), da un
    /// error benigno sin romper nada.
    async fn resolve_conflict(
        &self,
        #[zbus(header)] header: Header<'_>,
        account_id: String,
        area: String,
        id: String,
        choice: String,
    ) -> zbus::fdo::Result<String> {
        let (area_static, resource) = conflict_area(&area)?;
        let id = contacts_read::parse_id(&id).map_err(invalid)?;
        let choice = ConflictChoice::from_str(&choice).ok_or_else(|| {
            zbus::fdo::Error::InvalidArgs(
                "la decisión de un conflicto es «keep_local» o «take_server»".into(),
            )
        })?;
        let account = self
            .manager
            .area_account(area_static, &account_id)
            .await
            .map_err(to_fdo)?;
        self.authorize(&header, resource, &account.display_name)
            .await?;
        self.caller_limit(&header, &account_id)?;
        self.manager
            .with_store(&account_id, move |store| {
                store.resolve_conflict(area_static, id, choice)
            })
            .await
            .map_err(read_error)?;
        // Con `keep_local`, la op volvió a `ready`: el empuje tiene que re-hacer la
        // escritura re-basada. Con `take_server` no hay nada que empujar, pero
        // pedir una vuelta no cuesta y deja la cuenta al día.
        self.ask_for_sync(area_static, &account_id);
        Ok("{}".to_string())
    }

    /// Señal `StatusChanged` — cambió el estado de alguna base.
    ///
    /// Sin detalle: quien la recibe vuelve a leer `GetStatus`.
    #[zbus(signal)]
    async fn status_changed(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;

    /// Señal `Changed` — un lote cambió lo guardado de un área (`contacts`,
    /// `calendar`) de una cuenta. Una por lote que cambió algo; ninguna por un
    /// lote que no. Correr la ventana del calendario, una vez por día, también
    /// sale, si cambió lo que se ve.
    #[zbus(signal)]
    async fn changed(
        emitter: &SignalEmitter<'_>,
        area: &str,
        account_id: &str,
        generation: u64,
    ) -> zbus::Result<()>;
}

impl<K: KeySource> StoreApi<K> {
    /// Crea o edita un objeto de calendario —un evento o una tarea— encolándolo:
    /// es el cuerpo común de `PutEvent` y `PutTask`. **El orden es la invariante
    /// de seguridad** (y no cambia al unificar): se valida el `calendar_id` y se
    /// resuelve la cuenta **antes** de autorizar; se autoriza **antes** del límite
    /// por llamante, de abrir la base y de encolar. Lo único que cambia entre tipo
    /// y tipo —qué `put_*_in_store` serializa y con qué clave responde— lo decide
    /// [`CalendarObjectKind`]. Devuelve `{"<clave>_id": "<cuenta>/<id>"}`, sin el
    /// `href` (la dirección en el servidor no es pública).
    /// La dirección (correo) de una cuenta de calendario, para ubicar «yo» entre
    /// los asistentes de un evento —al leer el detalle y al contestar una
    /// invitación—. Es el `username` de la configuración de la capacidad, la misma
    /// identidad bajo la que la cuenta figura en el servidor.
    ///
    /// **Mejor esfuerzo:** si el servicio de cuentas no responde o la cuenta no
    /// guarda una dirección, devuelve vacío. Una dirección vacía no coincide con
    /// ningún `ATTENDEE` (ver `ical::same_calendar_address`), así que el detalle sale
    /// sin marcar asistente y contestar es un no-op; nunca falla la lectura ni la
    /// escritura por esto.
    async fn calendar_address(&self, account_id: &str) -> String {
        let Ok(broker) = broker::Broker::connect().await else {
            return String::new();
        };
        let Ok(data) = broker.account_data(account_id, CALENDAR_AREA).await else {
            return String::new();
        };
        let config = data.get("config").cloned().unwrap_or(data);
        config
            .get("username")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .trim()
            .to_string()
    }

    async fn put_calendar_object(
        &self,
        header: &Header<'_>,
        kind: CalendarObjectKind,
        account_id: String,
        calendar_id: String,
        payload: String,
        if_match: String,
    ) -> zbus::fdo::Result<String> {
        let calendar_id = contacts_read::parse_id(&calendar_id).map_err(invalid)?;
        let account = self
            .manager
            .area_account(CALENDAR_AREA, &account_id)
            .await
            .map_err(to_fdo)?;
        self.authorize(header, CALENDAR_RESOURCE, &account.display_name)
            .await?;
        self.caller_limit(header, &account_id)?;
        self.activate_after_read(CALENDAR_AREA, &account_id, &account)
            .await;
        let uid = if if_match.is_empty() {
            Some(new_uid()?)
        } else {
            None
        };
        // Mi dirección, para ubicar mi `ATTENDEE` si el payload contesta una
        // invitación (`partstat`). Sólo un evento la usa; una tarea no tiene
        // asistentes. Mejor esfuerzo: si no se resuelve, contestar es un no-op.
        let my_address = match kind {
            CalendarObjectKind::Event => self.calendar_address(&account_id).await,
            CalendarObjectKind::Task => String::new(),
        };
        // El `href` que devuelve el encolado resuelve el `id` nuevo, pero no sale
        // por el bus: la dirección en el servidor no es pública.
        let (id, _href) = self
            .manager
            .with_store(&account_id, move |store| {
                kind.put_in_store(store, calendar_id, &payload, &if_match, uid, &my_address)
            })
            .await
            .map_err(read_error)?;
        self.ask_for_sync(CALENDAR_AREA, &account_id);
        let global = GlobalId {
            account_id: account_id.clone(),
            id,
        }
        .encode();
        let mut reply = serde_json::Map::new();
        reply.insert(
            kind.reply_key().to_string(),
            serde_json::Value::String(global),
        );
        serde_json::to_string(&serde_json::Value::Object(reply))
            .map_err(|e| zbus::fdo::Error::Failed(format!("no se pudo serializar: {e}")))
    }

    /// Borra un objeto de calendario —un evento o una tarea— encolando el
    /// borrado: autoriza antes de actuar, respeta el límite por llamante y marca
    /// la fila guardada. Es lo común entre `DeleteEvent` y `DeleteTask`: un
    /// `VTODO` se identifica y se borra como cualquier objeto (`event_target` no
    /// filtra por componente). `missing` es el texto del `InvalidArgs` cuando el
    /// objeto no existe, para que cada método hable de «el evento» o «la tarea».
    async fn delete_calendar_object(
        &self,
        header: &Header<'_>,
        account_id: String,
        object_id: String,
        if_match: String,
        missing: &'static str,
    ) -> zbus::fdo::Result<String> {
        let object_id = contacts_read::parse_id(&object_id).map_err(invalid)?;
        let account = self
            .manager
            .area_account(CALENDAR_AREA, &account_id)
            .await
            .map_err(to_fdo)?;
        self.authorize(header, CALENDAR_RESOURCE, &account.display_name)
            .await?;
        self.caller_limit(header, &account_id)?;
        self.activate_after_read(CALENDAR_AREA, &account_id, &account)
            .await;
        let base_etag = (!if_match.is_empty()).then_some(if_match);
        self.manager
            .with_store(&account_id, move |store| {
                let (calendar, href, _raw) = store
                    .event_target(object_id)?
                    .ok_or_else(|| StoreError::InvalidArgument(missing.into()))?;
                store.enqueue_delete(CALENDAR_AREA, &calendar.href, &href, base_etag.as_deref())
            })
            .await
            .map_err(read_error)?;
        self.ask_for_sync(CALENDAR_AREA, &account_id);
        Ok("{}".to_string())
    }

    /// Lo que pasa antes de un comando de control: la cuenta se conoce, y quien
    /// llama no pasó su límite.
    async fn admit_control(
        &self,
        header: &Header<'_>,
        account_id: &str,
        action: ControlAction,
    ) -> zbus::fdo::Result<()> {
        paths::validate_account_id(account_id).map_err(to_fdo)?;
        if !self.manager.is_known(account_id).await {
            return Err(to_fdo(StoreError::UnknownAccount(account_id.to_string())));
        }
        self.limit(header, account_id, action)
    }

    /// El límite por llamante de una escritura (`PutEvent`, `DeleteEvent`,
    /// `PutContact`, `DeleteContact`): [`access::WRITE_BURST`] por cuenta y
    /// llamante en la ventana, sin piso por cuenta —dos escrituras a objetos
    /// distintos no se serializan—. La cuenta ya se validó al autorizar
    /// (`area_account`); acá sólo acota el costo.
    fn caller_limit(&self, header: &Header<'_>, account_id: &str) -> zbus::fdo::Result<()> {
        self.limit(header, account_id, ControlAction::Write)
    }

    /// El límite por llamante de un comando, con el texto fijo de cada rechazo.
    fn limit(
        &self,
        header: &Header<'_>,
        account_id: &str,
        action: ControlAction,
    ) -> zbus::fdo::Result<()> {
        let sender = sender_of(header);
        match self
            .access
            .limits()
            .admit(sender.as_deref(), account_id, action)
        {
            Ok(()) => Ok(()),
            Err(Refusal::Caller) => Err(zbus::fdo::Error::LimitsExceeded(format!(
                "demasiados pedidos seguidos sobre esta cuenta: como mucho {} cada {} s",
                action.burst(),
                access::CONTROL_WINDOW.as_secs()
            ))),
            Err(Refusal::Account) => Err(zbus::fdo::Error::LimitsExceeded(format!(
                "esta cuenta recibió el mismo pedido hace menos de {} s",
                action.floor().as_secs()
            ))),
            Err(Refusal::Full) => Err(zbus::fdo::Error::LimitsExceeded(format!(
                "demasiados pedidos de control en el último minuto: como mucho {}",
                access::MAX_TRACKED_CALLS
            ))),
        }
    }

    /// El permiso `resource` de quien llama, o `AccessDenied`. `detail` va al
    /// diálogo: de qué cuenta —o cuentas— se trata.
    async fn authorize(
        &self,
        header: &Header<'_>,
        resource: &'static str,
        detail: &str,
    ) -> zbus::fdo::Result<()> {
        let sender = sender_of(header);
        let verdict = self.access.check(sender.as_deref(), resource, detail).await;
        match verdict {
            access::Verdict::Allowed => Ok(()),
            access::Verdict::Denied => Err(denied(resource)),
            access::Verdict::Failed(reason) => {
                tracing::info!("no se pudo preguntar por el permiso {resource}: {reason}");
                Err(denied(resource))
            }
        }
    }

    /// Después de que el permiso dijo que sí: el área se enciende si no lo
    /// estaba, y se le pide una vuelta.
    async fn activate_after_read(
        &self,
        area: &'static str,
        account_id: &str,
        account: &AreaAccount,
    ) {
        if account.active || !account.syncable {
            return;
        }
        match self
            .manager
            .activate_area(area, account_id, Consent::Granted)
            .await
        {
            Ok(true) => self.ask_for_sync(area, account_id),
            Ok(false) => {}
            Err(e) => tracing::warn!("no se pudo encender un área: {e}"),
        }
    }

    /// Lo que va antes de una lectura del calendario que junta todas las
    /// cuentas: las cuentas con calendario, `store.calendar` de quien llama
    /// —una sola pregunta, con sus nombres en el diálogo— y, recién entonces,
    /// el calendario de cada una encendido. Sin ninguna cuenta con calendario
    /// no se pregunta nada: no hay nada que leer ni que encender.
    async fn authorize_calendar_accounts(
        &self,
        header: &Header<'_>,
    ) -> zbus::fdo::Result<Vec<String>> {
        let accounts = self.manager.area_accounts(CALENDAR_AREA).await;
        if accounts.is_empty() {
            return Ok(Vec::new());
        }
        let names: Vec<&str> = accounts
            .iter()
            .map(|(_, account)| account.display_name.as_str())
            .collect();
        let detail = crate::ical::clipped(&names.join(", "), MAX_DIALOG_DETAIL);
        self.authorize(header, CALENDAR_RESOURCE, &detail).await?;
        for (account_id, account) in &accounts {
            self.activate_after_read(CALENDAR_AREA, account_id, account)
                .await;
        }
        Ok(accounts.into_iter().map(|(id, _)| id).collect())
    }

    /// Todo lo que va antes de leer contactos, en este orden: la cuenta existe
    /// y tiene contactos, quien llama tiene `store.contacts`, y —recién
    /// entonces— el área se enciende si no lo estaba.
    async fn authorize_contacts(
        &self,
        header: &Header<'_>,
        account_id: &str,
    ) -> zbus::fdo::Result<()> {
        let account = self
            .manager
            .area_account(CONTACTS_AREA, account_id)
            .await
            .map_err(to_fdo)?;
        self.authorize(header, CONTACTS_RESOURCE, &account.display_name)
            .await?;
        self.activate_after_read(CONTACTS_AREA, account_id, &account)
            .await;
        Ok(())
    }

    /// Todo lo que va antes de leer correo, en este orden: la cuenta existe
    /// y tiene correo, quien llama tiene `store.email`, y —recién
    /// entonces— el área se enciende si no lo estaba.
    async fn authorize_email(
        &self,
        header: &Header<'_>,
        account_id: &str,
    ) -> zbus::fdo::Result<()> {
        let account = self
            .manager
            .area_account(EMAIL_AREA, account_id)
            .await
            .map_err(to_fdo)?;
        self.authorize(header, EMAIL_RESOURCE, &account.display_name)
            .await?;
        self.activate_after_read(EMAIL_AREA, account_id, &account)
            .await;
        Ok(())
    }

    /// Lo que va antes de leer el **historial de correo** con una dirección: la
    /// cuenta existe y tiene correo, y quien llama tiene
    /// `store.email.interactions`.
    ///
    /// A diferencia de [`Self::authorize_email`], **no enciende** el área ni
    /// pide sincronizar (no hay `activate_after_read`): este permiso angosto
    /// deja ver lo que ya se bajó, no es una orden de bajar el correo entero. Si
    /// el correo nunca se sincronizó, la lectura devuelve una lista vacía.
    async fn authorize_email_interactions(
        &self,
        header: &Header<'_>,
        account_id: &str,
    ) -> zbus::fdo::Result<()> {
        let account = self
            .manager
            .area_account(EMAIL_AREA, account_id)
            .await
            .map_err(to_fdo)?;
        self.authorize(header, EMAIL_INTERACTIONS_RESOURCE, &account.display_name)
            .await?;
        Ok(())
    }

    /// El permiso `store.email` de quien llama antes de un reset que **destruye
    /// las anclas de confianza S/MIME** de una cuenta: `ClearStore` y
    /// `SetStoreEnabled(false)` rehacen la base por-cuenta vacía, y con ella se
    /// pierde la tabla de anclas (`vasak-accounts#198`, sale de `vasak-mail#100`).
    ///
    /// Esas anclas gobiernan qué firma se cree «válida»; borrarlas no puede pedir
    /// menos que cambiarlas (`Add`/`RemoveSmimeTrustAnchor` y `SetTrustedAuthservId`
    /// ya piden `store.email`). Sin este gate cualquier proceso del bus de sesión
    /// las borraba pasando sólo `admit_control` (cuenta + límite). La dirección es
    /// fail-safe —perder anclas sólo **reduce** la confianza, nunca fabrica un
    /// `valid` falso—, pero es pérdida de configuración no recuperable por resync,
    /// así que se protege con el mismo permiso que leer el correo.
    ///
    /// **Una cuenta sin área de correo no tiene anclas que proteger** (sólo se
    /// agregan a cuentas con correo, ver [`Self::add_smime_trust_anchor`]): no se
    /// pide permiso, para no romper el reset de una cuenta de sólo contactos o
    /// calendario. La cuenta ya se validó en `admit_control`, así que un
    /// `area_account(EMAIL_AREA)` que falla es «conocida y sin correo», no un
    /// argumento inválido; cualquier otro error del almacén falla cerrado.
    ///
    /// Una cuenta que **pierde** el área de correo pero conserva su base (el
    /// usuario reconfigura y deja sólo contactos o calendario) puede guardar
    /// anclas inertes en disco. Para que un reset no las borre sin permiso,
    /// `clear`/`set_enabled` no se quedan con el área: bajo su cerradura miran la
    /// base abierta y, si confirman anclas, exigen `store.email` igual. El borde
    /// que queda —con **cualquier base no abierta** (llavero bloqueado, error al
    /// abrirla, colección cambiada), donde no se pueden confirmar anclas; el
    /// llavero bloqueado es un caso— se asume y se documenta en
    /// `StoreManager::reset_destroys_confirmed_anchors`: fail-safe, no explotable
    /// por quien llama.
    ///
    /// Fail-closed: se llama **después** de `admit_control` —igual que el permiso
    /// de área en `RequestSync`—, y un error del servicio de permisos cuenta como
    /// negado (ver [`Self::authorize`]). Se pide **sin encender el área** (no es
    /// una orden de bajar correo), por eso `authorize` directo.
    ///
    /// Devuelve si el permiso `store.email` se concedió (`true`) o si se salteó
    /// por no tener correo (`false`). Ese valor viaja a `clear`/`set_enabled`,
    /// que **revalidan bajo la cerradura del almacén**: la decisión «sin correo»
    /// se toma acá, afuera de esa cerradura, así que entre este chequeo y el
    /// borrado un `ListAccounts` podría sumarle correo a la cuenta; con `false`,
    /// el almacén rechaza el reset si la cuenta ya tiene correo
    /// (`StoreError::PermissionRequired` → `AccessDenied`).
    async fn authorize_store_reset(
        &self,
        header: &Header<'_>,
        account_id: &str,
    ) -> zbus::fdo::Result<bool> {
        match self.manager.area_account(EMAIL_AREA, account_id).await {
            Ok(account) => {
                self.authorize(header, EMAIL_RESOURCE, &account.display_name)
                    .await?;
                Ok(true)
            }
            // Conocida (ya pasó `admit_control`) y sin área de correo: no hay
            // anclas S/MIME que un reset pueda destruir. El almacén revalida.
            Err(StoreError::UnknownAccount(_) | StoreError::InvalidAccountId(_)) => Ok(false),
            // Cualquier otro error del almacén: no se pudo descartar que haya
            // anclas, así que falla cerrado.
            Err(other) => Err(to_fdo(other)),
        }
    }

    /// Le pide una vuelta ya a la sincronización de un área.
    fn ask_for_sync(&self, area: &str, account_id: &str) {
        let queue = match area {
            EMAIL_AREA => &self.email,
            CONTACTS_AREA => &self.contacts,
            CALENDAR_AREA => &self.calendar,
            _ => &None,
        };
        if let (Some(queue), Some(area)) = (queue, SYNCED_AREAS.iter().find(|a| **a == area)) {
            enqueue(queue, area, account_id);
        }
    }
}

/// Una página de `ListOccurrences`: como las de los contactos, y si algo de lo
/// que se expandió en el momento quedó afuera por un tope.
#[derive(Debug, Serialize)]
struct OccurrencePage {
    items: Vec<calendar_read::OccurrenceItem>,
    next_cursor: Option<String>,
    truncated: bool,
}

/// El filtro de calendarios de una cuenta: `Some(None)` si no hay filtro,
/// `Some(Some(números))` con los de esa cuenta, y `None` si el filtro nombra
/// calendarios y ninguno es de esa cuenta —no se lee—.
fn filter_for(calendars: &[GlobalId], account_id: &str) -> Option<Option<Vec<i64>>> {
    if calendars.is_empty() {
        return Some(None);
    }
    let mine: Vec<i64> = calendars
        .iter()
        .filter(|c| c.account_id == account_id)
        .map(|c| c.id)
        .collect();
    (!mine.is_empty()).then_some(Some(mine))
}

/// Junta las filas de todas las cuentas en una página: en orden, hasta
/// `limit` y hasta [`contacts_read::MAX_PAGE_BYTES`] de JSON **medido como se
/// manda**, con el cursor en la última que entró. Una fila que sola no entra
/// se saltea, y la lista sigue después de ella; el final es `next_cursor ==
/// null`.
fn paginate<T: Serialize>(
    mut rows: Vec<(ListCursor, T)>,
    limit: usize,
) -> (Vec<T>, Option<String>) {
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    let mut items = Vec::new();
    let mut last: Option<ListCursor> = None;
    let mut bytes = 0usize;
    let mut more = false;
    let total = rows.len();
    for (seen, (position, item)) in rows.into_iter().enumerate() {
        let size = serde_json::to_string(&item)
            .map_or(usize::MAX, |json| json.len())
            .saturating_add(1);
        if items.len() == limit
            || (!items.is_empty() && bytes.saturating_add(size) > contacts_read::MAX_PAGE_BYTES)
        {
            more = true;
            break;
        }
        if size > contacts_read::MAX_PAGE_BYTES {
            tracing::warn!("una fila no entra en una página ({size} bytes) y no se lista");
            last = Some(position);
            more = seen + 1 < total;
            continue;
        }
        bytes += size;
        last = Some(position);
        items.push(item);
    }
    (items, if more { last.map(|c| c.encode()) } else { None })
}

/// Corta un texto a lo sumo en `max` bytes **sin partir un carácter**:
/// `String::truncate` en el medio de una «ñ» hace caer el proceso, y el texto
/// lo escribió un desconocido. Devuelve si cortó.
pub fn truncate_at_char(text: &mut String, max: usize) -> bool {
    if text.len() <= max {
        return false;
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text.truncate(end);
    true
}

/// El nombre único de quien mandó el mensaje. Lo pone el bus; en una conexión
/// punto a punto, lo que diga el otro lado (las pruebas).
/// Los argumentos de una página de contactos, validados antes de preguntar
/// nada: la libreta (vacía es todas), el cursor y el tamaño.
fn page_args(
    address_book_id: &str,
    cursor: &str,
    limit: u32,
) -> zbus::fdo::Result<(Option<i64>, Option<Cursor>, usize)> {
    let book = match address_book_id {
        "" => None,
        id => Some(contacts_read::parse_id(id).map_err(invalid)?),
    };
    let after = Cursor::decode(cursor).map_err(invalid)?;
    Ok((book, after, contacts_read::page_limit(limit)))
}

fn sender_of(header: &Header<'_>) -> Option<String> {
    header.sender().map(|s| s.to_string())
}

fn denied(resource: &str) -> zbus::fdo::Error {
    let what = match resource {
        EMAIL_RESOURCE => "el correo guardado",
        CALENDAR_RESOURCE => "el calendario guardado",
        _ => "los contactos guardados",
    };
    zbus::fdo::Error::AccessDenied(format!("sin permiso para leer {what} ({resource})"))
}

fn invalid(error: InvalidArgument) -> zbus::fdo::Error {
    zbus::fdo::Error::InvalidArgs(error.to_string())
}

/// El área de un conflicto y el recurso de **lectura** con que se autoriza, o
/// `InvalidArgs` si el área no tiene cola de escritura (sólo `calendar` y
/// `contacts` la tienen; el correo no). Se valida **antes** de preguntar nada,
/// como el resto de los argumentos.
fn conflict_area(area: &str) -> zbus::fdo::Result<(&'static str, &'static str)> {
    match area {
        CALENDAR_AREA => Ok((CALENDAR_AREA, CALENDAR_RESOURCE)),
        CONTACTS_AREA => Ok((CONTACTS_AREA, CONTACTS_RESOURCE)),
        _ => Err(zbus::fdo::Error::InvalidArgs(
            "el área de un conflicto es «calendar» o «contacts»".into(),
        )),
    }
}

/// Un `SerializeError` de iCalendar como error del almacén: un argumento
/// inválido, con su texto fijo (una fecha mal formada, un parámetro que
/// inyectaría una línea). `read_error` lo pasa a `InvalidArgs`; nunca un pánico.
fn serialize_error(error: SerializeError) -> StoreError {
    StoreError::InvalidArgument(error.to_string())
}

/// El `href` de un hijo de una colección: su dirección más el nombre y la
/// extensión. Con una barra en el medio si la colección no termina en una.
fn child_href(collection: &str, name: &str, ext: &str) -> String {
    if collection.ends_with('/') {
        format!("{collection}{name}{ext}")
    } else {
        format!("{collection}/{name}{ext}")
    }
}

/// Un identificador nuevo para un recurso que se crea: 16 bytes del azar del
/// sistema, en hexadecimal. Es el `UID` del objeto y el nombre de su `href`.
fn new_uid() -> zbus::fdo::Result<String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes)
        .map_err(|e| zbus::fdo::Error::Failed(format!("no hay azar del sistema: {e}")))?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

/// El cuerpo de una escritura: un objeto JSON. Con un texto fijo si no es JSON o
/// no es un objeto —nada de lo que dijo el parser, que podría llevar parte del
/// cuerpo—.
fn json_object(payload: &str) -> Result<serde_json::Map<String, serde_json::Value>, StoreError> {
    match serde_json::from_str::<serde_json::Value>(payload) {
        Ok(serde_json::Value::Object(map)) => Ok(map),
        Ok(_) => Err(StoreError::InvalidArgument(
            "el cuerpo no es un objeto JSON".into(),
        )),
        Err(_) => Err(StoreError::InvalidArgument(
            "el cuerpo no es JSON válido".into(),
        )),
    }
}

/// Cómo cambia un campo de texto: ausente no se toca, `null` lo saca, un texto
/// lo fija. Cualquier otra forma es un argumento inválido.
fn text_change(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Result<Change<String>, StoreError> {
    match obj.get(key) {
        None => Ok(Change::Leave),
        Some(serde_json::Value::Null) => Ok(Change::Clear),
        Some(serde_json::Value::String(text)) => Ok(Change::Set(text.clone())),
        Some(_) => Err(StoreError::InvalidArgument(format!(
            "«{key}» es texto o null"
        ))),
    }
}

/// Cómo cambia una fecha: ausente no se toca, `null` la saca, un objeto
/// `{value, params}` la fija. El valor y los parámetros van tal cual a la
/// serialización, que es la que valida que sean una fecha de iCalendar de
/// verdad (ver [`serialize_error`]).
fn date_change(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Result<Change<DateSpec>, StoreError> {
    match obj.get(key) {
        None => Ok(Change::Leave),
        Some(serde_json::Value::Null) => Ok(Change::Clear),
        Some(serde_json::Value::Object(map)) => {
            let value = map
                .get("value")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| {
                    StoreError::InvalidArgument(format!("«{key}» necesita «value» de texto"))
                })?
                .to_string();
            let params = match map.get("params") {
                None | Some(serde_json::Value::Null) => Vec::new(),
                Some(serde_json::Value::Array(items)) => items
                    .iter()
                    .map(|param| {
                        param.as_str().map(str::to_string).ok_or_else(|| {
                            StoreError::InvalidArgument(format!("cada «param» de «{key}» es texto"))
                        })
                    })
                    .collect::<Result<_, _>>()?,
                Some(_) => {
                    return Err(StoreError::InvalidArgument(format!(
                        "«params» de «{key}» es una lista"
                    )))
                }
            };
            Ok(Change::Set(DateSpec { value, params }))
        }
        Some(_) => Err(StoreError::InvalidArgument(format!(
            "«{key}» es un objeto {{value, params}} o null"
        ))),
    }
}

/// Cómo cambian las relaciones de un contacto: ausente no se toca, `null` las
/// saca, una lista de `{label, value}` las fija enteras.
fn related_change(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Result<Change<Vec<Relation>>, StoreError> {
    match obj.get(key) {
        None => Ok(Change::Leave),
        Some(serde_json::Value::Null) => Ok(Change::Clear),
        Some(serde_json::Value::Array(items)) => {
            let relations = items
                .iter()
                .map(|item| {
                    let map = item.as_object().ok_or_else(|| {
                        StoreError::InvalidArgument(
                            "cada relación es un objeto {label, value}".into(),
                        )
                    })?;
                    let field = |name: &str| {
                        map.get(name)
                            .and_then(serde_json::Value::as_str)
                            .map(str::to_string)
                            .ok_or_else(|| {
                                StoreError::InvalidArgument(format!(
                                    "una relación necesita «{name}» de texto"
                                ))
                            })
                    };
                    Ok(Relation {
                        label: field("label")?,
                        value: field("value")?,
                    })
                })
                .collect::<Result<Vec<_>, StoreError>>()?;
            Ok(Change::Set(relations))
        }
        Some(_) => Err(StoreError::InvalidArgument(
            "«related» es una lista de {label, value} o null".into(),
        )),
    }
}

/// Cómo cambia una lista de datos con etiqueta —correos, teléfonos—: ausente no
/// se toca, `null` los saca todos, una lista los fija enteros. Cada elemento es
/// un objeto con `value` de texto (obligatorio) y la etiqueta en `label` o, si
/// no, en `type` (opcional; vacía si no viene). Cualquier otra forma es un
/// argumento inválido, con texto fijo que no lleva nada del cuerpo.
fn labeled_change(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Result<Change<Vec<LabeledValue>>, StoreError> {
    match obj.get(key) {
        None => Ok(Change::Leave),
        Some(serde_json::Value::Null) => Ok(Change::Clear),
        Some(serde_json::Value::Array(items)) => {
            let values = items
                .iter()
                .map(|item| {
                    let map = item.as_object().ok_or_else(|| {
                        StoreError::InvalidArgument(format!(
                            "cada elemento de «{key}» es un objeto {{label, value}}"
                        ))
                    })?;
                    let value = map
                        .get("value")
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_string)
                        .ok_or_else(|| {
                            StoreError::InvalidArgument(format!(
                                "cada elemento de «{key}» necesita «value» de texto"
                            ))
                        })?;
                    // La etiqueta va en «label» o, para una ventana que la llame
                    // «type», en «type». Es opcional: un correo sin etiqueta es
                    // válido y la lectura lo devuelve con la etiqueta vacía.
                    let label = map
                        .get("label")
                        .or_else(|| map.get("type"))
                        .map(|raw| {
                            raw.as_str().map(str::to_string).ok_or_else(|| {
                                StoreError::InvalidArgument(format!(
                                    "«label» de un elemento de «{key}» es texto"
                                ))
                            })
                        })
                        .transpose()?
                        .unwrap_or_default();
                    Ok(LabeledValue { label, value })
                })
                .collect::<Result<Vec<_>, StoreError>>()?;
            Ok(Change::Set(values))
        }
        Some(_) => Err(StoreError::InvalidArgument(format!(
            "«{key}» es una lista de {{label, value}} o null"
        ))),
    }
}

/// Cómo cambian las direcciones postales —`ADR`—: ausente no se toca, `null` las
/// saca todas, una lista las fija enteras. Cada elemento es un objeto con los
/// siete componentes (`po_box`, `extended`, `street`, `city`, `region`,
/// `postal_code`, `country`), todos de texto y opcionales (vacíos si no vienen), y
/// la etiqueta en `label` o, si no, en `type` (opcional). Cualquier otra forma es
/// un argumento inválido, con texto fijo que no lleva nada del cuerpo.
fn addresses_change(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Result<Change<Vec<PostalAddress>>, StoreError> {
    match obj.get(key) {
        None => Ok(Change::Leave),
        Some(serde_json::Value::Null) => Ok(Change::Clear),
        Some(serde_json::Value::Array(items)) => {
            let addresses = items
                .iter()
                .map(|item| {
                    let map = item.as_object().ok_or_else(|| {
                        StoreError::InvalidArgument(format!(
                            "cada elemento de «{key}» es un objeto con los componentes de la dirección"
                        ))
                    })?;
                    // Cada componente es texto opcional: ausente es vacío, pero un
                    // valor que no es texto es un argumento inválido.
                    let component = |name: &str| -> Result<String, StoreError> {
                        match map.get(name) {
                            None | Some(serde_json::Value::Null) => Ok(String::new()),
                            Some(serde_json::Value::String(text)) => Ok(text.clone()),
                            Some(_) => Err(StoreError::InvalidArgument(format!(
                                "«{name}» de una dirección de «{key}» es texto"
                            ))),
                        }
                    };
                    let label = match map.get("label").or_else(|| map.get("type")) {
                        None | Some(serde_json::Value::Null) => String::new(),
                        Some(serde_json::Value::String(text)) => text.clone(),
                        Some(_) => {
                            return Err(StoreError::InvalidArgument(format!(
                                "«label» de una dirección de «{key}» es texto"
                            )))
                        }
                    };
                    Ok(PostalAddress {
                        label,
                        po_box: component("po_box")?,
                        extended: component("extended")?,
                        street: component("street")?,
                        city: component("city")?,
                        region: component("region")?,
                        postal_code: component("postal_code")?,
                        country: component("country")?,
                    })
                })
                .collect::<Result<Vec<_>, StoreError>>()?;
            Ok(Change::Set(addresses))
        }
        Some(_) => Err(StoreError::InvalidArgument(format!(
            "«{key}» es una lista de direcciones o null"
        ))),
    }
}

/// El `id` del objeto que se edita, del cuerpo: un número local positivo.
fn require_edit_id(obj: &serde_json::Map<String, serde_json::Value>) -> Result<i64, StoreError> {
    let value = obj
        .get("id")
        .ok_or_else(|| StoreError::InvalidArgument("para editar, el cuerpo lleva «id»".into()))?;
    let id = match value {
        serde_json::Value::Number(number) => number.as_i64(),
        serde_json::Value::String(text) => text.parse::<i64>().ok(),
        _ => None,
    };
    id.filter(|id| *id > 0)
        .ok_or_else(|| StoreError::InvalidArgument("«id» no es un identificador válido".into()))
}

/// Al crear, el cuerpo **no** lleva `id`: así no hay duda entre crear y editar.
fn forbid_id_on_create(obj: &serde_json::Map<String, serde_json::Value>) -> Result<(), StoreError> {
    if obj.contains_key("id") {
        return Err(StoreError::InvalidArgument(
            "para crear no se manda «id»; para editar va if_match con el etag".into(),
        ));
    }
    Ok(())
}

/// El parche de un evento, del cuerpo JSON. `my_address` es la dirección de la
/// cuenta del evento —la resuelve [`StoreApi::calendar_address`], **no** viene del
/// payload—: ubica mi `ATTENDEE` al contestar una invitación (`partstat`).
fn event_patch_from(
    obj: &serde_json::Map<String, serde_json::Value>,
    my_address: &str,
) -> Result<EventPatch, StoreError> {
    Ok(EventPatch {
        summary: text_change(obj, "summary")?,
        description: text_change(obj, "description")?,
        location: text_change(obj, "location")?,
        start: date_change(obj, "start")?,
        end: date_change(obj, "end")?,
        categories: string_list_change(obj, "categories")?,
        partstat: partstat_change(obj, "partstat")?,
        my_address: my_address.to_string(),
        x_props: x_props_from(obj, "x_props")?,
    })
}

/// Las propiedades `X-` que el cliente pide escribir al crear un evento —VasakOS
/// marca con ellas sus bloques de objetivo—: ausente no agrega ninguna, un objeto
/// `{ "X-VASAK-GOAL": "..." }` las fija. El nombre y el valor se validan recién en
/// el serializer ([`EventPatch::validate`]): un nombre que no es `x-name` o un
/// valor con control se rechaza ahí, no se filtra en silencio. Cualquier otra
/// forma —una lista, un valor que no es texto— es un argumento inválido, con texto
/// fijo que no lleva nada del cuerpo.
fn x_props_from(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Result<Vec<(String, String)>, StoreError> {
    match obj.get(key) {
        None => Ok(Vec::new()),
        Some(serde_json::Value::Object(map)) => map
            .iter()
            .map(|(name, value)| {
                value
                    .as_str()
                    .map(|text| (name.clone(), text.to_string()))
                    .ok_or_else(|| {
                        StoreError::InvalidArgument(format!("cada valor de «{key}» es un texto"))
                    })
            })
            .collect(),
        Some(_) => Err(StoreError::InvalidArgument(format!(
            "«{key}» es un objeto de textos"
        ))),
    }
}

/// Cómo cambia una lista de textos —las `categories` de un evento—: ausente no se
/// toca, `null` las saca todas, una lista de textos las fija enteras. Una lista
/// vacía fija «sin categorías» (equivale a sacarlas). Cualquier otra forma —un
/// número, un objeto, un elemento que no es texto— es un argumento inválido, con
/// texto fijo que no lleva nada del cuerpo.
fn string_list_change(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Result<Change<Vec<String>>, StoreError> {
    match obj.get(key) {
        None => Ok(Change::Leave),
        Some(serde_json::Value::Null) => Ok(Change::Clear),
        Some(serde_json::Value::Array(items)) => {
            let values = items
                .iter()
                .map(|item| {
                    item.as_str().map(str::to_string).ok_or_else(|| {
                        StoreError::InvalidArgument(format!("cada elemento de «{key}» es un texto"))
                    })
                })
                .collect::<Result<Vec<_>, StoreError>>()?;
            Ok(Change::Set(values))
        }
        Some(_) => Err(StoreError::InvalidArgument(format!(
            "«{key}» es una lista de textos o null"
        ))),
    }
}

/// Cómo cambia mi respuesta a una invitación: ausente no se toca, un texto la fija
/// **sólo si es una de las tres respuestas** (`accepted`/`declined`/`tentative`,
/// ver [`Partstat`]). Cualquier otra cosa —otro texto, `null`, un número— es un
/// argumento inválido: no hay forma de que un valor libre termine en el parámetro
/// `PARTSTAT`. No hay `Clear`: una invitación se contesta, no se «desconsta».
fn partstat_change(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Result<Change<Partstat>, StoreError> {
    match obj.get(key) {
        None => Ok(Change::Leave),
        Some(serde_json::Value::String(text)) => {
            Partstat::parse(text).map(Change::Set).ok_or_else(|| {
                StoreError::InvalidArgument(format!(
                    "«{key}» es una respuesta de invitación: accepted, declined o tentative"
                ))
            })
        }
        Some(_) => Err(StoreError::InvalidArgument(format!(
            "«{key}» es accepted, declined o tentative"
        ))),
    }
}

/// Cómo cambia el estado de una tarea: ausente no se toca, `null` lo saca, un
/// texto lo fija **sólo si es uno de los estados conocidos** (ver
/// [`TodoStatus`]). Un texto que no lo es —o uno con una inyección— es un
/// argumento inválido: no hay forma de que un valor libre termine en la línea
/// `STATUS:`.
fn status_change(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Result<Change<TodoStatus>, StoreError> {
    match obj.get(key) {
        None => Ok(Change::Leave),
        Some(serde_json::Value::Null) => Ok(Change::Clear),
        Some(serde_json::Value::String(text)) => {
            TodoStatus::parse(text).map(Change::Set).ok_or_else(|| {
                StoreError::InvalidArgument(format!("«{key}» no es un estado de tarea"))
            })
        }
        Some(_) => Err(StoreError::InvalidArgument(format!(
            "«{key}» es texto o null"
        ))),
    }
}

/// Cómo cambia un entero acotado —el porcentaje (0..=100), la prioridad
/// (0..=9)—: ausente no se toca, `null` lo saca, un entero dentro de `0..=max`
/// lo fija. Un número fuera de rango, con decimales o negativo es un argumento
/// inválido. Un entero no puede inyectar una línea (va en decimal), y el dominio
/// se comprueba acá y, de nuevo, al serializar.
fn number_change(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    max: u8,
) -> Result<Change<u8>, StoreError> {
    match obj.get(key) {
        None => Ok(Change::Leave),
        Some(serde_json::Value::Null) => Ok(Change::Clear),
        Some(serde_json::Value::Number(number)) => number
            .as_i64()
            .filter(|value| *value >= 0 && *value <= i64::from(max))
            .map(|value| Change::Set(value as u8))
            .ok_or_else(|| {
                StoreError::InvalidArgument(format!("«{key}» es un entero de 0 a {max}"))
            }),
        Some(_) => Err(StoreError::InvalidArgument(format!(
            "«{key}» es un entero de 0 a {max} o null"
        ))),
    }
}

/// El parche de una tarea, del cuerpo JSON. Espejo de [`event_patch_from`], con
/// los campos de un `VTODO`.
fn task_patch_from(
    obj: &serde_json::Map<String, serde_json::Value>,
) -> Result<TaskPatch, StoreError> {
    Ok(TaskPatch {
        summary: text_change(obj, "summary")?,
        description: text_change(obj, "description")?,
        due: date_change(obj, "due")?,
        status: status_change(obj, "status")?,
        percent_complete: number_change(obj, "percent_complete", 100)?,
        priority: number_change(obj, "priority", 9)?,
    })
}

/// El parche de un contacto, del cuerpo JSON.
fn contact_patch_from(
    obj: &serde_json::Map<String, serde_json::Value>,
) -> Result<ContactPatch, StoreError> {
    Ok(ContactPatch {
        full_name: text_change(obj, "full_name")?,
        organization: text_change(obj, "organization")?,
        note: text_change(obj, "note")?,
        emails: labeled_change(obj, "emails")?,
        phones: labeled_change(obj, "phones")?,
        addresses: addresses_change(obj, "addresses")?,
        related: related_change(obj, "related")?,
    })
}

/// El parche de un objeto de calendario ya parseado, del tipo que sea. Agrupa lo
/// propio de un evento y de una tarea para el camino de escritura común
/// ([`put_calendar_object_in_store`]): cómo serializar uno nuevo o editado, y los
/// textos de `InvalidArgs` para que cada tipo hable de «el evento» o «la tarea».
enum CalendarPatch {
    Event(EventPatch),
    Task(TaskPatch),
}

impl CalendarPatch {
    /// Arma el crudo de un objeto nuevo.
    fn new_raw(&self, uid: &str, dtstamp: &str) -> Result<String, SerializeError> {
        match self {
            CalendarPatch::Event(patch) => ical_write::new_event(uid, dtstamp, patch),
            CalendarPatch::Task(patch) => ical_write::new_todo(uid, dtstamp, patch),
        }
    }

    /// Aplica el parche sobre el crudo guardado.
    fn apply(&self, raw: &str) -> Result<String, SerializeError> {
        match self {
            CalendarPatch::Event(patch) => ical_write::apply_changes(raw, patch),
            CalendarPatch::Task(patch) => ical_write::apply_todo_changes(raw, patch),
        }
    }

    /// El texto de `InvalidArgs` cuando el objeto a editar no existe.
    fn missing(&self) -> &'static str {
        match self {
            CalendarPatch::Event(_) => "el evento no existe",
            CalendarPatch::Task(_) => "la tarea no existe",
        }
    }

    /// El texto de `InvalidArgs` cuando el objeto no es del calendario indicado.
    fn wrong_calendar(&self) -> &'static str {
        match self {
            CalendarPatch::Event(_) => "el evento no es de ese calendario",
            CalendarPatch::Task(_) => "la tarea no es de ese calendario",
        }
    }
}

/// Crea o edita un objeto de calendario —un evento o una tarea— en la base y lo
/// encola: todo en la misma transacción del almacén (ver `store/queue.rs`).
/// Devuelve el `id` local del objeto y su `href`. Corre en el hilo de bloqueo,
/// dentro de `with_store`.
///
/// Es lo común entre eventos y tareas, que viven en la misma colección: el
/// encolado, la derivación de lo que se lista y el `href` son los mismos. Lo
/// único propio de cada tipo —cómo se serializa el crudo y los textos de error—
/// lo decide [`CalendarPatch`]. `derive_with_occurrences` reconoce el componente
/// del crudo (un `VTODO` se deriva sin ocurrencias).
fn put_calendar_object_in_store(
    store: &mut Store,
    calendar_id: i64,
    obj: &serde_json::Map<String, serde_json::Value>,
    if_match: &str,
    uid: Option<String>,
    patch: CalendarPatch,
) -> Result<(i64, String), StoreError> {
    // La ventana con la que se derivan las ocurrencias es la de la base; si no
    // tiene todavía, la del día, que es con la que la encolará `enqueue`.
    let window = store
        .calendar_window()?
        .unwrap_or_else(|| Window::around(chrono::Utc::now()));
    // El aviso por defecto de un evento sin `VALARM` sale de la preferencia de
    // `vasak-calendar`, igual que en el sync: un evento guardado acá sin alarma
    // respeta que la persona lo haya apagado o cambiado (`vasak-calendar#11`).
    let limits = ExpansionLimits {
        default_reminder: crate::preferences::calendar_default_reminder(),
        ..ExpansionLimits::DEFAULT
    };
    if if_match.is_empty() {
        forbid_id_on_create(obj)?;
        let calendar = store
            .calendar_by_id(calendar_id)?
            .ok_or_else(|| StoreError::InvalidArgument("el calendario no existe".into()))?;
        let uid =
            uid.ok_or_else(|| StoreError::InvalidArgument("falta el identificador nuevo".into()))?;
        let href = child_href(&calendar.href, &uid, ".ics");
        let dtstamp = chrono::Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
        let raw = patch.new_raw(&uid, &dtstamp).map_err(serialize_error)?;
        let (index, occurrences) = derive_with_occurrences(&raw, window, &limits);
        let row = ObjectRow {
            href: href.clone(),
            etag: None,
            raw_ical: raw,
            index,
            occurrences,
        };
        store.enqueue_calendar_put(&calendar, &row, window)?;
        let id = store
            .object_id_by_href(calendar.id, &href)?
            .ok_or(StoreError::Missing)?;
        Ok((id, href))
    } else {
        let object_id = require_edit_id(obj)?;
        let (calendar, href, raw) = store
            .event_target(object_id)?
            .ok_or_else(|| StoreError::InvalidArgument(patch.missing().into()))?;
        if calendar.id != calendar_id {
            return Err(StoreError::InvalidArgument(patch.wrong_calendar().into()));
        }
        let edited = patch.apply(&raw).map_err(serialize_error)?;
        let (index, occurrences) = derive_with_occurrences(&edited, window, &limits);
        let row = ObjectRow {
            href: href.clone(),
            etag: Some(if_match.to_string()),
            raw_ical: edited,
            index,
            occurrences,
        };
        store.enqueue_calendar_put(&calendar, &row, window)?;
        Ok((object_id, href))
    }
}

/// Qué tipo de objeto de calendario escribe un `Put`. Decide qué `put_*_in_store`
/// serializa y con qué clave responde el bus, para que `put_calendar_object` sea
/// un solo cuerpo compartido entre `PutEvent` y `PutTask`.
#[derive(Clone, Copy)]
enum CalendarObjectKind {
    Event,
    Task,
}

impl CalendarObjectKind {
    /// Serializa y encola, con el `put_*_in_store` del tipo.
    fn put_in_store(
        self,
        store: &mut Store,
        calendar_id: i64,
        payload: &str,
        if_match: &str,
        uid: Option<String>,
        my_address: &str,
    ) -> Result<(i64, String), StoreError> {
        match self {
            CalendarObjectKind::Event => {
                put_event_in_store(store, calendar_id, payload, if_match, uid, my_address)
            }
            // Una tarea no tiene asistentes: `my_address` no le aplica.
            CalendarObjectKind::Task => {
                put_task_in_store(store, calendar_id, payload, if_match, uid)
            }
        }
    }

    /// La clave del `id` en la respuesta JSON: `event_id` o `task_id`.
    fn reply_key(self) -> &'static str {
        match self {
            CalendarObjectKind::Event => "event_id",
            CalendarObjectKind::Task => "task_id",
        }
    }
}

/// Crea o edita un evento: parsea el parche y serializa un `VEVENT` sobre el
/// camino común ([`put_calendar_object_in_store`]).
fn put_event_in_store(
    store: &mut Store,
    calendar_id: i64,
    payload: &str,
    if_match: &str,
    uid: Option<String>,
    my_address: &str,
) -> Result<(i64, String), StoreError> {
    let obj = json_object(payload)?;
    let patch = CalendarPatch::Event(event_patch_from(&obj, my_address)?);
    put_calendar_object_in_store(store, calendar_id, &obj, if_match, uid, patch)
}

/// Crea o edita una tarea (`VTODO`): parsea el parche y serializa un `VTODO`
/// sobre el mismo camino común que un evento.
fn put_task_in_store(
    store: &mut Store,
    calendar_id: i64,
    payload: &str,
    if_match: &str,
    uid: Option<String>,
) -> Result<(i64, String), StoreError> {
    let obj = json_object(payload)?;
    let patch = CalendarPatch::Task(task_patch_from(&obj)?);
    put_calendar_object_in_store(store, calendar_id, &obj, if_match, uid, patch)
}

/// Crea o edita un contacto en la base y lo encola. Como
/// [`put_event_in_store`], pero con vCard —que no tiene camino de error de
/// serialización— y una libreta.
fn put_contact_in_store(
    store: &mut Store,
    book_id: i64,
    payload: &str,
    if_match: &str,
    uid: Option<String>,
) -> Result<(i64, String), StoreError> {
    let obj = json_object(payload)?;
    let patch = contact_patch_from(&obj)?;
    if if_match.is_empty() {
        forbid_id_on_create(&obj)?;
        let book = store
            .address_book_by_id(book_id)?
            .ok_or_else(|| StoreError::InvalidArgument("la libreta no existe".into()))?;
        let uid =
            uid.ok_or_else(|| StoreError::InvalidArgument("falta el identificador nuevo".into()))?;
        let href = child_href(&book.href, &uid, ".vcf");
        let raw = vcard_write::new_contact(&uid, &patch);
        let contact = crate::vcard::contact_from(&raw, &href).ok_or_else(|| {
            StoreError::InvalidArgument("la vCard nueva no se pudo interpretar".into())
        })?;
        let row = ContactRow {
            href: href.clone(),
            etag: None,
            raw_vcard: raw,
            contact,
        };
        store.enqueue_contact_put(&book, &row)?;
        let id = store
            .contact_id_by_href(book.id, &href)?
            .ok_or(StoreError::Missing)?;
        Ok((id, href))
    } else {
        let contact_id = require_edit_id(&obj)?;
        let (book, href, raw) = store
            .contact_target(contact_id)?
            .ok_or_else(|| StoreError::InvalidArgument("el contacto no existe".into()))?;
        if book.id != book_id {
            return Err(StoreError::InvalidArgument(
                "el contacto no es de esa libreta".into(),
            ));
        }
        let edited = vcard_write::apply_changes(&raw, &patch);
        let contact = crate::vcard::contact_from(&edited, &href).ok_or_else(|| {
            StoreError::InvalidArgument("la vCard editada no se pudo interpretar".into())
        })?;
        let row = ContactRow {
            href: href.clone(),
            etag: Some(if_match.to_string()),
            raw_vcard: edited,
            contact,
        };
        store.enqueue_contact_put(&book, &row)?;
        Ok((contact_id, href))
    }
}

/// El error de una lectura, con texto fijo: nada de rutas ni de lo que dijo
/// SQLite.
fn read_error(error: StoreError) -> zbus::fdo::Error {
    match &error {
        StoreError::Key(KeyError::Locked) => zbus::fdo::Error::Failed(
            "el almacén de esta cuenta está cerrado: el llavero está bloqueado".into(),
        ),
        StoreError::Missing => zbus::fdo::Error::Failed(
            "el almacén de esta cuenta no está abierto; GetStatus dice por qué".into(),
        ),
        StoreError::InvalidArgument(msg) => zbus::fdo::Error::InvalidArgs(msg.clone()),
        other => {
            tracing::warn!("no se pudo leer del almacén: {other}");
            zbus::fdo::Error::Failed(other.public_detail().into())
        }
    }
}

/// El error de un comando de control, **con texto fijo**, como el de una
/// lectura.
///
/// Los comandos de control no piden permiso, así que lo que contestan lo ve
/// cualquier proceso de la sesión. El texto entero de `Io`, `Settings` o del
/// llavero lleva rutas bajo `$HOME` y lo que dijo el llavero: va sólo al
/// diario, y por el bus sale [`StoreError::public_detail`].
fn to_fdo(error: StoreError) -> zbus::fdo::Error {
    match &error {
        StoreError::InvalidAccountId(_) | StoreError::UnknownAccount(_) => {
            zbus::fdo::Error::InvalidArgs(error.public_detail().into())
        }
        other => {
            tracing::warn!("un comando del almacén falló: {other}");
            zbus::fdo::Error::Failed(other.public_detail().into())
        }
    }
}

/// El error de un reset (`ClearStore`, `SetStoreEnabled`): como [`to_fdo`], pero
/// `PermissionRequired` —el almacén revalidó bajo su cerradura que la cuenta
/// tiene correo y el reset no traía `store.email`— es `AccessDenied`, el mismo
/// que habría dado `authorize_store_reset` si el correo hubiera estado al pedir
/// el permiso (`vasak-accounts#198`).
fn reset_error(error: StoreError) -> zbus::fdo::Error {
    match error {
        StoreError::PermissionRequired => denied(EMAIL_RESOURCE),
        other => to_fdo(other),
    }
}

/// Lo que ve de `GetStatus` quien pregunta.
///
/// **Cualquiera**: el llavero, y por cuenta su identificador —que
/// `ListAccounts` del servicio de cuentas ya da a cualquiera—, el estado de la
/// base y el de cada área (contactos, calendario), como códigos fijos.
///
/// **Con el permiso de alguna de las áreas de una cuenta** (`allowed`: las
/// áreas cuyo `store.<área>` está concedido en la caché), en esa cuenta,
/// además: el texto de la base (`detail`, siempre fijo) y cuánto ocupa
/// (`size_bytes`). Y **en cada área cuyo permiso tiene**, su texto y su última
/// vuelta buena (`detail`, `last_synced_at`). Cuánto ocupa la base es cuánto
/// tiene la persona guardado, y cuándo se sincronizó dice cuándo usó la
/// cuenta: no es para cualquiera.
///
/// Ningún texto lleva rutas ni lo que escribió un servidor, en ningún caso:
/// son fijos desde `lifecycle.rs` y las sincronizaciones.
pub fn visible_status(status: &Status, allowed: &[&str]) -> serde_json::Value {
    let accounts: Vec<serde_json::Value> = status
        .accounts
        .iter()
        .map(|account| {
            let detailed = allowed.iter().any(|area| account.has_area(area));
            let mut entry = serde_json::json!({
                "account_id": account.account_id,
                "state": account.state,
            });
            if detailed {
                entry["detail"] = account.detail.clone().into();
                entry["size_bytes"] = account.size_bytes.into();
            }
            for area in SYNCED_AREAS {
                let Some(state) = account.area(area) else {
                    continue;
                };
                let mut shown = serde_json::json!({ "state": state.state });
                if allowed.contains(&area) && account.has_area(area) {
                    shown["detail"] = state.detail.clone().into();
                    shown["last_synced_at"] = state.last_synced_at.clone().into();
                }
                entry[area] = shown;
            }
            entry
        })
        .collect();
    serde_json::json!({
        "keyring": status.keyring,
        "accounts": accounts,
    })
}

/// Convierte lo que contestó `ListAccounts` en lo que entiende el ciclo de
/// vida.
///
/// Un error es `Failed` —**no se borra nada**—, y una respuesta buena lleva
/// **todas** las cuentas, también las que piden reautenticarse: siguen siendo
/// de la persona, y su base se conserva.
pub fn listing_from(result: &Result<Vec<broker::Account>, BrokerError>) -> AccountListing {
    match result {
        Ok(accounts) => AccountListing::Listed(
            accounts
                .iter()
                .map(|a| ListedAccount {
                    id: a.id.clone(),
                    display_name: a.display_name.clone(),
                    capabilities: a.capabilities.clone(),
                    needs_reauth: a.needs_reauth,
                })
                .collect(),
        ),
        Err(_) => AccountListing::Failed,
    }
}

/// El almacén andando: la interfaz publicada y el llavero escuchado.
pub struct StoreService<K: KeySource> {
    manager: Arc<StoreManager<K>>,
    emitter: SignalEmitter<'static>,
}

impl StoreService<SecretServiceKeys> {
    /// Publica la interfaz en la conexión de sesión y empieza a escuchar al
    /// llavero.
    ///
    /// No falla por el almacén: sin directorio de datos o sin llavero la
    /// interfaz se publica igual y cada cuenta se ve «no disponible». Lo que no
    /// esté se tiene que ver como no disponible, nunca como roto.
    ///
    /// El `Access` lo arma y lo pasa quien llama (`main::run`): es **el mismo**
    /// que usan las mutaciones de identidad S/MIME de `AccountsSync`, de modo que
    /// los dos objetos comparten una caché de permisos y un solo
    /// `watch_departures`.
    pub async fn start(connection: &zbus::Connection, access: Arc<Access>) -> zbus::Result<Self> {
        let keys = SecretServiceKeys::on_session_bus(connection.clone());
        let manager = Arc::new(StoreManager::new(keys, Locations::from_environment()));
        let _ = LIVE_STORE.set(Arc::clone(&manager));
        let (email, email_pending) = mpsc::channel(PENDING_REQUESTS);
        let _ = EMAIL_NUDGE.set(email.clone());
        let (contacts, contacts_pending) = mpsc::channel(PENDING_REQUESTS);
        let (calendar, calendar_pending) = mpsc::channel(PENDING_REQUESTS);
        let service = Self::serve(
            connection,
            manager,
            Some(email),
            Some(contacts),
            Some(calendar),
            Arc::clone(&access),
        )
        .await?;
        service.watch_keyring();
        service.watch_departures(connection.clone(), access);
        // El planificador de recordatorios primero, para pasarle a
        // `forward_changes` con qué despertarlo cuando el calendario cambie.
        let reminders = service.start_reminders(connection.clone());
        service.forward_changes(Some(reminders));
        service.sync_email(email_pending);
        service.sync_contacts(contacts_pending);
        service.sync_calendar(calendar_pending);
        Ok(service)
    }

    /// Olvida el permiso y el límite de cada nombre único que se va del bus
    /// de sesión. Si la escucha se corta, se vuelve a armar.
    fn watch_departures(&self, connection: zbus::Connection, access: Arc<Access>) {
        tokio::spawn(async move {
            loop {
                if let Err(e) =
                    access::watch_departures(connection.clone(), Arc::clone(&access)).await
                {
                    tracing::info!("no se pueden escuchar los nombres que se van del bus: {e}");
                }
                tokio::time::sleep(RETRY).await;
            }
        });
    }

    /// La sincronización de contactos, en una tarea propia: una revisión cada
    /// cinco minutos, una vuelta por cuenta cada hora, y cada `RequestSync`.
    fn sync_contacts(&self, requests: mpsc::Receiver<String>) {
        let emitter = self.emitter.clone();
        let notify = Arc::new(move || {
            let emitter = emitter.clone();
            tokio::spawn(async move {
                let _ = StoreApi::<SecretServiceKeys>::status_changed(&emitter).await;
            });
        });
        let sync = ContactsSync::new(Arc::clone(&self.manager), notify);
        tokio::spawn(Arc::new(ContactsScheduler::new(sync)).run(CONTACTS_TICK, requests));
    }

    /// La sincronización del calendario, en otra tarea: una revisión cada
    /// cinco minutos —que además corre la ventana si cambió el día—, una
    /// vuelta por cuenta cada quince, y cada `RequestSync`.
    fn sync_calendar(&self, requests: mpsc::Receiver<String>) {
        let emitter = self.emitter.clone();
        let notify = Arc::new(move || {
            let emitter = emitter.clone();
            tokio::spawn(async move {
                let _ = StoreApi::<SecretServiceKeys>::status_changed(&emitter).await;
            });
        });
        let sync = CalendarSync::new(
            Arc::clone(&self.manager),
            BrokerCredentials,
            Limits::DEFAULT,
            HttpPolicy::default(),
            notify,
        );
        tokio::spawn(Arc::new(CalendarScheduler::new(sync)).run(CALENDAR_TICK, requests));
    }

    /// La sincronización de correo, en otra tarea: una revisión cada
    /// cinco minutos, una vuelta por cuenta cada quince, y cada `RequestSync`.
    fn sync_email(&self, requests: mpsc::Receiver<String>) {
        let emitter = self.emitter.clone();
        let notify = Arc::new(move || {
            let emitter = emitter.clone();
            tokio::spawn(async move {
                let _ = StoreApi::<SecretServiceKeys>::status_changed(&emitter).await;
            });
        });
        let sync = EmailSync::new(Arc::clone(&self.manager), notify);
        tokio::spawn(Arc::new(EmailScheduler::new(sync)).run(EMAIL_TICK, requests));
    }

    /// Escucha los cambios de `Locked` del llavero y vuelve a pasar la tabla.
    ///
    /// Con los dos sentidos: abre las bases cuando el llavero se desbloquea al
    /// iniciar sesión, y **las cierra cuando se bloquea**. `vasak-keyring` avisa
    /// de los dos
    /// (`Vasak-OS/vasak-keyring#25`); antes sólo del desbloqueo, así que el
    /// bloqueo lo levantaba la revisión de cada cinco minutos y, hasta entonces
    /// —hasta 300 segundos— la base seguía abierta con la clave en memoria.
    ///
    /// Polling nocerraba esa ventana, la acotaba: son 300 segundos, no
    /// «hasta que la persona vuelva a abrir la aplicación». El aviso es lo que
    /// la cierra, y la revisión por reloj queda como red para el aviso que no
    /// llega —un llavero que se va sin cerrar nada, por ejemplo—, no como el
    /// mecanismo.
    ///
    /// Sólo cuentan los avisos del dueño de `org.freedesktop.secrets`, y cada
    /// uno espera [`SETTLE`] antes de reaccionar. Reaccionar es
    /// [`StoreManager::refresh`], que con el llavero bloqueado cierra bases y
    /// lectores: es idempotente, y por eso dos señales del mismo bloqueo —o de
    /// dos colecciones bloqueadas a la vez— no rompen nada.
    ///
    /// Lo de acá —que la señal llegue y la base se cierre— lo prueba
    /// `el_aviso_que_manda_el_llavero_cierra_la_base`, más abajo, con un
    /// `SecretServiceKeys` de verdad y un llavero falso al otro lado del hilo.
    /// Las pruebas de `store::lifecycle` que se llaman `refresh_…` no alcanzan
    /// para esto: llaman a `refresh` ellas mismas.
    fn watch_keyring(&self) {
        use futures_util::{FutureExt, StreamExt};

        let manager = Arc::clone(&self.manager);
        let emitter = self.emitter.clone();
        tokio::spawn(async move {
            loop {
                match manager.keys().lock_changes().await {
                    Ok(mut changes) => {
                        while let Some(Ok(message)) = changes.next().await {
                            if !key::is_lock_change(&message)
                                || !manager.keys().is_from_keyring(&message).await
                            {
                                continue;
                            }
                            tokio::time::sleep(SETTLE).await;
                            // Lo que llegó mientras tanto queda cubierto por
                            // esta misma vuelta.
                            while let Some(Some(_)) = changes.next().now_or_never() {}
                            if manager.refresh().await {
                                let _ =
                                    StoreApi::<SecretServiceKeys>::status_changed(&emitter).await;
                            }
                        }
                    }
                    Err(e) => tracing::info!("no se puede escuchar al llavero: {e}"),
                }
                tokio::time::sleep(RETRY).await;
            }
        });
    }
}

impl<K: KeySource> StoreService<K> {
    async fn serve(
        connection: &zbus::Connection,
        manager: Arc<StoreManager<K>>,
        email: Option<mpsc::Sender<String>>,
        contacts: Option<mpsc::Sender<String>>,
        calendar: Option<mpsc::Sender<String>>,
        access: Arc<Access>,
    ) -> zbus::Result<Self> {
        connection
            .object_server()
            .at(
                PATH,
                StoreApi {
                    manager: Arc::clone(&manager),
                    email,
                    contacts,
                    calendar,
                    access,
                },
            )
            .await?;
        let emitter = SignalEmitter::new(connection, PATH)?.to_owned();
        Ok(Self { manager, emitter })
    }

    /// Cada lote que cambió algo, como señal `Changed`, en el orden en que se
    /// escribieron. De paso, cuando el que cambió es el calendario, despierta al
    /// planificador de recordatorios (`wake`): puede haber aparecido uno más
    /// cercano y hay que reprogramar sin esperar al techo del sueño.
    fn forward_changes(&self, wake: Option<Arc<tokio::sync::Notify>>) {
        let mut changes = self.manager.subscribe_changes();
        let emitter = self.emitter.clone();
        tokio::spawn(async move {
            while let Some(change) = changes.recv().await {
                if change.area == CALENDAR_AREA {
                    if let Some(wake) = &wake {
                        wake.notify_one();
                    }
                }
                let _ = StoreApi::<K>::changed(
                    &emitter,
                    change.area,
                    &change.account_id,
                    change.generation,
                )
                .await;
            }
        });
    }

    /// Arranca el planificador de recordatorios del calendario en su tarea
    /// (`reminders.rs`, `vasak-calendar#11`, decisión #6): lee los `VALARM`
    /// guardados, los agenda por su hora y los avisa con la ventana cerrada.
    /// Devuelve con qué despertarlo cuando el sync traiga un cambio de
    /// calendario.
    fn start_reminders(&self, connection: zbus::Connection) -> Arc<tokio::sync::Notify> {
        let wake = Arc::new(tokio::sync::Notify::new());
        let source = reminders::StoreSource::new(Arc::clone(&self.manager));
        let sink = reminders::DesktopSink::new(connection.clone());
        // Atiende los botones del cartel (Abrir / Posponer / Unirse): mira los
        // mismos ids que el sink guarda, y comparte el `wake` para que un
        // pospuesto reprograme el planificador sin esperar al techo del sueño.
        reminders::handle_reminder_actions(
            connection,
            sink.shown(),
            Arc::clone(&self.manager),
            Arc::clone(&wake),
            reminders::system_clock(),
        );
        tokio::spawn(reminders::run(
            source,
            sink,
            reminders::system_clock(),
            Arc::clone(&wake),
        ));
        wake
    }

    /// Lo que hay que hacer cada vez que se leen las cuentas.
    ///
    /// En una tarea aparte: el llavero puede tardar en contestar, y el bucle
    /// que atiende el correo no tiene por qué esperarlo. El momento se toma
    /// **acá**, al llegar la respuesta, y no cuando la tarea consigue la
    /// cerradura: es lo que mide la confirmación de una cuenta que se fue, y
    /// una espera por el llavero no puede acortar ni estirar la vuelta.
    pub fn accounts_listed(&self, listing: AccountListing) {
        let manager = Arc::clone(&self.manager);
        let emitter = self.emitter.clone();
        let arrived = Instant::now();
        tokio::spawn(async move {
            if manager.accounts_listed(listing, arrived).await {
                let _ = StoreApi::<K>::status_changed(&emitter).await;
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use futures_util::StreamExt;

    use super::*;
    use crate::access::tests::{AccessFixture, Answer};
    use crate::store::calendar::tests::{calendar, object, weekly, window};
    use crate::store::calendar::ObjectOp;
    use crate::store::contacts::tests::row;
    use crate::store::contacts::ContactOp;
    use crate::store::key::fake::FakeKeys;
    use crate::store::key::tests::{fake_keyring, lock_and_announce, unlock_and_announce, Shared};
    use crate::store::lifecycle::{StoreSettings, StoreState};
    use crate::store::paths::tests::TempDir;

    const IFACE: &str = "ar.net.vasak.os.AccountsStore";

    /// Lo que corre en el proceso hijo de la prueba de abajo: crea y edita un
    /// evento con hora y sin `VALARM` por el camino de escritura local, y dice los
    /// segundos de anticipación de cada aviso que le quedó.
    #[test]
    #[ignore = "la corre como proceso hijo la prueba de abajo"]
    fn sonda_de_escritura_local() {
        let temp = TempDir::new("sonda-aviso");
        let mut store = crate::store::contacts::tests::open_store(&temp);
        let cal = calendar(&mut store, "https://x/a/");
        let start = chrono::Utc::now() + chrono::Duration::days(2);
        let payload = serde_json::json!({
            "summary": "Sin alarma",
            "start": { "value": start.format("%Y%m%dT%H%M%SZ").to_string() },
            "end": { "value": (start + chrono::Duration::hours(1)).format("%Y%m%dT%H%M%SZ").to_string() },
        })
        .to_string();
        let lead = |store: &Store| -> Vec<i64> {
            let mut statement = store
                .connection()
                .prepare(
                    "SELECT o.starts_at - a.fires_at FROM alarms a JOIN occurrences o
                     USING (object_id, recurrence_id) ORDER BY 1",
                )
                .unwrap();
            statement
                .query_map([], |row| row.get(0))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap()
        };
        let (id, _) =
            put_event_in_store(&mut store, cal.id, &payload, "", Some("u1".into()), "").unwrap();
        println!("SONDA crear={:?}", lead(&store));
        let edit = serde_json::json!({ "id": id, "summary": "Editado" }).to_string();
        put_event_in_store(&mut store, cal.id, &edit, "\"1\"", None, "").unwrap();
        println!("SONDA editar={:?}", lead(&store));
    }

    /// `vasak-calendar#11`: lo que se escribe localmente respeta la preferencia de
    /// aviso por defecto de `vasak-calendar/preferencias.json`, como el sync. Con
    /// el aviso apagado un evento nuevo o editado no trae alarma; con 30 minutos,
    /// trae una de 30 (no la de 15 fija).
    ///
    /// En un proceso aparte, con `XDG_CONFIG_HOME` propio: escribirlo acá
    /// cambiaría el entorno de las demás pruebas que corren a la vez.
    #[test]
    fn la_escritura_local_respeta_el_aviso_por_defecto_configurado() {
        for (preferences, expected) in [
            (r#"{"recordatorio_por_defecto": {"activo": false}}"#, "[]"),
            (
                r#"{"recordatorio_por_defecto": {"activo": true, "minutos": 30}}"#,
                "[1800]",
            ),
        ] {
            let config = TempDir::new("sonda-config");
            std::fs::create_dir_all(config.0.join("vasak-calendar")).unwrap();
            std::fs::write(
                config.0.join("vasak-calendar/preferencias.json"),
                preferences,
            )
            .unwrap();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "store_api::tests::sonda_de_escritura_local",
                    "--ignored",
                    "--nocapture",
                    "--test-threads",
                    "1",
                ])
                .env("XDG_CONFIG_HOME", &config.0)
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(output.status.success(), "{stdout}");
            for step in ["crear", "editar"] {
                assert!(
                    stdout.contains(&format!("SONDA {step}={expected}")),
                    "{preferences}: {stdout}"
                );
            }
        }
    }

    fn account(id: &str, needs_reauth: bool) -> broker::Account {
        broker::Account {
            id: id.into(),
            display_name: id.into(),
            provider_type: "custom".into(),
            capabilities: vec!["email".into()],
            needs_reauth,
        }
    }

    fn with_contacts(id: &str) -> broker::Account {
        let mut account = account(id, false);
        account.display_name = "Trabajo".into();
        account.capabilities.push("contacts".into());
        account
    }

    fn with_calendar(id: &str, name: &str) -> broker::Account {
        let mut account = account(id, false);
        account.display_name = name.into();
        account.capabilities.push("calendar".into());
        account
    }

    #[test]
    fn un_list_accounts_que_fallo_no_es_una_lista_vacia() {
        let failed: Result<Vec<broker::Account>, BrokerError> =
            Err(BrokerError::Unavailable("no está".into()));
        assert_eq!(listing_from(&failed), AccountListing::Failed);
        assert_eq!(
            listing_from(&Ok(Vec::new())),
            AccountListing::Listed(Vec::new())
        );
    }

    /// Una cuenta que pide reautenticarse entra en la lista igual: sigue
    /// siendo una cuenta, y su base no se borra.
    #[test]
    fn la_lista_lleva_tambien_las_cuentas_que_piden_reautenticarse() {
        let listing = listing_from(&Ok(vec![account("a", false), account("b", true)]));
        let AccountListing::Listed(accounts) = listing else {
            panic!("tenía que ser una lista");
        };
        let ids: Vec<&str> = accounts.iter().map(|a| a.id.as_str()).collect();
        assert_eq!(ids, vec!["a", "b"]);
        assert_eq!(accounts[1].capabilities, vec!["email"]);
    }

    /// **Lo que ven los clientes de `AccountsStore` no cambia sin querer.**
    ///
    /// Los nombres, las firmas y las señales, leídos del `Introspect` que
    /// contesta el objeto de verdad, contra `dbus/ar.net.vasak.os.AccountsStore.txt`.
    /// El archivo se escribió con la salida de zbus 4, antes de subir a la 5
    /// (`Vasak-OS/vasak-accounts#58`): un salto del andamiaje de D-Bus no dice
    /// en ninguna otra prueba si una interfaz sigue igual para quien la usa.
    /// Cambiar la interfaz a propósito es cambiar también ese archivo, en el
    /// mismo PR, y avisar a los clientes.
    #[tokio::test]
    async fn la_interfaz_del_almacen_no_cambia_para_sus_clientes() {
        let mut api = Api::new("introspeccion", Vec::new(), Answer::Allow).await;
        let (client, _service) = api.client(":1.20").await;
        let xml = vasak_accounts_common::introspection::introspect(&client, PATH)
            .await
            .unwrap();
        let surface = vasak_accounts_common::introspection::interface_surface(
            &xml,
            "ar.net.vasak.os.AccountsStore",
        )
        .expect("el objeto publica la interfaz");
        assert_eq!(
            surface,
            include_str!("../dbus/ar.net.vasak.os.AccountsStore.txt"),
            "la interfaz cambió; si es a propósito, esto es lo que hay ahora:\n{surface}"
        );
    }

    /// Dos mensajes de Ana (uno con cuerpo guardado) y uno de un vecino de
    /// dominio, escritos como los escribe la sincronización de correo.
    async fn with_mail(api: &Api, account_id: &str) {
        use crate::store::email::{
            MailboxListing, MailboxRole, MessageBodyRow, MessageOp, MessageRow,
        };
        let mail = |mailbox_id: i64, uid: u64, from: &str, to: &str, subject: &str, ts: i64| {
            MessageOp::Upsert(Box::new(MessageRow {
                mailbox_id,
                uid,
                message_id: Some(format!("<{uid}@x>")),
                from_addr: from.into(),
                to_addrs: to.into(),
                cc_addrs: String::new(),
                bcc_addrs: String::new(),
                reply_to: None,
                subject: subject.into(),
                date_ts: ts,
                sort_key: ts,
                flags_seen: false,
                flags_answered: false,
                flags_flagged: false,
                flags_draft: false,
                flags_deleted: false,
                has_attachments: false,
                size: 10,
            }))
        };
        api.manager
            .with_store(account_id, move |store| {
                store.upsert_mailboxes(&[MailboxListing {
                    name: "INBOX".into(),
                    display_name: "Bandeja".into(),
                    role: MailboxRole::Inbox,
                }])?;
                let inbox = store.mailboxes()?[0].id;
                store.apply_messages(
                    vec![
                        mail(inbox, 1, "Ana <ana@x.com>", "yo@x.com", "viejo", 100),
                        mail(inbox, 2, "yo@x.com", "ana@x.com", "nuevo", 200),
                        mail(inbox, 3, "ana@x.com.ar", "yo@x.com", "vecino", 300),
                    ],
                    inbox,
                )?;
                let id = store.list_messages(inbox, None, 10)?.items[0].id;
                store.upsert_message_body(MessageBodyRow {
                    message_id: id,
                    text_body: Some("CUERPO-SECRETO".into()),
                    html_body: None,
                    truncated: false,
                    smime_status: None,
                    smime_signer: None,
                    smime_not_after: None,
                    smime_encrypted: None,
                    pgp_status: None,
                    pgp_signer: None,
                    pgp_encrypted: None,
                    auth_spf: None,
                    auth_dkim: None,
                    auth_dmarc: None,
                    auth_authserv_id: None,
                })?;
                Ok(())
            })
            .await
            .unwrap();
    }

    /// `MessagesWith` por el bus: con permiso devuelve el historial exacto, sin
    /// cuerpo, y **no enciende** el correo ni pide una vuelta (a diferencia de
    /// `ListMessages`).
    #[tokio::test]
    async fn el_historial_con_una_direccion_se_lee_por_el_bus_sin_encender_el_correo() {
        let mut api = Api::new(
            "api-historial",
            vec![account("cuenta", false)],
            Answer::Allow,
        )
        .await;
        with_mail(&api, "cuenta").await;
        let (client, _service) = api.client(":1.7").await;

        let json = call(&client, "MessagesWith", &("cuenta", "ana@x.com", 10u32))
            .await
            .unwrap();
        assert!(
            !json.contains("CUERPO-SECRETO"),
            "el historial filtró el cuerpo"
        );
        let items: serde_json::Value = serde_json::from_str(&json).unwrap();
        let subjects: Vec<&str> = items
            .as_array()
            .unwrap()
            .iter()
            .map(|i| i["subject"].as_str().unwrap())
            .collect();
        assert_eq!(
            subjects,
            vec!["nuevo", "viejo"],
            "sin el vecino ana@x.com.ar"
        );

        // Un N chico recorta.
        let one = call(&client, "MessagesWith", &("cuenta", "ana@x.com", 1u32))
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&one)
                .unwrap()
                .as_array()
                .unwrap()
                .len(),
            1
        );

        // Ni enciende el área ni pide sincronizar.
        assert!(!api.settings().is_active("cuenta", EMAIL_AREA));
        assert!(api.pending.try_recv().is_err());
        // Y lo que se preguntó es el permiso angosto, no `store.email`.
        let asked = api.access.permissions.0.lock().unwrap().asked.clone();
        assert!(!asked.is_empty());
        assert!(asked
            .iter()
            .all(|(_, _, resource, _)| resource == "store.email.interactions"));
    }

    /// **Falla cerrado**: sin `store.email.interactions` (negado o con el
    /// servicio de permisos roto) no sale ni un dato, aunque quien llama tenga
    /// `store.email` entero. Y al revés, el permiso angosto no depende del amplio.
    /// Una sesión por caso: un «no» queda guardado para el proceso.
    #[tokio::test]
    async fn sin_el_permiso_angosto_el_historial_no_devuelve_nada() {
        for (label, narrow, wide, expect_ok) in [
            ("negado", Answer::Deny, Answer::Allow, false),
            ("roto", Answer::Fail, Answer::Allow, false),
            ("solo-angosto", Answer::Allow, Answer::Deny, true),
        ] {
            let mut api = Api::new(
                &format!("api-historial-{label}"),
                vec![account("cuenta", false)],
                Answer::Allow,
            )
            .await;
            with_mail(&api, "cuenta").await;
            api.access
                .permissions
                .set_for(EMAIL_INTERACTIONS_RESOURCE, narrow);
            api.access.permissions.set_for(EMAIL_RESOURCE, wide);
            let (client, _service) = api.client(":1.7").await;

            let result = call(&client, "MessagesWith", &("cuenta", "ana@x.com", 10u32)).await;
            if expect_ok {
                assert!(result.is_ok(), "{label}: {result:?}");
            } else {
                assert_eq!(error_name(&result), ACCESS_DENIED, "{label}");
                // `store.email` concedido no abre el historial: esa lectura sí anda.
                assert!(
                    call(&client, "ListMailboxes", &("cuenta",)).await.is_ok(),
                    "{label}"
                );
            }
        }
    }

    /// Los bordes de la cuenta: sin área de correo, desconocida, y con correo
    /// que nunca se sincronizó. Ninguno cae ni devuelve datos ajenos.
    #[tokio::test]
    async fn el_historial_de_una_cuenta_sin_correo_o_sin_sincronizar_no_cae() {
        let mut only_calendar = account("agenda", false);
        only_calendar.capabilities = vec!["calendar".into()];
        let mut api = Api::new(
            "api-historial-bordes",
            vec![only_calendar, account("nueva", false)],
            Answer::Allow,
        )
        .await;
        let (client, _service) = api.client(":1.7").await;

        // Sin área de correo y una cuenta que no existe: argumento inválido,
        // y no se le pregunta nada a nadie.
        for id in ["agenda", "desconocida", "../x"] {
            assert_eq!(
                error_name(&call(&client, "MessagesWith", &(id, "ana@x.com", 10u32)).await),
                INVALID_ARGS,
                "{id}"
            );
        }
        assert_eq!(api.access.permissions.calls(), 0);

        // Con correo pero nunca sincronizado (no hay base abierta): el
        // documento de `messages_with` promete una lista vacía.
        let result = call(&client, "MessagesWith", &("nueva", "ana@x.com", 10u32)).await;
        assert_eq!(
            result.as_deref().map(str::trim).ok(),
            Some("[]"),
            "correo sin sincronizar tenía que dar la lista vacía, dio {result:?}"
        );
    }

    /// La interfaz entera, con el llavero falso y un `vasak-permissions` falso,
    /// por conexiones punto a punto: cada cliente tiene su nombre único, como
    /// en el bus.
    struct Api {
        temp: TempDir,
        keys: FakeKeys,
        manager: Arc<StoreManager<FakeKeys>>,
        access: AccessFixture,
        requests: mpsc::Sender<String>,
        pending: mpsc::Receiver<String>,
        calendar_requests: mpsc::Sender<String>,
        calendar_pending: mpsc::Receiver<String>,
        connections: Vec<zbus::Connection>,
    }

    impl Api {
        async fn new(label: &str, accounts: Vec<broker::Account>, answer: Answer) -> Self {
            let temp = TempDir::new(label);
            let keys = FakeKeys::default();
            let manager = Arc::new(StoreManager::new(
                keys.clone(),
                Ok(Locations {
                    stores: temp.0.join("stores"),
                    settings: temp.0.join("stores.json"),
                }),
            ));
            manager
                .accounts_listed(listing_from(&Ok(accounts)), Instant::now())
                .await;
            let (requests, pending) = mpsc::channel(PENDING_REQUESTS);
            let (calendar_requests, calendar_pending) = mpsc::channel(PENDING_REQUESTS);
            Self {
                temp,
                keys,
                manager,
                access: AccessFixture::new(answer).await,
                requests,
                pending,
                calendar_requests,
                calendar_pending,
                connections: Vec::new(),
            }
        }

        /// Un cliente con nombre único `name`, y el servicio del otro lado.
        async fn client(&mut self, name: &str) -> (zbus::Connection, StoreService<FakeKeys>) {
            let (server_end, client_end) = tokio::net::UnixStream::pair().unwrap();
            let server = zbus::connection::Builder::unix_stream(server_end)
                .server(zbus::Guid::generate())
                .unwrap()
                .p2p()
                .build();
            let client = zbus::connection::Builder::unix_stream(client_end)
                .p2p()
                .build();
            let (server, client) = tokio::join!(server, client);
            let (server, client) = (server.unwrap(), client.unwrap());
            // Lo que haría el bus: cada mensaje de este cliente sale con su
            // nombre único como remitente.
            client.set_unique_name(name).unwrap();
            let service = StoreService::serve(
                &server,
                Arc::clone(&self.manager),
                None,
                Some(self.requests.clone()),
                Some(self.calendar_requests.clone()),
                Arc::clone(&self.access.access),
            )
            .await
            .unwrap();
            self.connections.push(server);
            (client, service)
        }

        fn settings(&self) -> StoreSettings {
            StoreSettings::load(&self.temp.0.join("stores.json")).unwrap()
        }

        /// Dos contactos en una libreta, escritos como los escribe la
        /// sincronización.
        async fn with_two_contacts(&self) {
            self.manager
                .with_store("cuenta", |store| {
                    let book = store
                        .upsert_address_books(&[("https://x/a/".into(), "Personal".into())])?
                        .remove(0);
                    store.apply_contacts(
                        &book,
                        &[
                            ContactOp::Upsert(row("https://x/a/1.vcf", "Ana Pérez", "ana@x.com")),
                            ContactOp::Upsert(row("https://x/a/2.vcf", "Beto Gómez", "beto@x.com")),
                        ],
                        None,
                        u64::MAX,
                    )?;
                    Ok(())
                })
                .await
                .unwrap();
        }

        /// Un calendario con una reunión semanal, un evento suelto y dos
        /// tareas en una cuenta, escritos como los escribe la sincronización.
        async fn with_calendar_data(&self, account_id: &str, prefix: &str) {
            let prefix = prefix.to_string();
            self.manager
                .with_store(account_id, move |store| {
                    let cal = calendar(store, &format!("https://x/{prefix}/"));
                    let w = window();
                    let single = format!(
                        "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:{prefix}-a\r\n\
                         SUMMARY:Suelto {prefix}\r\nDTSTART:20260915T120000Z\r\n\
                         DURATION:PT1H\r\nLOCATION:Aula 3\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
                    );
                    let todo = |uid: &str, due: &str| {
                        format!(
                            "BEGIN:VCALENDAR\r\nBEGIN:VTODO\r\nUID:{uid}\r\nSUMMARY:{uid}\r\n\
                             DUE:{due}\r\nEND:VTODO\r\nEND:VCALENDAR\r\n"
                        )
                    };
                    store.apply_calendar_objects(
                        &cal,
                        &[
                            ObjectOp::Upsert(object(
                                &format!("https://x/{prefix}/s.ics"),
                                &weekly(&format!("{prefix}-s"), "20260907T090000Z"),
                                w,
                            )),
                            ObjectOp::Upsert(object(
                                &format!("https://x/{prefix}/a.ics"),
                                &single,
                                w,
                            )),
                            ObjectOp::Upsert(object(
                                &format!("https://x/{prefix}/t1.ics"),
                                &todo(&format!("{prefix}-pronto"), "20261001T100000Z"),
                                w,
                            )),
                            ObjectOp::Upsert(object(
                                &format!("https://x/{prefix}/t2.ics"),
                                &todo(&format!("{prefix}-tarde"), "20261201T100000Z"),
                                w,
                            )),
                        ],
                        w,
                        None,
                        crate::store::calendar::CalendarRoom::UNLIMITED,
                    )?;
                    Ok(())
                })
                .await
                .unwrap();
        }
    }

    async fn call<B>(client: &zbus::Connection, method: &str, body: &B) -> zbus::Result<String>
    where
        B: serde::Serialize + zbus::zvariant::DynamicType,
    {
        client
            .call_method(None::<&str>, PATH, Some(IFACE), method, body)
            .await?
            .body()
            .deserialize::<String>()
    }

    async fn call_unit<B>(client: &zbus::Connection, method: &str, body: &B) -> zbus::Result<()>
    where
        B: serde::Serialize + zbus::zvariant::DynamicType,
    {
        client
            .call_method(None::<&str>, PATH, Some(IFACE), method, body)
            .await
            .map(|_| ())
    }

    async fn status(client: &zbus::Connection) -> serde_json::Value {
        serde_json::from_str(&call(client, "GetStatus", &()).await.unwrap()).unwrap()
    }

    /// El nombre del error de D-Bus, sin lo que dice: los mensajes de las
    /// pruebas no repiten lo que contestó una lectura.
    fn error_name<T>(result: &zbus::Result<T>) -> String {
        match result {
            Err(zbus::Error::MethodError(name, _, _)) => name.as_str().to_string(),
            Err(_) => "otro error".into(),
            Ok(_) => "ninguno".into(),
        }
    }

    const ACCESS_DENIED: &str = "org.freedesktop.DBus.Error.AccessDenied";
    const INVALID_ARGS: &str = "org.freedesktop.DBus.Error.InvalidArgs";
    const LIMITS_EXCEEDED: &str = "org.freedesktop.DBus.Error.LimitsExceeded";

    #[tokio::test]
    async fn la_interfaz_contesta_en_json_y_avisa_los_cambios() {
        let mut api = Api::new("api", vec![account("cuenta", false)], Answer::Allow).await;
        let (client, _service) = api.client(":1.7").await;

        // Los métodos y las señales, ni uno más.
        let xml: String = client
            .call_method(
                None::<&str>,
                PATH,
                Some("org.freedesktop.DBus.Introspectable"),
                "Introspect",
                &(),
            )
            .await
            .unwrap()
            .body()
            .deserialize()
            .unwrap();
        let start = xml.find(IFACE).unwrap();
        let iface = &xml[start..start + xml[start..].find("</interface>").unwrap()];
        let mut members: Vec<&str> = iface
            .split("name=\"")
            .skip(1)
            .filter_map(|rest| rest.split('"').next())
            .filter(|name| name.chars().next().is_some_and(char::is_uppercase))
            .collect();
        members.sort();
        assert_eq!(
            members,
            vec![
                "AddSmimeTrustAnchor",
                "Changed",
                "ClearStore",
                "DeleteContact",
                "DeleteEvent",
                "DeleteTask",
                "GetConflict",
                "GetContact",
                "GetEvent",
                "GetMessage",
                "GetStatus",
                "GetTrustedAuthservId",
                "ListAddressBooks",
                "ListAttachments",
                "ListCalendars",
                "ListConflicts",
                "ListContactCards",
                "ListContacts",
                "ListMailboxes",
                "ListMessages",
                "ListOccurrences",
                "ListSmimeTrustAnchors",
                "ListTasks",
                "MessagesWith",
                "PutContact",
                "PutEvent",
                "PutTask",
                "RemoveSmimeTrustAnchor",
                "RequestSync",
                "ResolveConflict",
                "SearchContacts",
                "SearchMessages",
                "SetCalendarColor",
                "SetStoreEnabled",
                "SetTrustedAuthservId",
                "StatusChanged"
            ]
        );

        let current = status(&client).await;
        assert_eq!(current["keyring"], "unlocked");
        assert_eq!(current["accounts"][0]["account_id"], "cuenta");
        assert_eq!(current["accounts"][0]["state"], "open");

        // Un identificador con barra, o una cuenta que no está: argumento
        // inválido, y nada se toca.
        for bad in ["../cuenta", "desconocida"] {
            assert_eq!(
                error_name(&call_unit(&client, "ClearStore", &(bad,)).await),
                INVALID_ARGS
            );
        }

        let rule = zbus::MatchRule::builder()
            .msg_type(zbus::message::Type::Signal)
            .interface(IFACE)
            .unwrap()
            .member("StatusChanged")
            .unwrap()
            .build();
        let mut signals = zbus::MessageStream::for_match_rule(rule, &client, None)
            .await
            .unwrap();

        call_unit(&client, "RequestSync", &("cuenta",))
            .await
            .unwrap();
        // Una cuenta de correo ahora tiene el área de email: se enciende y se
        // pide permiso.
        assert!(api.calendar_pending.try_recv().is_err());
        assert_eq!(api.access.permissions.calls(), 1);
        call_unit(&client, "SetStoreEnabled", &("cuenta", false))
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), signals.next())
            .await
            .expect("no llegó StatusChanged")
            .unwrap()
            .unwrap();

        assert_eq!(status(&client).await["accounts"][0]["state"], "disabled");
        assert!(
            api.keys.state().keys.is_empty(),
            "apagar tenía que borrar la clave"
        );
    }

    /// `RequestSync` que encendería los contactos pide `store.contacts`: sin
    /// permiso no enciende nada; con permiso enciende el área y pide la vuelta.
    #[tokio::test]
    async fn pedir_una_sincronizacion_que_enciende_los_contactos_pide_permiso() {
        let mut api = Api::new("api-contactos", vec![with_contacts("cuenta")], Answer::Deny).await;
        let (denied, _s1) = api.client(":1.7").await;
        assert_eq!(
            status(&denied).await["accounts"][0]["contacts"]["state"],
            "off"
        );

        let result = call_unit(&denied, "RequestSync", &("cuenta",)).await;
        assert_eq!(error_name(&result), ACCESS_DENIED);
        assert!(api.pending.try_recv().is_err());
        assert!(!api.settings().is_active("cuenta", CONTACTS_AREA));
        assert_eq!(
            status(&denied).await["accounts"][0]["contacts"]["state"],
            "off"
        );

        // Un rechazo también ocupa el piso de `RequestSync` de la cuenta.
        api.access.permissions.set(Answer::Allow);
        api.access.clock.advance(access::SYNC_FLOOR);
        let (allowed, _s2) = api.client(":1.8").await;
        call_unit(&allowed, "RequestSync", &("cuenta",))
            .await
            .unwrap();
        assert_eq!(api.pending.try_recv().unwrap(), "cuenta");
        assert!(api.settings().is_active("cuenta", CONTACTS_AREA));
        assert_eq!(
            status(&allowed).await["accounts"][0]["contacts"]["state"],
            "pending"
        );

        // Ya encendida, pedir una vuelta no vuelve a preguntar.
        let asked = api.access.permissions.calls();
        let (other, _s3) = api.client(":1.9").await;
        api.access
            .bus
            .0
            .lock()
            .unwrap()
            .insert(":1.9".into(), std::process::id());
        api.access.clock.advance(access::SYNC_FLOOR);
        call_unit(&other, "RequestSync", &("cuenta",))
            .await
            .unwrap();
        assert_eq!(api.access.permissions.calls(), asked);
    }

    /// La carrera de `RequestSync`: decide si pregunta con una mirada —la
    /// cuenta pide reautenticarse, así que no se encendería y no pregunta— y
    /// mientras pasa la tabla llega un `ListAccounts` en que ya no lo pide.
    /// Encender lo decide recién `activate_area`, y sin un «sí» no
    /// enciende: el área queda apagada y nadie preguntó nada.
    #[tokio::test]
    async fn pedir_una_vuelta_no_enciende_los_contactos_si_la_cuenta_cambia_en_el_medio() {
        let mut stale = with_contacts("cuenta");
        stale.needs_reauth = true;
        let mut api = Api::new("api-carrera", vec![stale], Answer::Allow).await;
        let (client, _service) = api.client(":1.7").await;
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        api.keys.state().pin_gate = Some(Arc::clone(&gate));

        let request = tokio::spawn({
            let client = client.clone();
            async move { call_unit(&client, "RequestSync", &("cuenta",)).await }
        });
        // La vuelta de `RequestSync` quedó detenida con la cerradura tomada.
        tokio::time::timeout(Duration::from_secs(5), async {
            while api.keys.state().pins_waiting == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("la vuelta no llegó al llavero");
        // Llega el listado nuevo y espera su turno, antes que el encendido.
        let relist = tokio::spawn({
            let manager = Arc::clone(&api.manager);
            async move {
                manager
                    .accounts_listed(
                        listing_from(&Ok(vec![with_contacts("cuenta")])),
                        Instant::now(),
                    )
                    .await
            }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        gate.add_permits(100);

        request.await.unwrap().unwrap();
        relist.await.unwrap();
        assert!(
            api.manager
                .area_account(CONTACTS_AREA, "cuenta")
                .await
                .is_ok_and(|a| a.syncable),
            "la cuenta ya se podía sincronizar cuando se encendía"
        );
        assert!(
            !api.settings().is_active("cuenta", CONTACTS_AREA),
            "se encendió sin preguntar"
        );
        assert_eq!(api.access.permissions.calls(), 0);
        assert!(api.pending.try_recv().is_err());
    }

    /// **Sin permiso, ningún dato**, en las cuatro lecturas: `AccessDenied`, y
    /// el área no se enciende.
    #[tokio::test]
    async fn sin_permiso_ninguna_lectura_devuelve_datos() {
        let mut api = Api::new("api-negado", vec![with_contacts("cuenta")], Answer::Deny).await;
        api.with_two_contacts().await;
        let (client, _service) = api.client(":1.7").await;

        let results = [
            call(&client, "ListAddressBooks", &("cuenta",)).await,
            call(&client, "ListContacts", &("cuenta", "", "", 0u32)).await,
            call(&client, "ListContactCards", &("cuenta", "", "", 0u32)).await,
            call(&client, "SearchContacts", &("cuenta", "ana", "", 0u32)).await,
            call(&client, "GetContact", &("cuenta", "1")).await,
        ];
        for result in &results {
            assert_eq!(error_name(result), ACCESS_DENIED);
        }
        assert_eq!(api.access.permissions.calls(), 1, "el «no» quedó guardado");
        assert!(!api.settings().is_active("cuenta", CONTACTS_AREA));
        assert!(api.pending.try_recv().is_err());

        // Un error del servicio de permisos, lo mismo.
        api.access.permissions.set(Answer::Fail);
        let (other, _s) = api.client(":1.8").await;
        assert_eq!(
            error_name(&call(&other, "ListContacts", &("cuenta", "", "", 0u32)).await),
            ACCESS_DENIED
        );
        assert_eq!(
            error_name(&call(&other, "ListContactCards", &("cuenta", "", "", 0u32)).await),
            ACCESS_DENIED
        );
    }

    /// Con permiso: las cuatro lecturas, la paginación por el bus, y el área
    /// que se enciende con la primera lectura. Se pregunta una sola vez.
    #[tokio::test]
    async fn con_permiso_se_leen_los_contactos_y_se_enciende_el_area() {
        let mut api = Api::new("api-lee", vec![with_contacts("cuenta")], Answer::Allow).await;
        api.with_two_contacts().await;
        let (client, _service) = api.client(":1.7").await;

        let books: serde_json::Value = serde_json::from_str(
            &call(&client, "ListAddressBooks", &("cuenta",))
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(books[0]["display_name"], "Personal");
        assert_eq!(books[0]["contacts"], 2);
        assert!(api.settings().is_active("cuenta", CONTACTS_AREA));
        assert_eq!(api.pending.try_recv().unwrap(), "cuenta");

        let first: serde_json::Value = serde_json::from_str(
            &call(&client, "ListContacts", &("cuenta", "", "", 1u32))
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(first["items"][0]["display_name"], "Ana Pérez");
        assert_eq!(first["items"][0]["email"], "ana@x.com");
        let cursor = first["next_cursor"].as_str().unwrap().to_string();
        let second: serde_json::Value = serde_json::from_str(
            &call(
                &client,
                "ListContacts",
                &("cuenta", "", cursor.as_str(), 1u32),
            )
            .await
            .unwrap(),
        )
        .unwrap();
        assert_eq!(second["items"][0]["display_name"], "Beto Gómez");
        assert!(second["next_cursor"].is_null());

        let book_id = books[0]["id"].as_str().unwrap().to_string();
        let in_book: serde_json::Value = serde_json::from_str(
            &call(
                &client,
                "ListContacts",
                &("cuenta", book_id.as_str(), "", 0u32),
            )
            .await
            .unwrap(),
        )
        .unwrap();
        assert_eq!(in_book["items"].as_array().unwrap().len(), 2);

        let found: serde_json::Value = serde_json::from_str(
            &call(&client, "SearchContacts", &("cuenta", "gomez", "", 0u32))
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(found["items"].as_array().unwrap().len(), 1);
        let id = found["items"][0]["id"].as_str().unwrap().to_string();

        let contact: serde_json::Value = serde_json::from_str(
            &call(&client, "GetContact", &("cuenta", id.as_str()))
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(contact["display_name"], "Beto Gómez");
        assert_eq!(contact["emails"][0]["value"], "beto@x.com");
        assert!(contact.get("raw_vcard").is_none());
        assert_eq!(
            call(&client, "GetContact", &("cuenta", "999999"))
                .await
                .unwrap(),
            "null"
        );
        assert_eq!(
            api.access.permissions.calls(),
            1,
            "una sola pregunta, guardada"
        );
    }

    /// `ListContactCards` por el bus: pide `store.contacts` una sola vez, pagina
    /// con el cursor de `ListContacts`, filtra por libreta, y cada tarjeta
    /// llega con el texto que mandó el servidor.
    #[tokio::test]
    async fn con_permiso_se_leen_las_tarjetas_crudas() {
        let mut api = Api::new("api-tarjetas", vec![with_contacts("cuenta")], Answer::Allow).await;
        api.with_two_contacts().await;
        let (client, _service) = api.client(":1.7").await;

        let first: serde_json::Value = serde_json::from_str(
            &call(&client, "ListContactCards", &("cuenta", "", "", 1u32))
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(api.settings().is_active("cuenta", CONTACTS_AREA));
        assert_eq!(api.pending.try_recv().unwrap(), "cuenta");
        let items = first["items"].as_array().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(first["items"][0]["href"], "https://x/a/1.vcf");
        assert_eq!(
            first["items"][0]["vcard"],
            "BEGIN:VCARD\r\nFN:Ana Pérez\r\nEMAIL:ana@x.com\r\nEND:VCARD"
        );
        let mut keys: Vec<&str> = first["items"][0]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort();
        assert_eq!(
            keys,
            vec![
                "address_book_id",
                "etag",
                "href",
                "id",
                "sync_state",
                "vcard"
            ]
        );
        // Una tarjeta recién bajada del servidor está al día y con su ETag.
        assert_eq!(first["items"][0]["sync_state"], "synced");

        // El mismo cursor que la lista.
        let listed: serde_json::Value = serde_json::from_str(
            &call(&client, "ListContacts", &("cuenta", "", "", 1u32))
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(first["next_cursor"], listed["next_cursor"]);
        assert_eq!(first["items"][0]["id"], listed["items"][0]["id"]);

        let cursor = first["next_cursor"].as_str().unwrap().to_string();
        let second: serde_json::Value = serde_json::from_str(
            &call(
                &client,
                "ListContactCards",
                &("cuenta", "", cursor.as_str(), 1u32),
            )
            .await
            .unwrap(),
        )
        .unwrap();
        assert_eq!(second["items"][0]["href"], "https://x/a/2.vcf");
        assert_eq!(
            second["items"][0]["vcard"],
            "BEGIN:VCARD\r\nFN:Beto Gómez\r\nEMAIL:beto@x.com\r\nEND:VCARD"
        );
        assert!(second["next_cursor"].is_null());

        let book_id = first["items"][0]["address_book_id"]
            .as_str()
            .unwrap()
            .to_string();
        let in_book: serde_json::Value = serde_json::from_str(
            &call(
                &client,
                "ListContactCards",
                &("cuenta", book_id.as_str(), "", 0u32),
            )
            .await
            .unwrap(),
        )
        .unwrap();
        assert_eq!(in_book["items"].as_array().unwrap().len(), 2);
        let other_book: serde_json::Value = serde_json::from_str(
            &call(&client, "ListContactCards", &("cuenta", "999999", "", 0u32))
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(other_book["items"].as_array().unwrap().len(), 0);
        assert!(other_book["next_cursor"].is_null());

        assert_eq!(
            api.access.permissions.calls(),
            1,
            "una sola pregunta, guardada"
        );
    }

    /// Un argumento que no se entiende es `InvalidArgs` antes de preguntar
    /// nada: no se abre un diálogo por un pedido mal hecho.
    #[tokio::test]
    async fn un_argumento_invalido_no_llega_a_preguntar() {
        let mut api = Api::new("api-args", vec![with_contacts("cuenta")], Answer::Allow).await;
        let (client, _service) = api.client(":1.7").await;
        let results = [
            call(
                &client,
                "ListContacts",
                &("cuenta", "", "no-es-un-cursor", 0u32),
            )
            .await,
            call(&client, "ListContacts", &("cuenta", "x", "", 0u32)).await,
            call(
                &client,
                "ListContactCards",
                &("cuenta", "", "no-es-un-cursor", 0u32),
            )
            .await,
            call(&client, "ListContactCards", &("cuenta", "x", "", 0u32)).await,
            call(&client, "ListContactCards", &("cuenta", "0", "", 0u32)).await,
            call(&client, "ListContactCards", &("cuenta", "+1", "", 0u32)).await,
            call(&client, "SearchContacts", &("cuenta", "   ", "", 0u32)).await,
            call(
                &client,
                "SearchContacts",
                &("cuenta", "a b c d e f g h i", "", 0u32),
            )
            .await,
            call(&client, "GetContact", &("cuenta", "abc")).await,
            call(&client, "ListAddressBooks", &("../cuenta",)).await,
            call(&client, "ListAddressBooks", &("desconocida",)).await,
        ];
        for result in &results {
            assert_eq!(error_name(result), INVALID_ARGS);
        }
        assert_eq!(api.access.permissions.calls(), 0);
    }

    /// Monta un conflicto de contactos en la cuenta, con la copia del servidor
    /// ya traída, como lo dejaría el empuje contra un `412`.
    async fn with_a_conflict(api: &Api) {
        api.manager
            .with_store("cuenta", |store| {
                let book = store
                    .upsert_address_books(&[("https://x/a/".into(), "A".into())])?
                    .remove(0);
                store.enqueue_contact_put(&book, &row("https://x/a/c.vcf", "Mía", "yo@x.com"))?;
                let op = store.pending_ops(CONTACTS_AREA)?.remove(0);
                store.mark_conflict(&op, "cambió en el servidor")?;
                let op = store.pending_ops(CONTACTS_AREA)?.remove(0);
                store.store_server_copy(
                    op.id,
                    op.revision,
                    Some("\"srv\""),
                    b"BEGIN:VCARD servidor",
                )?;
                Ok(())
            })
            .await
            .unwrap();
    }

    /// `ListConflicts`/`GetConflict` piden el permiso de lectura del área y
    /// **antes** validan los argumentos: un área o un id mal formados son
    /// `InvalidArgs` sin abrir ningún diálogo. Con permiso, listan el conflicto y
    /// devuelven la comparación local/servidor.
    #[tokio::test]
    async fn los_conflictos_se_listan_y_se_detallan_con_permiso() {
        let mut api = Api::new(
            "api-conflictos",
            vec![with_contacts("cuenta")],
            Answer::Allow,
        )
        .await;
        with_a_conflict(&api).await;
        let (client, _service) = api.client(":1.7").await;

        // Un área sin cola, o un id que no es un número: InvalidArgs, sin preguntar.
        assert_eq!(
            error_name(&call(&client, "ListConflicts", &("cuenta", "email")).await),
            INVALID_ARGS
        );
        assert_eq!(
            error_name(&call(&client, "GetConflict", &("cuenta", "email", "1")).await),
            INVALID_ARGS
        );
        assert_eq!(
            error_name(&call(&client, "GetConflict", &("cuenta", "contacts", "abc")).await),
            INVALID_ARGS
        );
        assert_eq!(
            api.access.permissions.calls(),
            0,
            "un argumento malo no abre diálogo"
        );

        // Con permiso: el conflicto se lista con su resumen y su copia del servidor.
        let listed: serde_json::Value = serde_json::from_str(
            &call(&client, "ListConflicts", &("cuenta", "contacts"))
                .await
                .unwrap(),
        )
        .unwrap();
        let items = listed["items"].as_array().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["op"], "put");
        assert_eq!(items[0]["summary"], "Mía");
        assert_eq!(items[0]["has_server_copy"], true);
        let id = items[0]["id"].as_str().unwrap().to_string();

        // Y la comparación trae la mía y la del servidor.
        let detail: serde_json::Value = serde_json::from_str(
            &call(&client, "GetConflict", &("cuenta", "contacts", id.as_str()))
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(detail["local"].as_str().unwrap().contains("Mía"));
        assert_eq!(detail["server"], "BEGIN:VCARD servidor");
        assert_eq!(detail["server_etag"], "\"srv\"");
        assert_eq!(detail["server_unavailable"], false);
    }

    /// Sin el permiso de lectura del área, la superficie de conflicto —que
    /// expone datos privados— contesta `AccessDenied` y ningún dato.
    #[tokio::test]
    async fn los_conflictos_sin_permiso_dan_access_denied() {
        let mut api = Api::new(
            "api-conflictos-neg",
            vec![with_contacts("cuenta")],
            Answer::Deny,
        )
        .await;
        let (client, _service) = api.client(":1.7").await;
        assert_eq!(
            error_name(&call(&client, "ListConflicts", &("cuenta", "contacts")).await),
            ACCESS_DENIED
        );
        assert_eq!(
            error_name(&call(&client, "GetConflict", &("cuenta", "contacts", "1")).await),
            ACCESS_DENIED
        );
    }

    /// **Candado del foco #2 — un `id` no cruza de área.** Los `id` locales son
    /// autoincrement por tabla, así que un contacto y un evento pueden tener el
    /// mismo número. `GetConflict` con un área trae el objeto **de esa área**, no
    /// el de la otra con el mismo id.
    #[tokio::test]
    async fn get_conflict_no_cruza_de_area_con_el_mismo_id() {
        let mut both = with_contacts("cuenta");
        both.capabilities.push("calendar".into());
        let mut api = Api::new("api-conflictos-id", vec![both], Answer::Allow).await;
        api.manager
            .with_store("cuenta", |store| {
                // Contacto en conflicto: id 1 en `contacts`.
                let book = store
                    .upsert_address_books(&[("https://x/a/".into(), "A".into())])?
                    .remove(0);
                store.enqueue_contact_put(&book, &row("https://x/a/c.vcf", "Contacto", "c@x.com"))?;
                let op = store.pending_ops(CONTACTS_AREA)?.remove(0);
                store.mark_conflict(&op, "chocó")?;
                // Evento en conflicto: id 1 en `calendar_objects`.
                let cal = calendar(store, "https://x/c/");
                let w = window();
                let raw = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:e1\r\nSUMMARY:Evento\r\n\
                           DTSTART:20260926T120000Z\r\nDURATION:PT1H\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
                store.apply_calendar_objects(
                    &cal,
                    &[ObjectOp::Upsert(object("https://x/c/e.ics", raw, w))],
                    w,
                    None,
                    crate::store::calendar::CalendarRoom::UNLIMITED,
                )?;
                store.enqueue_calendar_put(&cal, &object("https://x/c/e.ics", raw, w), w)?;
                let op = store.pending_ops(CALENDAR_AREA)?.remove(0);
                store.mark_conflict(&op, "chocó")?;
                Ok(())
            })
            .await
            .unwrap();
        let (client, _service) = api.client(":1.7").await;

        // El id 1 del calendario es el evento; el id 1 de contactos, el contacto.
        let event: serde_json::Value = serde_json::from_str(
            &call(&client, "GetConflict", &("cuenta", "calendar", "1"))
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(event["local"].as_str().unwrap().contains("BEGIN:VEVENT"));
        let contact: serde_json::Value = serde_json::from_str(
            &call(&client, "GetConflict", &("cuenta", "contacts", "1"))
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(contact["local"].as_str().unwrap().contains("BEGIN:VCARD"));
    }

    /// **Candado del foco #2 — el área se ata a la cuenta.** Pedir conflictos de
    /// calendario de una cuenta que sólo tiene contactos es `InvalidArgs` (la
    /// cuenta no tiene esa área), **antes** de abrir ningún diálogo.
    #[tokio::test]
    async fn los_conflictos_de_un_area_que_la_cuenta_no_tiene_no_preguntan() {
        let mut api = Api::new(
            "api-conflictos-area",
            vec![with_contacts("cuenta")],
            Answer::Allow,
        )
        .await;
        let (client, _service) = api.client(":1.7").await;
        assert_eq!(
            error_name(&call(&client, "ListConflicts", &("cuenta", "calendar")).await),
            INVALID_ARGS
        );
        assert_eq!(
            error_name(&call(&client, "GetConflict", &("cuenta", "calendar", "1")).await),
            INVALID_ARGS
        );
        assert_eq!(
            api.access.permissions.calls(),
            0,
            "una cuenta sin el área no abre diálogo"
        );
    }

    /// `ResolveConflict` **valida los argumentos antes de preguntar nada** y
    /// **autoriza antes de actuar**: un `area`, `id` o `choice` mal formados son
    /// `InvalidArgs` sin abrir diálogo, y sin permiso contesta `AccessDenied`
    /// dejando el conflicto intacto.
    #[tokio::test]
    async fn resolver_un_conflicto_autoriza_antes_de_actuar() {
        let mut api = Api::new(
            "api-resolver-neg",
            vec![with_contacts("cuenta")],
            Answer::Deny,
        )
        .await;
        with_a_conflict(&api).await;
        let (client, _service) = api.client(":1.7").await;

        // Argumentos malos: InvalidArgs, antes de preguntar.
        for bad in [
            ("cuenta", "email", "1", "keep_local"),
            ("cuenta", "contacts", "abc", "keep_local"),
            ("cuenta", "contacts", "1", "lo-que-sea"),
        ] {
            assert_eq!(
                error_name(&call(&client, "ResolveConflict", &bad).await),
                INVALID_ARGS
            );
        }
        assert_eq!(
            api.access.permissions.calls(),
            0,
            "un argumento malo no abre diálogo"
        );

        // Sin permiso: AccessDenied, y el conflicto sigue intacto.
        assert_eq!(
            error_name(
                &call(
                    &client,
                    "ResolveConflict",
                    &("cuenta", "contacts", "1", "take_server")
                )
                .await
            ),
            ACCESS_DENIED
        );
        let still = api
            .manager
            .read("cuenta", |c| {
                conflict_read::list_conflicts(c, CONTACTS_AREA)
            })
            .await
            .unwrap();
        assert_eq!(still.len(), 1, "el conflicto no se tocó sin permiso");
    }

    /// Con permiso, `ResolveConflict` resuelve: `take_server` adopta la copia del
    /// servidor y el conflicto desaparece de la lista.
    #[tokio::test]
    async fn resolver_un_conflicto_con_permiso_lo_resuelve() {
        let mut api = Api::new("api-resolver", vec![with_contacts("cuenta")], Answer::Allow).await;
        with_a_conflict(&api).await;
        let (client, _service) = api.client(":1.7").await;

        let before = api
            .manager
            .read("cuenta", |c| {
                conflict_read::list_conflicts(c, CONTACTS_AREA)
            })
            .await
            .unwrap();
        assert_eq!(before.len(), 1, "el conflicto está antes de resolver");
        let id = before[0].id.clone();

        assert_eq!(
            call(
                &client,
                "ResolveConflict",
                &("cuenta", "contacts", id.as_str(), "take_server")
            )
            .await
            .unwrap(),
            "{}"
        );

        let after = api
            .manager
            .read("cuenta", |c| {
                conflict_read::list_conflicts(c, CONTACTS_AREA)
            })
            .await
            .unwrap();
        assert!(after.is_empty(), "el conflicto se resolvió");
    }

    /// Con el llavero bloqueado, leer da un error que lo dice, y ningún dato.
    #[tokio::test]
    async fn leer_con_el_llavero_bloqueado_da_un_error_claro_y_ningun_dato() {
        let mut api = Api::new(
            "api-bloqueado",
            vec![with_contacts("cuenta")],
            Answer::Allow,
        )
        .await;
        api.with_two_contacts().await;
        let (client, _service) = api.client(":1.7").await;
        api.keys.state().locked = true;

        let result = call(&client, "ListContacts", &("cuenta", "", "", 0u32)).await;
        match &result {
            Err(zbus::Error::MethodError(name, Some(text), _)) => {
                assert!(name.as_str().ends_with(".Failed"));
                assert!(text.contains("llavero está bloqueado"));
            }
            other => panic!("tenía que ser un error del almacén: {}", error_name(other)),
        }
    }

    /// Lo que ve cualquiera de `GetStatus` son códigos: ni cuánto ocupa la
    /// base, ni cuándo se sincronizó, ni ningún texto. Quien tiene
    /// `store.contacts` —una lectura concedida hace menos de 30 s— ve el resto.
    #[tokio::test]
    async fn get_status_sin_permiso_no_lleva_tamano_ni_detalle() {
        let mut api = Api::new("api-estado", vec![with_contacts("cuenta")], Answer::Allow).await;
        let (reader, _s1) = api.client(":1.7").await;
        let (stranger, _s2) = api.client(":1.8").await;
        api.manager
            .set_area_status(
                CONTACTS_AREA,
                "cuenta",
                crate::store::lifecycle::AreaState::Synced,
                "",
            )
            .await;

        let public = status(&stranger).await;
        let account = &public["accounts"][0];
        assert_eq!(account["state"], "open");
        assert_eq!(account["contacts"]["state"], "synced");
        for hidden in ["size_bytes", "detail"] {
            assert!(account.get(hidden).is_none(), "{hidden} no es público");
        }
        for hidden in ["detail", "last_synced_at"] {
            assert!(
                account["contacts"].get(hidden).is_none(),
                "{hidden} no es público"
            );
        }

        call(&reader, "ListAddressBooks", &("cuenta",))
            .await
            .unwrap();
        let full = status(&reader).await;
        assert!(full["accounts"][0]["size_bytes"].as_u64().unwrap() > 0);
        assert!(full["accounts"][0]["contacts"]["last_synced_at"].is_string());
        // El otro sigue viendo lo público.
        assert!(status(&stranger).await["accounts"][0]
            .get("size_bytes")
            .is_none());
        // Y mirar el estado no abrió ningún diálogo.
        assert_eq!(api.access.permissions.calls(), 1);
    }

    /// El `authserv-id` de confianza por el bus: sin configurar contesta cadena
    /// vacía (fail-safe), se guarda recortado y tal cual, vacío lo borra, y una
    /// cuenta que no está se rechaza con `InvalidArgs` (`vasak-mail#101`).
    #[tokio::test]
    async fn el_authserv_id_de_confianza_se_configura_y_se_lee_por_el_bus() {
        let mut api = Api::new(
            "api-authserv",
            vec![account("cuenta", false)],
            Answer::Allow,
        )
        .await;
        let (client, _service) = api.client(":1.7").await;
        assert_eq!(
            call(&client, "GetTrustedAuthservId", &("cuenta",))
                .await
                .unwrap(),
            ""
        );

        call_unit(
            &client,
            "SetTrustedAuthservId",
            &("cuenta", "  MX.Google.com "),
        )
        .await
        .unwrap();
        assert_eq!(
            call(&client, "GetTrustedAuthservId", &("cuenta",))
                .await
                .unwrap(),
            "MX.Google.com"
        );
        assert_eq!(
            api.settings().trusted_authserv_id("cuenta"),
            Some("MX.Google.com")
        );

        call_unit(&client, "SetTrustedAuthservId", &("cuenta", "   "))
            .await
            .unwrap();
        assert_eq!(
            call(&client, "GetTrustedAuthservId", &("cuenta",))
                .await
                .unwrap(),
            ""
        );

        for bad in ["../cuenta", "desconocida"] {
            assert_eq!(
                error_name(&call(&client, "GetTrustedAuthservId", &(bad,)).await),
                INVALID_ARGS
            );
            assert_eq!(
                error_name(
                    &call_unit(&client, "SetTrustedAuthservId", &(bad, "mx.google.com")).await
                ),
                INVALID_ARGS
            );
        }
    }

    /// Configurar el `authserv-id` de confianza pide `store.email` de quien
    /// llama (decide si un `pass` se cree: un proceso sin ese permiso no puede
    /// cambiarlo). Sin el permiso contesta `AccessDenied` y no cambia nada;
    /// **leerlo** no pide permiso (es sólo estado, como `GetStatus`).
    #[tokio::test]
    async fn sin_store_email_no_se_puede_configurar_el_authserv_id_pero_si_leerlo() {
        let mut api = Api::new(
            "api-authserv-neg",
            vec![account("cuenta", false)],
            Answer::Deny,
        )
        .await;
        let (client, _service) = api.client(":1.7").await;

        let result = call_unit(
            &client,
            "SetTrustedAuthservId",
            &("cuenta", "mx.google.com"),
        )
        .await;
        assert_eq!(error_name(&result), ACCESS_DENIED);
        assert_eq!(api.settings().trusted_authserv_id("cuenta"), None);

        // El getter no está gateado: con el permiso negado igual contesta.
        assert_eq!(
            call(&client, "GetTrustedAuthservId", &("cuenta",))
                .await
                .unwrap(),
            ""
        );
        assert_eq!(api.settings().trusted_authserv_id("cuenta"), None);
    }

    async fn anchors_on_bus(client: &zbus::Connection) -> Vec<(String, String, String)> {
        client
            .call_method(
                None::<&str>,
                PATH,
                Some(IFACE),
                "ListSmimeTrustAnchors",
                &("cuenta",),
            )
            .await
            .unwrap()
            .body()
            .deserialize()
            .unwrap()
    }

    async fn bool_call<B>(client: &zbus::Connection, method: &str, body: &B) -> zbus::Result<bool>
    where
        B: serde::Serialize + zbus::zvariant::DynamicType,
    {
        client
            .call_method(None::<&str>, PATH, Some(IFACE), method, body)
            .await?
            .body()
            .deserialize::<bool>()
    }

    /// Las anclas S/MIME por el bus: vacías por omisión, `AddSmimeTrustAnchor`
    /// devuelve `true` la primera vez y `false` con la misma huella,
    /// `ListSmimeTrustAnchors` trae `(huella, Subject, vencimiento)` y
    /// `RemoveSmimeTrustAnchor` la saca.
    #[tokio::test]
    async fn las_anclas_smime_se_agregan_listan_y_quitan_por_el_bus() {
        const CA: &[u8] = include_bytes!("../tests/fixtures/smime/trust/ca.der");
        let mut api = Api::new("api-anclas", vec![account("cuenta", false)], Answer::Allow).await;
        let (client, _service) = api.client(":1.7").await;
        assert!(anchors_on_bus(&client).await.is_empty());

        let cert = CA.to_vec();
        assert!(
            bool_call(&client, "AddSmimeTrustAnchor", &("cuenta", cert.clone()))
                .await
                .unwrap()
        );
        assert!(
            !bool_call(&client, "AddSmimeTrustAnchor", &("cuenta", cert))
                .await
                .unwrap(),
            "la misma huella no se duplica"
        );
        let listed = anchors_on_bus(&client).await;
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].1, "CN=VasakOS Test SMIME Root");
        assert_eq!(listed[0].2, "2046-01-01T00:00:00+00:00");

        assert!(!bool_call(
            &client,
            "RemoveSmimeTrustAnchor",
            &("cuenta", "otra-huella")
        )
        .await
        .unwrap());
        assert!(bool_call(
            &client,
            "RemoveSmimeTrustAnchor",
            &("cuenta", listed[0].0.clone())
        )
        .await
        .unwrap());
        assert!(anchors_on_bus(&client).await.is_empty());
    }

    /// Cambiar las anclas decide qué firmas se creen válidas (anclar el cert de un
    /// atacante fabrica un falso positivo): igual que `SetTrustedAuthservId`, pide
    /// `store.email` de quien llama. Sin permiso, `AccessDenied` y **nada cambia**;
    /// **listarlas** no pide permiso (estado público).
    #[tokio::test]
    async fn sin_store_email_no_se_pueden_cambiar_las_anclas_smime_pero_si_listarlas() {
        const CA: &[u8] = include_bytes!("../tests/fixtures/smime/trust/ca.der");
        let mut api = Api::new(
            "api-anclas-neg",
            vec![account("cuenta", false)],
            Answer::Deny,
        )
        .await;
        let (client, _service) = api.client(":1.7").await;

        let added = bool_call(&client, "AddSmimeTrustAnchor", &("cuenta", CA.to_vec())).await;
        assert_eq!(error_name(&added), ACCESS_DENIED);
        let removed = bool_call(&client, "RemoveSmimeTrustAnchor", &("cuenta", "x")).await;
        assert_eq!(error_name(&removed), ACCESS_DENIED);
        // Listar no está gateado, y no quedó nada guardado.
        assert!(anchors_on_bus(&client).await.is_empty());
    }

    const SMIME_CA: &[u8] = include_bytes!("../tests/fixtures/smime/trust/ca.der");

    /// Una cuenta con un ancla S/MIME sembrada **directo por el manager** (no por
    /// el bus), para que el permiso de `store.email` no quede en el caché de 30 s
    /// por haber agregado el ancla con la llamada gateada.
    async fn api_with_anchor(label: &str, accounts: Vec<broker::Account>, answer: Answer) -> Api {
        let api = Api::new(label, accounts, answer).await;
        assert!(api
            .manager
            .add_smime_trust_anchor("cuenta", SMIME_CA)
            .await
            .unwrap());
        api
    }

    /// Una cuenta de sólo contactos: sin área de correo, y por lo tanto sin anclas.
    fn contacts_only(id: &str) -> broker::Account {
        let mut account = account(id, false);
        account.capabilities = vec!["contacts".into()];
        account
    }

    /// **Vaciar la base se lleva las anclas de confianza S/MIME**, así que pide
    /// `store.email` igual que `AddSmimeTrustAnchor` (`vasak-accounts#198`). Sin el
    /// permiso: `AccessDenied`, y **el ancla sobrevive** (la base no se rehízo).
    #[tokio::test]
    async fn sin_store_email_vaciar_la_base_no_borra_las_anclas_smime() {
        let mut api = api_with_anchor(
            "api-vaciar-neg",
            vec![account("cuenta", false)],
            Answer::Deny,
        )
        .await;
        let (client, _service) = api.client(":1.7").await;
        assert_eq!(anchors_on_bus(&client).await.len(), 1);

        let result = call_unit(&client, "ClearStore", &("cuenta",)).await;
        assert_eq!(error_name(&result), ACCESS_DENIED);
        assert_eq!(
            anchors_on_bus(&client).await.len(),
            1,
            "el ancla tenía que sobrevivir a un ClearStore negado"
        );
    }

    /// Lo mismo para apagar: `SetStoreEnabled(false)` borra la base y las anclas.
    /// Sin `store.email`: `AccessDenied`, el ancla sobrevive y la cuenta sigue
    /// encendida, con su clave en el llavero.
    #[tokio::test]
    async fn sin_store_email_apagar_la_cuenta_no_borra_las_anclas_smime() {
        let mut api = api_with_anchor(
            "api-apagar-neg",
            vec![account("cuenta", false)],
            Answer::Deny,
        )
        .await;
        let (client, _service) = api.client(":1.7").await;
        assert_eq!(anchors_on_bus(&client).await.len(), 1);

        let result = call_unit(&client, "SetStoreEnabled", &("cuenta", false)).await;
        assert_eq!(error_name(&result), ACCESS_DENIED);
        assert_eq!(
            anchors_on_bus(&client).await.len(),
            1,
            "el ancla tenía que sobrevivir a un apagado negado"
        );
        assert_ne!(status(&client).await["accounts"][0]["state"], "disabled");
        assert!(
            !api.keys.state().keys.is_empty(),
            "la clave del llavero no se podía borrar"
        );
    }

    /// Fail-closed: con el servicio de permisos roto para `store.email`, vaciar y
    /// apagar contestan `AccessDenied` y el ancla sobrevive.
    #[tokio::test]
    async fn con_el_servicio_de_permisos_roto_vaciar_y_apagar_fallan_cerrado() {
        let mut api = api_with_anchor(
            "api-reset-roto",
            vec![account("cuenta", false)],
            Answer::Allow,
        )
        .await;
        api.access.permissions.set_for(EMAIL_RESOURCE, Answer::Fail);
        let (client, _service) = api.client(":1.7").await;

        assert_eq!(
            error_name(&call_unit(&client, "ClearStore", &("cuenta",)).await),
            ACCESS_DENIED
        );
        assert_eq!(
            error_name(&call_unit(&client, "SetStoreEnabled", &("cuenta", false)).await),
            ACCESS_DENIED
        );
        assert_eq!(anchors_on_bus(&client).await.len(), 1);
        assert_ne!(status(&client).await["accounts"][0]["state"], "disabled");
    }

    /// Con `store.email` concedido, vaciar procede: la base se rehace vacía y las
    /// anclas se van (es lo que se pide al vaciar).
    #[tokio::test]
    async fn con_store_email_vaciar_la_base_procede_y_rehace_las_anclas() {
        let mut api = api_with_anchor(
            "api-vaciar-ok",
            vec![account("cuenta", false)],
            Answer::Allow,
        )
        .await;
        let (client, _service) = api.client(":1.7").await;
        assert_eq!(anchors_on_bus(&client).await.len(), 1);

        call_unit(&client, "ClearStore", &("cuenta",))
            .await
            .unwrap();
        assert!(anchors_on_bus(&client).await.is_empty());
    }

    /// Con `store.email` concedido, apagar procede: la cuenta queda deshabilitada
    /// y la clave del llavero se borra.
    #[tokio::test]
    async fn con_store_email_apagar_la_cuenta_procede() {
        let mut api = api_with_anchor(
            "api-apagar-ok",
            vec![account("cuenta", false)],
            Answer::Allow,
        )
        .await;
        let (client, _service) = api.client(":1.7").await;

        call_unit(&client, "SetStoreEnabled", &("cuenta", false))
            .await
            .unwrap();
        assert_eq!(status(&client).await["accounts"][0]["state"], "disabled");
        assert!(api.keys.state().keys.is_empty());
    }

    /// Espera, sin dormir a ciegas, a que el servicio de permisos falso haya
    /// recibido al menos `calls` preguntas: la persona ya tiene el diálogo abierto.
    async fn wait_for_prompts(api: &Api, calls: usize) {
        tokio::time::timeout(Duration::from_secs(5), async {
            while api.access.permissions.calls() < calls {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("la pregunta de permiso no llegó");
    }

    /// **Doble `ClearStore` (`vasak-accounts#198`).** Dos `ClearStore` del mismo
    /// llamante comparten el mismo diálogo de `store.email`; mientras la persona lo
    /// mira vence el piso de 10 s y entra el segundo. Con un solo «sí» los dos
    /// salían del diálogo a la vez y los dos vaciaban: el segundo se llevaba la base
    /// de reemplazo que el primero había recreado. Tiene que vaciar **uno solo**; el
    /// otro contesta error (el ciclo de vida de la cuenta ya cambió) y no encola
    /// una segunda vuelta.
    #[tokio::test]
    async fn dos_vaciados_que_esperan_el_mismo_permiso_vacian_una_sola_vez() {
        let mut api = Api::new(
            "api-doble-vaciar",
            vec![account("cuenta", false)],
            Answer::Allow,
        )
        .await;
        let (client, _service) = api.client(":1.7").await;
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        api.access.permissions.0.lock().unwrap().gate = Some(Arc::clone(&gate));

        let first = tokio::spawn({
            let client = client.clone();
            async move { call_unit(&client, "ClearStore", &("cuenta",)).await }
        });
        wait_for_prompts(&api, 1).await;
        // La persona sigue mirando el diálogo y vence el piso de la cuenta.
        api.access
            .clock
            .advance(access::ACCOUNT_FLOOR + Duration::from_secs(1));
        let second = tokio::spawn({
            let client = client.clone();
            async move { call_unit(&client, "ClearStore", &("cuenta",)).await }
        });
        // Barrera: el segundo ya capturó su epoch y se sumó al mismo diálogo en
        // vuelo (dos esperando la misma pregunta). Sin dormir a ciegas.
        tokio::time::timeout(Duration::from_secs(5), async {
            while api.access.access.waiters_in_flight(":1.7", EMAIL_RESOURCE) < 2 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("el segundo vaciado no se sumó al diálogo en vuelo");
        assert_eq!(api.access.permissions.calls(), 1, "una sola pregunta");
        gate.add_permits(100);

        let (first, second) = (first.await.unwrap(), second.await.unwrap());
        let oks = [&first, &second].iter().filter(|r| r.is_ok()).count();
        assert_eq!(
            oks, 1,
            "tenía que vaciar uno solo: primero {first:?}, segundo {second:?}"
        );
        let failed = if first.is_err() { &first } else { &second };
        assert_eq!(
            error_name(failed),
            "org.freedesktop.DBus.Error.Failed",
            "el vaciado tardío es un error, no un `AccessDenied`"
        );
        // Una sola vuelta encolada: la del vaciado que sí ocurrió.
        let mut rounds = 0;
        while api.pending.try_recv().is_ok() {
            rounds += 1;
        }
        assert!(rounds <= 1, "se encolaron {rounds} vueltas");
    }

    /// **Apagado tardío (`vasak-accounts#198`).** Un `SetStoreEnabled(false)` queda
    /// esperando el permiso; mientras, otro llamante enciende la cuenta (recrea la
    /// base). Cuando la persona dice «sí», el apagado ya no es lo que se pidió sobre
    /// esa base: tiene que fallar sin tocar nada, no vaciar la base recién creada ni
    /// guardar `enabled=false`.
    #[tokio::test]
    async fn un_apagado_que_espera_el_permiso_no_borra_la_base_que_un_encendido_recreo() {
        let mut api = Api::new(
            "api-apagado-tardio",
            vec![account("cuenta", false)],
            Answer::Allow,
        )
        .await;
        let (late, _s1) = api.client(":1.7").await;
        let (other, _s2) = api.client(":1.8").await;
        assert!(api.settings().is_enabled("cuenta"));
        assert_ne!(status(&other).await["accounts"][0]["state"], "disabled");
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        api.access.permissions.0.lock().unwrap().gate = Some(Arc::clone(&gate));

        let disable = tokio::spawn({
            let late = late.clone();
            async move { call_unit(&late, "SetStoreEnabled", &("cuenta", false)).await }
        });
        wait_for_prompts(&api, 1).await;
        // Encender no pregunta nada, así que pasa por delante del apagado.
        call_unit(&other, "SetStoreEnabled", &("cuenta", true))
            .await
            .unwrap();
        gate.add_permits(100);

        let result = disable.await.unwrap();
        assert_eq!(
            error_name(&result),
            "org.freedesktop.DBus.Error.Failed",
            "el apagado tardío tenía que fallar: {result:?}"
        );
        assert!(
            api.settings().is_enabled("cuenta"),
            "no se tenía que guardar enabled=false"
        );
        assert_ne!(status(&other).await["accounts"][0]["state"], "disabled");
        assert!(
            !api.keys.state().keys.is_empty(),
            "la clave de la base recreada no se podía borrar"
        );
    }

    /// Una cuenta que perdió el área de correo pero conserva en su base abierta un
    /// ancla S/MIME inerte (`vasak-accounts#198`).
    async fn api_sin_correo_con_ancla(label: &str, answer: Answer) -> Api {
        let api = api_with_anchor(label, vec![account("cuenta", false)], answer).await;
        api.manager
            .accounts_listed(
                listing_from(&Ok(vec![contacts_only("cuenta")])),
                Instant::now() + Duration::from_secs(60),
            )
            .await;
        assert_eq!(
            api.manager.smime_trust_anchors("cuenta").await.unwrap(),
            vec![SMIME_CA.to_vec()],
            "la base abierta tenía que conservar el ancla inerte"
        );
        api
    }

    /// `authorize_store_reset` no pide permiso (no hay área de correo), pero el
    /// almacén exige `store.email` para borrar el ancla: el handler tiene que
    /// pedirlo y reintentar, no contestar `AccessDenied` sin preguntar nada.
    #[tokio::test]
    async fn vaciar_una_cuenta_sin_correo_con_ancla_inerte_pide_store_email_y_procede() {
        let mut api = api_sin_correo_con_ancla("api-ancla-vaciar", Answer::Allow).await;
        let (client, _service) = api.client(":1.7").await;

        let result = call_unit(&client, "ClearStore", &("cuenta",)).await;

        assert!(result.is_ok(), "tenía que proceder: {result:?}");
        assert_eq!(api.access.permissions.calls(), 1, "un solo diálogo");
        assert_eq!(
            api.access.permissions.0.lock().unwrap().asked[0].2,
            EMAIL_RESOURCE
        );
        assert!(
            api.manager
                .smime_trust_anchors("cuenta")
                .await
                .unwrap()
                .is_empty(),
            "la base se rehízo vacía y el ancla se fue"
        );
    }

    #[tokio::test]
    async fn apagar_una_cuenta_sin_correo_con_ancla_inerte_pide_store_email_y_procede() {
        let mut api = api_sin_correo_con_ancla("api-ancla-apagar", Answer::Allow).await;
        let (client, _service) = api.client(":1.7").await;

        let result = call_unit(&client, "SetStoreEnabled", &("cuenta", false)).await;

        assert!(result.is_ok(), "tenía que proceder: {result:?}");
        assert_eq!(api.access.permissions.calls(), 1, "un solo diálogo");
        assert_eq!(
            api.access.permissions.0.lock().unwrap().asked[0].2,
            EMAIL_RESOURCE
        );
        assert_eq!(status(&client).await["accounts"][0]["state"], "disabled");
        assert!(!api.settings().is_enabled("cuenta"));
    }

    /// El mismo caso con el permiso negado: pregunta una vez, `AccessDenied`, y el
    /// ancla sobrevive.
    #[tokio::test]
    async fn sin_store_email_una_cuenta_sin_correo_con_ancla_inerte_no_se_vacia() {
        let mut api = api_sin_correo_con_ancla("api-ancla-negado", Answer::Deny).await;
        let (client, _service) = api.client(":1.7").await;

        let result = call_unit(&client, "ClearStore", &("cuenta",)).await;

        assert_eq!(error_name(&result), ACCESS_DENIED);
        assert_eq!(api.access.permissions.calls(), 1);
        assert_eq!(
            api.manager.smime_trust_anchors("cuenta").await.unwrap(),
            vec![SMIME_CA.to_vec()]
        );
    }

    /// Encender **no** pide `store.email`: crea una base vacía nueva, sin anclas
    /// que perder. Guarda de no-regresión: con el permiso negado, encender anda.
    #[tokio::test]
    async fn encender_la_cuenta_no_pide_store_email() {
        let mut api = Api::new("api-encender", vec![account("cuenta", false)], Answer::Deny).await;
        api.manager
            .set_enabled("cuenta", false, true, None)
            .await
            .unwrap();
        let (client, _service) = api.client(":1.7").await;
        assert_eq!(status(&client).await["accounts"][0]["state"], "disabled");

        call_unit(&client, "SetStoreEnabled", &("cuenta", true))
            .await
            .unwrap();
        assert_ne!(status(&client).await["accounts"][0]["state"], "disabled");
        assert_eq!(
            api.access.permissions.calls(),
            0,
            "encender no tenía que preguntar ningún permiso"
        );
    }

    /// Una cuenta sin área de correo no tiene anclas que proteger: vaciar y apagar
    /// proceden aunque `store.email` esté negado (y ni se pregunta).
    #[tokio::test]
    async fn una_cuenta_sin_correo_vacia_y_apaga_sin_pedir_store_email() {
        let mut api = Api::new(
            "api-sin-correo",
            vec![contacts_only("cuenta")],
            Answer::Deny,
        )
        .await;
        let (client, _service) = api.client(":1.7").await;

        call_unit(&client, "ClearStore", &("cuenta",))
            .await
            .unwrap();
        api.access.clock.advance(access::ACCOUNT_FLOOR);
        call_unit(&client, "SetStoreEnabled", &("cuenta", false))
            .await
            .unwrap();
        assert_eq!(status(&client).await["accounts"][0]["state"], "disabled");
        assert_eq!(api.access.permissions.calls(), 0);
    }

    /// Una cuenta con barra o que no está: `InvalidArgs`. Un DER que no es un
    /// certificado: error. Y nada se guarda.
    #[tokio::test]
    async fn las_anclas_smime_por_el_bus_rechazan_argumentos_invalidos() {
        const CA: &[u8] = include_bytes!("../tests/fixtures/smime/trust/ca.der");
        let mut api = Api::new(
            "api-anclas-inv",
            vec![account("cuenta", false)],
            Answer::Allow,
        )
        .await;
        let (client, _service) = api.client(":1.7").await;

        for bad in ["../cuenta", "desconocida"] {
            assert_eq!(
                error_name(&bool_call(&client, "AddSmimeTrustAnchor", &(bad, CA.to_vec())).await),
                INVALID_ARGS
            );
            assert_eq!(
                error_name(&bool_call(&client, "RemoveSmimeTrustAnchor", &(bad, "x")).await),
                INVALID_ARGS
            );
            let listed = client
                .call_method(
                    None::<&str>,
                    PATH,
                    Some(IFACE),
                    "ListSmimeTrustAnchors",
                    &(bad,),
                )
                .await;
            assert_eq!(error_name(&listed), INVALID_ARGS);
        }
        // Un DER que no es un certificado es `InvalidArgs` y no guarda nada.
        let garbage = bool_call(
            &client,
            "AddSmimeTrustAnchor",
            &("cuenta", b"basura".to_vec()),
        )
        .await;
        assert_eq!(error_name(&garbage), INVALID_ARGS, "dio {garbage:?}");
        assert!(anchors_on_bus(&client).await.is_empty());
    }

    /// Lo que contesta un comando de control que falló es un texto fijo: sin
    /// la ruta de `stores.json` ni nada bajo `$HOME`, que lo leería cualquier
    /// proceso de la sesión.
    #[tokio::test]
    async fn un_error_de_un_comando_no_lleva_rutas() {
        let mut api = Api::new("api-ruta", vec![account("cuenta", false)], Answer::Allow).await;
        let (client, _service) = api.client(":1.7").await;
        // Un directorio donde tendría que estar `stores.json`: leerlo falla, y
        // el error del disco lleva la ruta.
        let settings = api.temp.0.join("stores.json");
        let _ = std::fs::remove_file(&settings);
        std::fs::create_dir_all(settings.join("adentro")).unwrap();

        let result = call_unit(&client, "SetStoreEnabled", &("cuenta", false)).await;
        match &result {
            Err(zbus::Error::MethodError(name, Some(text), _)) => {
                assert!(name.as_str().ends_with(".Failed"));
                let root = api.temp.0.to_string_lossy().to_string();
                assert!(!text.contains(&root), "el texto lleva la ruta del almacén");
                assert!(!text.contains('/'), "el texto lleva una ruta");
            }
            other => panic!("tenía que fallar con Failed: {}", error_name(other)),
        }
    }

    /// El límite por llamante: la llamada de control que pasa el cupo contesta
    /// `LimitsExceeded`; otro nombre tiene el suyo.
    #[tokio::test]
    async fn el_limite_por_llamante_corta_la_llamada_siguiente() {
        let mut api = Api::new("api-limite", vec![account("cuenta", false)], Answer::Allow).await;
        let (client, _s1) = api.client(":1.7").await;
        // Separadas por el piso de la cuenta, para que corte el cupo.
        for _ in 0..access::CONTROL_BURST {
            call_unit(&client, "RequestSync", &("cuenta",))
                .await
                .unwrap();
            api.access.clock.advance(access::SYNC_FLOOR);
        }
        assert_eq!(
            error_name(&call_unit(&client, "RequestSync", &("cuenta",)).await),
            LIMITS_EXCEEDED
        );
        assert_eq!(
            error_name(&call_unit(&client, "ClearStore", &("cuenta",)).await),
            LIMITS_EXCEEDED
        );
        let (other, _s2) = api.client(":1.8").await;
        call_unit(&other, "ClearStore", &("cuenta",)).await.unwrap();
    }

    /// El piso por cuenta, por el bus: un segundo `ClearStore` de otra conexión
    /// dentro de los 10 s contesta `LimitsExceeded`; pasado el piso, entra.
    #[tokio::test]
    async fn vaciar_desde_otra_conexion_respeta_el_piso_por_cuenta() {
        let mut api = Api::new("api-piso", vec![account("cuenta", false)], Answer::Allow).await;
        let (first, _s1) = api.client(":1.7").await;
        let (second, _s2) = api.client(":1.8").await;
        call_unit(&first, "ClearStore", &("cuenta",)).await.unwrap();
        assert_eq!(
            error_name(&call_unit(&second, "ClearStore", &("cuenta",)).await),
            LIMITS_EXCEEDED
        );
        api.access.clock.advance(access::ACCOUNT_FLOOR);
        call_unit(&second, "ClearStore", &("cuenta",))
            .await
            .unwrap();
    }

    /// El piso de `RequestSync`, por el bus: otra conexión que pide una vuelta
    /// de la misma cuenta dentro de los 5 s contesta `LimitsExceeded`, y
    /// pasado el piso entra.
    #[tokio::test]
    async fn pedir_una_vuelta_desde_otra_conexion_respeta_el_piso_de_la_cuenta() {
        let mut api = Api::new(
            "api-piso-vuelta",
            vec![account("cuenta", false)],
            Answer::Allow,
        )
        .await;
        let (first, _s1) = api.client(":1.7").await;
        let (second, _s2) = api.client(":1.8").await;
        call_unit(&first, "RequestSync", &("cuenta",))
            .await
            .unwrap();
        assert_eq!(
            error_name(&call_unit(&second, "RequestSync", &("cuenta",)).await),
            LIMITS_EXCEEDED
        );
        api.access.clock.advance(access::SYNC_FLOOR);
        call_unit(&second, "RequestSync", &("cuenta",))
            .await
            .unwrap();
    }

    async fn next_changed(signals: &mut zbus::MessageStream) -> (String, String, u64) {
        let message = tokio::time::timeout(Duration::from_secs(5), signals.next())
            .await
            .expect("no llegó Changed")
            .unwrap()
            .unwrap();
        message
            .body()
            .deserialize::<(String, String, u64)>()
            .unwrap()
    }

    /// Cada lote que cambió algo sale como `Changed` por el bus, con el área,
    /// la cuenta y la generación; un lote que no cambió nada no sale. Vaciar la
    /// base con los contactos encendidos también avisa.
    #[tokio::test]
    async fn changed_sale_por_el_bus_una_vez_por_lote() {
        let mut api = Api::new("api-changed", vec![with_contacts("cuenta")], Answer::Allow).await;
        let (client, service) = api.client(":1.7").await;
        service.forward_changes(None);
        let rule = zbus::MatchRule::builder()
            .msg_type(zbus::message::Type::Signal)
            .interface(IFACE)
            .unwrap()
            .member("Changed")
            .unwrap()
            .build();
        let mut signals = zbus::MessageStream::for_match_rule(rule, &client, None)
            .await
            .unwrap();
        api.with_two_contacts().await;
        let (area, account_id, first) = next_changed(&mut signals).await;
        assert_eq!((area.as_str(), account_id.as_str()), ("contacts", "cuenta"));

        // Nada cambió: nada sale.
        api.manager
            .with_store("cuenta", |store| {
                store.upsert_address_books(&[("https://x/a/".into(), "Personal".into())])?;
                Ok(())
            })
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(200), signals.next())
                .await
                .is_err(),
            "un lote sin cambios no avisa"
        );

        // Vaciar, con los contactos encendidos.
        call(&client, "ListAddressBooks", &("cuenta",))
            .await
            .unwrap();
        call_unit(&client, "ClearStore", &("cuenta",))
            .await
            .unwrap();
        let (_, _, after_clear) = next_changed(&mut signals).await;
        assert!(after_clear > first, "la base nueva empieza más arriba");
    }

    // ── El calendario ───────────────────────────────────────────────────────

    type Occurrences = (String, String, Vec<String>, String, u32);

    fn occurrences(
        from: &str,
        to: &str,
        calendars: &[&str],
        cursor: &str,
        limit: u32,
    ) -> Occurrences {
        (
            from.into(),
            to.into(),
            calendars.iter().map(|c| c.to_string()).collect(),
            cursor.into(),
            limit,
        )
    }

    fn json(text: &str) -> serde_json::Value {
        serde_json::from_str(text).unwrap()
    }

    /// **Sin permiso, ningún dato del calendario**, en las cuatro lecturas:
    /// `AccessDenied`, el área no se enciende, y se pregunta una sola vez.
    #[tokio::test]
    async fn sin_permiso_ninguna_lectura_del_calendario_devuelve_datos() {
        let mut api = Api::new(
            "api-calendario-negado",
            vec![with_calendar("cuenta", "Trabajo")],
            Answer::Deny,
        )
        .await;
        api.with_calendar_data("cuenta", "c").await;
        let (client, _service) = api.client(":1.7").await;

        let results = [
            call(&client, "ListCalendars", &()).await,
            call(
                &client,
                "ListOccurrences",
                &occurrences("2026-09-01T00:00:00Z", "2026-10-01T00:00:00Z", &[], "", 0),
            )
            .await,
            call(&client, "GetEvent", &("cuenta/1", "")).await,
            call(
                &client,
                "ListTasks",
                &(Vec::<String>::new(), true, "", 0u32),
            )
            .await,
        ];
        for result in &results {
            assert_eq!(error_name(result), ACCESS_DENIED);
        }
        assert_eq!(api.access.permissions.calls(), 1, "el «no» quedó guardado");
        assert!(!api.settings().is_active("cuenta", CALENDAR_AREA));
        assert!(api.calendar_pending.try_recv().is_err());
    }

    /// Con permiso: las cuatro lecturas del calendario, la paginación por el
    /// bus y el área encendida con la primera lectura. Una sola pregunta.
    #[tokio::test]
    async fn con_permiso_se_lee_el_calendario_y_se_enciende_el_area() {
        let mut api = Api::new(
            "api-calendario-lee",
            vec![with_calendar("cuenta", "Trabajo")],
            Answer::Allow,
        )
        .await;
        api.with_calendar_data("cuenta", "c").await;
        let (client, _service) = api.client(":1.7").await;

        let calendars = json(&call(&client, "ListCalendars", &()).await.unwrap());
        assert_eq!(calendars[0]["id"], "cuenta/1");
        assert_eq!(calendars[0]["account_id"], "cuenta");
        assert_eq!(calendars[0]["color"], "#FF0000");
        assert_eq!(
            calendars[0]["components"],
            serde_json::json!(["VEVENT", "VTODO"])
        );
        assert!(api.settings().is_active("cuenta", CALENDAR_AREA));
        assert_eq!(api.calendar_pending.try_recv().unwrap(), "cuenta");

        let range = ("2026-09-14T00:00:00Z", "2026-09-22T00:00:00Z");
        let first = json(
            &call(
                &client,
                "ListOccurrences",
                &occurrences(range.0, range.1, &[], "", 1),
            )
            .await
            .unwrap(),
        );
        assert_eq!(first["items"][0]["title"], "Semanal c-s");
        assert_eq!(first["items"][0]["start"], "2026-09-14T09:00:00+00:00");
        assert_eq!(first["items"][0]["calendar_id"], "cuenta/1");
        assert_eq!(first["truncated"], false);
        let mut titles = vec![first["items"][0]["title"].as_str().unwrap().to_string()];
        let mut cursor = first["next_cursor"].as_str().unwrap().to_string();
        loop {
            let page = json(
                &call(
                    &client,
                    "ListOccurrences",
                    &occurrences(range.0, range.1, &[], &cursor, 1),
                )
                .await
                .unwrap(),
            );
            titles.extend(
                page["items"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|i| i["title"].as_str().unwrap().to_string()),
            );
            match page["next_cursor"].as_str() {
                Some(next) => cursor = next.to_string(),
                None => break,
            }
        }
        assert_eq!(titles, vec!["Semanal c-s", "Suelto c", "Semanal c-s"]);

        let whole = json(
            &call(
                &client,
                "ListOccurrences",
                &occurrences(range.0, range.1, &[], "", 0),
            )
            .await
            .unwrap(),
        );
        // La serie dice que se repite; el suelto no. Ninguno se muestra «una
        // sola vez»: las dos reglas se entendieron.
        assert_eq!(whole["items"][0]["recurring"], true);
        assert_eq!(whole["items"][0]["shown_once"], false);
        assert_eq!(whole["items"][1]["recurring"], false);
        assert_eq!(whole["items"][1]["shown_once"], false);
        let event_id = whole["items"][1]["event_id"].as_str().unwrap().to_string();
        let event = json(
            &call(&client, "GetEvent", &(event_id.as_str(), ""))
                .await
                .unwrap(),
        );
        assert_eq!(event["title"], "Suelto c");
        assert_eq!(event["location"], "Aula 3");
        assert!(event.get("raw_ical").is_none());
        assert!(!event.to_string().contains("https://x/"));

        let weekly_id = whole["items"][0]["event_id"].as_str().unwrap().to_string();
        let occurrence = whole["items"][2]["occurrence_id"]
            .as_str()
            .unwrap()
            .to_string();
        let instance = json(
            &call(
                &client,
                "GetEvent",
                &(weekly_id.as_str(), occurrence.as_str()),
            )
            .await
            .unwrap(),
        );
        assert_eq!(instance["start"], "2026-09-21T09:00:00+00:00");
        assert_eq!(instance["recurrence"]["frequency"], "weekly");
        assert_eq!(
            call(&client, "GetEvent", &("cuenta/999", ""))
                .await
                .unwrap(),
            "null"
        );

        let tasks = json(
            &call(
                &client,
                "ListTasks",
                &(Vec::<String>::new(), false, "", 0u32),
            )
            .await
            .unwrap(),
        );
        let names: Vec<&str> = tasks["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["title"].as_str().unwrap())
            .collect();
        assert_eq!(names, vec!["c-pronto", "c-tarde"]);
        assert_eq!(tasks["items"][0]["due"], "2026-10-01T10:00:00+00:00");
        assert!(tasks["next_cursor"].is_null());

        assert_eq!(
            api.access.permissions.calls(),
            1,
            "una sola pregunta, guardada"
        );
    }

    /// `ListOccurrences` **junta todas las cuentas** con calendario, en orden,
    /// y el filtro por calendario nombra calendarios de cualquiera.
    #[tokio::test]
    async fn las_ocurrencias_juntan_todas_las_cuentas() {
        let mut api = Api::new(
            "api-calendario-cuentas",
            vec![
                with_calendar("cuenta", "Trabajo"),
                with_calendar("otra", "Casa"),
            ],
            Answer::Allow,
        )
        .await;
        api.with_calendar_data("cuenta", "c").await;
        api.with_calendar_data("otra", "o").await;
        let (client, _service) = api.client(":1.7").await;
        let range = ("2026-09-14T00:00:00Z", "2026-09-16T00:00:00Z");

        let all = json(
            &call(
                &client,
                "ListOccurrences",
                &occurrences(range.0, range.1, &[], "", 0),
            )
            .await
            .unwrap(),
        );
        let seen: Vec<(String, String)> = all["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| {
                (
                    i["start"].as_str().unwrap().to_string(),
                    i["event_id"].as_str().unwrap().to_string(),
                )
            })
            .collect();
        assert_eq!(
            seen,
            vec![
                ("2026-09-14T09:00:00+00:00".into(), "cuenta/1".into()),
                ("2026-09-14T09:00:00+00:00".into(), "otra/1".into()),
                ("2026-09-15T12:00:00+00:00".into(), "cuenta/2".into()),
                ("2026-09-15T12:00:00+00:00".into(), "otra/2".into()),
            ]
        );
        // El detalle del diálogo nombra las dos cuentas.
        assert!(api.settings().is_active("otra", CALENDAR_AREA));

        let only = json(
            &call(
                &client,
                "ListOccurrences",
                &occurrences(range.0, range.1, &["otra/1"], "", 0),
            )
            .await
            .unwrap(),
        );
        assert_eq!(only["items"].as_array().unwrap().len(), 2);
        assert!(only["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|i| i["calendar_id"] == "otra/1"));
    }

    /// Un argumento del calendario que no se entiende es `InvalidArgs` antes
    /// de preguntar nada.
    #[tokio::test]
    async fn un_argumento_invalido_del_calendario_no_llega_a_preguntar() {
        let mut api = Api::new(
            "api-calendario-args",
            vec![with_calendar("cuenta", "Trabajo")],
            Answer::Allow,
        )
        .await;
        let (client, _service) = api.client(":1.7").await;
        let many: Vec<String> = (1..=101).map(|i| format!("cuenta/{i}")).collect();
        let results = [
            call(
                &client,
                "ListOccurrences",
                &occurrences("ayer", "hoy", &[], "", 0),
            )
            .await,
            call(
                &client,
                "ListOccurrences",
                &occurrences("2026-10-01T00:00:00Z", "2026-09-01T00:00:00Z", &[], "", 0),
            )
            .await,
            call(
                &client,
                "ListOccurrences",
                &occurrences("2026-01-01T00:00:00Z", "2027-06-01T00:00:00Z", &[], "", 0),
            )
            .await,
            call(
                &client,
                "ListOccurrences",
                &occurrences(
                    "2026-09-01T00:00:00Z",
                    "2026-10-01T00:00:00Z",
                    &["1"],
                    "",
                    0,
                ),
            )
            .await,
            call(
                &client,
                "ListOccurrences",
                &occurrences(
                    "2026-09-01T00:00:00Z",
                    "2026-10-01T00:00:00Z",
                    &[],
                    "basura",
                    0,
                ),
            )
            .await,
            call(
                &client,
                "ListOccurrences",
                &(
                    "2026-09-01T00:00:00Z".to_string(),
                    "2026-10-01T00:00:00Z".to_string(),
                    many,
                    String::new(),
                    0u32,
                ),
            )
            .await,
            call(&client, "GetEvent", &("1", "")).await,
            call(&client, "GetEvent", &("cuenta/1", "mañana")).await,
            call(&client, "GetEvent", &("desconocida/1", "")).await,
            call(
                &client,
                "ListTasks",
                &(vec!["../x/1".to_string()], false, "", 0u32),
            )
            .await,
            call(
                &client,
                "ListTasks",
                &(Vec::<String>::new(), false, "x", 0u32),
            )
            .await,
        ];
        for result in &results {
            assert_eq!(error_name(result), INVALID_ARGS);
        }
        assert_eq!(api.access.permissions.calls(), 0);
    }

    /// Sin ninguna cuenta con calendario no se pregunta nada: no hay nada que
    /// leer ni que encender.
    #[tokio::test]
    async fn sin_cuentas_con_calendario_no_se_pregunta_nada() {
        let mut api = Api::new(
            "api-calendario-vacio",
            vec![account("cuenta", false)],
            Answer::Deny,
        )
        .await;
        let (client, _service) = api.client(":1.7").await;
        assert_eq!(call(&client, "ListCalendars", &()).await.unwrap(), "[]");
        let empty = json(
            &call(
                &client,
                "ListOccurrences",
                &occurrences("2026-09-01T00:00:00Z", "2026-10-01T00:00:00Z", &[], "", 0),
            )
            .await
            .unwrap(),
        );
        assert!(empty["items"].as_array().unwrap().is_empty());
        assert_eq!(api.access.permissions.calls(), 0);
    }

    /// Con el llavero bloqueado, leer el calendario da un error que lo dice.
    #[tokio::test]
    async fn leer_el_calendario_con_el_llavero_bloqueado_da_un_error_claro() {
        let mut api = Api::new(
            "api-calendario-bloqueado",
            vec![with_calendar("cuenta", "Trabajo")],
            Answer::Allow,
        )
        .await;
        api.with_calendar_data("cuenta", "c").await;
        let (client, _service) = api.client(":1.7").await;
        api.keys.state().locked = true;
        let result = call(
            &client,
            "ListOccurrences",
            &occurrences("2026-09-01T00:00:00Z", "2026-10-01T00:00:00Z", &[], "", 0),
        )
        .await;
        match &result {
            Err(zbus::Error::MethodError(name, Some(text), _)) => {
                assert!(name.as_str().ends_with(".Failed"));
                assert!(text.contains("llavero está bloqueado"));
            }
            other => panic!("tenía que ser un error del almacén: {}", error_name(other)),
        }
    }

    /// **`GetStatus` con sólo `store.calendar`** muestra el detalle de la
    /// cuenta y el del calendario —no el de los contactos—; sin nada, la parte
    /// pública.
    #[tokio::test]
    async fn get_status_con_solo_el_calendario_muestra_el_detalle_de_la_cuenta() {
        let mut both = with_calendar("cuenta", "Trabajo");
        both.capabilities.push("contacts".into());
        let mut api = Api::new("api-estado-calendario", vec![both], Answer::Allow).await;
        let (reader, _s1) = api.client(":1.7").await;
        let (stranger, _s2) = api.client(":1.8").await;
        for area in SYNCED_AREAS {
            api.manager
                .set_area_status(
                    area,
                    "cuenta",
                    crate::store::lifecycle::AreaState::Synced,
                    "",
                )
                .await;
        }

        let public = status(&stranger).await;
        let account = &public["accounts"][0];
        assert_eq!(account["calendar"]["state"], "synced");
        assert!(account.get("size_bytes").is_none());
        assert!(account["calendar"].get("last_synced_at").is_none());

        call(&reader, "ListCalendars", &()).await.unwrap();
        let full = status(&reader).await;
        let account = &full["accounts"][0];
        assert!(account["size_bytes"].as_u64().unwrap() > 0);
        assert_eq!(account["detail"], "");
        assert!(account["calendar"]["last_synced_at"].is_string());
        assert!(
            account["contacts"].get("last_synced_at").is_none(),
            "el de los contactos pide store.contacts"
        );
        assert!(status(&stranger).await["accounts"][0]
            .get("size_bytes")
            .is_none());
        assert_eq!(api.access.permissions.calls(), 1);
    }

    /// `RequestSync` que encendería el calendario pide `store.calendar`: sin
    /// permiso no enciende nada; con permiso, lo enciende y pide la vuelta.
    #[tokio::test]
    async fn pedir_una_sincronizacion_que_enciende_el_calendario_pide_permiso() {
        let mut api = Api::new(
            "api-calendario-vuelta",
            vec![with_calendar("cuenta", "Trabajo")],
            Answer::Deny,
        )
        .await;
        let (denied, _s1) = api.client(":1.7").await;
        assert_eq!(
            error_name(&call_unit(&denied, "RequestSync", &("cuenta",)).await),
            ACCESS_DENIED
        );
        assert!(!api.settings().is_active("cuenta", CALENDAR_AREA));
        assert!(api.calendar_pending.try_recv().is_err());

        api.access.permissions.set(Answer::Allow);
        api.access.clock.advance(access::SYNC_FLOOR);
        let (allowed, _s2) = api.client(":1.8").await;
        call_unit(&allowed, "RequestSync", &("cuenta",))
            .await
            .unwrap();
        assert_eq!(api.calendar_pending.try_recv().unwrap(), "cuenta");
        assert!(api.settings().is_active("cuenta", CALENDAR_AREA));
        assert!(api.pending.try_recv().is_err(), "no tiene contactos");
    }

    /// Una cuenta con las dos áreas: si el permiso de una dice que no y el de
    /// la otra que sí, se enciende la que dijo que sí y no es un error.
    #[tokio::test]
    async fn pedir_una_vuelta_enciende_solo_el_area_que_tiene_permiso() {
        let mut both = with_calendar("cuenta", "Trabajo");
        both.capabilities.push("contacts".into());
        let mut api = Api::new("api-dos-areas", vec![both], Answer::Allow).await;
        api.access
            .permissions
            .set_for(CONTACTS_RESOURCE, Answer::Deny);
        let (client, _s) = api.client(":1.7").await;
        call_unit(&client, "RequestSync", &("cuenta",))
            .await
            .unwrap();
        assert!(api.settings().is_active("cuenta", CALENDAR_AREA));
        assert!(!api.settings().is_active("cuenta", CONTACTS_AREA));
        assert_eq!(api.calendar_pending.try_recv().unwrap(), "cuenta");
        assert!(api.pending.try_recv().is_err());
    }

    /// Un lote del calendario sale como `Changed` con el área `calendar`.
    #[tokio::test]
    async fn changed_del_calendario_sale_por_el_bus() {
        let mut api = Api::new(
            "api-calendario-changed",
            vec![with_calendar("cuenta", "Trabajo")],
            Answer::Allow,
        )
        .await;
        let (client, service) = api.client(":1.7").await;
        service.forward_changes(None);
        let rule = zbus::MatchRule::builder()
            .msg_type(zbus::message::Type::Signal)
            .interface(IFACE)
            .unwrap()
            .member("Changed")
            .unwrap()
            .build();
        let mut signals = zbus::MessageStream::for_match_rule(rule, &client, None)
            .await
            .unwrap();
        api.with_calendar_data("cuenta", "c").await;
        let (area, account_id, _) = next_changed(&mut signals).await;
        assert_eq!((area.as_str(), account_id.as_str()), ("calendar", "cuenta"));
    }

    /// El origen de recordatorios del planificador lee el almacén de las cuentas
    /// con calendario **encendido**, y saltea las apagadas. Es lo que alimenta a
    /// `reminders.rs` (vasak-calendar#11, decisión #6).
    #[tokio::test]
    async fn store_source_lee_solo_las_cuentas_encendidas() {
        use crate::reminders::{ReminderSource, StoreSource};

        let mut api = Api::new(
            "api-reminders-source",
            vec![
                with_calendar("cuenta", "Trabajo"),
                with_calendar("otra", "Casa"),
            ],
            Answer::Allow,
        )
        .await;
        api.with_calendar_data("cuenta", "c").await;
        api.with_calendar_data("otra", "o").await;

        // Sólo se enciende «cuenta»: «otra» tiene datos pero su área está apagada.
        let (client, _service) = api.client(":1.7").await;
        call_unit(&client, "RequestSync", &("cuenta",))
            .await
            .unwrap();
        assert!(api.settings().is_active("cuenta", CALENDAR_AREA));
        assert!(!api.settings().is_active("otra", CALENDAR_AREA));

        let source = StoreSource::new(Arc::clone(&api.manager));
        // Una franja ancha: desde antes de todo hasta bien después (2100).
        let horizon = 4_102_444_800_i64;
        let due = source.due(0, horizon, 100).await;

        assert!(
            !due.is_empty(),
            "no trajo ningún recordatorio de la cuenta encendida"
        );
        assert!(
            due.iter().all(|r| r.account_id == "cuenta"),
            "trajo recordatorios de una cuenta apagada"
        );
        assert!(due
            .iter()
            .all(|r| matches!(r.action.as_str(), "DISPLAY" | "AUDIO")));
        // Ordenados por hora de disparo.
        assert!(due.windows(2).all(|w| w[0].fires_at <= w[1].fires_at));

        // El próximo después de 0 es el primer disparo que trajo, y pasado el
        // horizonte ya no queda ninguno.
        assert_eq!(source.next_after(0).await, Some(due[0].fires_at));
        assert_eq!(source.next_after(horizon).await, None);
    }

    // ── La superficie de escritura que encola (M2, vasak-accounts#88) ─────────
    //
    // Las cuatro escrituras —`PutEvent`, `DeleteEvent`, `PutContact`,
    // `DeleteContact`— por el bus, con el `vasak-permissions` falso y la base de
    // verdad: autorizan antes de actuar, validan antes de tocar nada, no cruzan
    // de colección, escapan lo que les mandan, encolan la op correcta, respetan
    // el cupo por llamante y no filtran el cuerpo en el error.

    use crate::store::calendar::CalendarRoom;
    use crate::store::queue::{PendingKind, PendingOp};

    /// Una cuenta con calendario **y** contactos, para ejercer las cuatro
    /// escrituras sobre la misma cuenta.
    fn with_both(id: &str) -> broker::Account {
        let mut account = with_calendar(id, "Trabajo");
        account.capabilities.push("contacts".into());
        account
    }

    /// El texto del error de D-Bus, para comprobar que es el fijo y que **no**
    /// lleva un pedazo del cuerpo que se mandó.
    fn error_message<T>(result: &zbus::Result<T>) -> String {
        match result {
            Err(zbus::Error::MethodError(_, message, _)) => message.clone().unwrap_or_default(),
            _ => String::new(),
        }
    }

    /// Las ops pendientes de un área, tal como están en la base.
    async fn pending_ops_of(api: &Api, account: &str, area: &'static str) -> Vec<PendingOp> {
        api.manager
            .read_store(account, move |store| store.pending_ops(area))
            .await
            .unwrap()
    }

    /// Cuántas ops pendientes tiene un área.
    async fn pending_count_of(api: &Api, account: &str, area: &'static str) -> i64 {
        api.manager
            .read_store(account, move |store| store.pending_count(area))
            .await
            .unwrap()
    }

    /// Un espectador de la señal `Changed` del objeto.
    async fn changed_stream(client: &zbus::Connection) -> zbus::MessageStream {
        let rule = zbus::MatchRule::builder()
            .msg_type(zbus::message::Type::Signal)
            .interface(IFACE)
            .unwrap()
            .member("Changed")
            .unwrap()
            .build();
        zbus::MessageStream::for_match_rule(rule, client, None)
            .await
            .unwrap()
    }

    /// **Con el permiso en «no», ninguna de las cuatro escrituras actúa**:
    /// contestan `AccessDenied`, no encolan nada, no avisan por `Changed` y no
    /// encienden el área. La autorización va antes de encolar.
    #[tokio::test]
    async fn ninguna_escritura_actua_sin_permiso() {
        let mut api = Api::new("api-write-deny", vec![with_both("cuenta")], Answer::Deny).await;
        // La base ya tiene un calendario y una libreta: si una escritura
        // actuara pese al «no», la cola dejaría de estar vacía.
        let (cal_id, book_id) = api
            .manager
            .with_store("cuenta", |store| {
                let cal = calendar(store, "https://x/a/");
                let book = store
                    .upsert_address_books(&[("https://x/b/".into(), "Personal".into())])?
                    .remove(0);
                Ok((cal.id, book.id))
            })
            .await
            .unwrap();
        let (client, service) = api.client(":1.7").await;
        service.forward_changes(None);
        let mut signals = changed_stream(&client).await;

        let denied = [
            (
                "PutEvent",
                call(
                    &client,
                    "PutEvent",
                    &("cuenta", cal_id.to_string(), "{\"summary\":\"x\"}", ""),
                )
                .await,
            ),
            (
                "DeleteEvent",
                call(&client, "DeleteEvent", &("cuenta", "1", "")).await,
            ),
            (
                "PutContact",
                call(
                    &client,
                    "PutContact",
                    &("cuenta", book_id.to_string(), "{\"full_name\":\"x\"}", ""),
                )
                .await,
            ),
            (
                "DeleteContact",
                call(&client, "DeleteContact", &("cuenta", "1", "")).await,
            ),
        ];
        for (method, result) in &denied {
            assert_eq!(error_name(result), ACCESS_DENIED, "{method} sin permiso");
        }

        assert_eq!(pending_count_of(&api, "cuenta", CALENDAR_AREA).await, 0);
        assert_eq!(pending_count_of(&api, "cuenta", CONTACTS_AREA).await, 0);
        assert!(!api.settings().is_active("cuenta", CALENDAR_AREA));
        assert!(!api.settings().is_active("cuenta", CONTACTS_AREA));
        assert!(
            tokio::time::timeout(Duration::from_millis(200), signals.next())
                .await
                .is_err(),
            "una escritura negada no avisa por Changed"
        );
    }

    /// El color que tiene un calendario en la base local.
    async fn local_color_of(api: &Api, account: &str, calendar_id: i64) -> Option<String> {
        api.manager
            .read_store(account, move |store| {
                Ok(store
                    .connection()
                    .query_row(
                        "SELECT color FROM calendars WHERE id = ?1",
                        [calendar_id],
                        |row| row.get::<_, Option<String>>(0),
                    )
                    .unwrap())
            })
            .await
            .unwrap()
    }

    /// `SetCalendarColor` con un color válido **encola**: contesta `{}`, el color
    /// local cambia en el acto y queda una op `set_color` sobre el calendario.
    #[tokio::test]
    async fn set_calendar_color_encola_el_color() {
        let mut api = Api::new("api-color-ok", vec![with_both("cuenta")], Answer::Allow).await;
        let cal_id = api
            .manager
            .with_store("cuenta", |store| Ok(calendar(store, "https://x/a/").id))
            .await
            .unwrap();
        let (client, _service) = api.client(":1.7").await;

        for color in ["#112233", "#aabbcc80"] {
            let result = call(
                &client,
                "SetCalendarColor",
                &("cuenta", cal_id.to_string(), color),
            )
            .await;
            assert_eq!(result.unwrap(), "{}", "{color}");
            assert_eq!(
                local_color_of(&api, "cuenta", cal_id).await.as_deref(),
                Some(color)
            );
        }

        let ops = pending_ops_of(&api, "cuenta", CALENDAR_AREA).await;
        assert_eq!(ops.len(), 1, "la última pisa a la anterior");
        assert_eq!(ops[0].kind, PendingKind::SetColor);
        assert_eq!(ops[0].object_href, "https://x/a/");
        assert_eq!(ops[0].payload.as_deref(), Some(b"#aabbcc80".as_slice()));
    }

    /// **Un color inválido se rechaza antes de tocar nada**: `InvalidArgs`, ni
    /// pregunta por el permiso, ni encola, ni cambia el color local.
    #[tokio::test]
    async fn set_calendar_color_con_un_color_invalido_no_toca_nada() {
        let mut api = Api::new("api-color-bad", vec![with_both("cuenta")], Answer::Allow).await;
        let (cal_id, before) = api
            .manager
            .with_store("cuenta", |store| {
                let cal = calendar(store, "https://x/a/");
                let color: Option<String> = store
                    .connection()
                    .query_row("SELECT color FROM calendars WHERE id = ?1", [cal.id], |r| {
                        r.get(0)
                    })
                    .unwrap();
                Ok((cal.id, color))
            })
            .await
            .unwrap();
        let (client, _service) = api.client(":1.7").await;

        for bad in [
            "",
            "rojo",
            "112233",
            "#FFF",
            "#GGGGGG",
            "#1122334",
            "#112233</a:calendar-color>",
        ] {
            let result = call(
                &client,
                "SetCalendarColor",
                &("cuenta", cal_id.to_string(), bad),
            )
            .await;
            assert_eq!(error_name(&result), INVALID_ARGS, "{bad:?}");
        }

        assert_eq!(api.access.permissions.calls(), 0, "no se pidió permiso");
        assert_eq!(pending_count_of(&api, "cuenta", CALENDAR_AREA).await, 0);
        assert_eq!(local_color_of(&api, "cuenta", cal_id).await, before);
    }

    /// Sin permiso, `SetCalendarColor` no actúa; y un calendario que no existe es
    /// `InvalidArgs` sin dejar una op.
    #[tokio::test]
    async fn set_calendar_color_sin_permiso_o_sin_calendario_no_encola() {
        let mut api = Api::new("api-color-deny", vec![with_both("cuenta")], Answer::Deny).await;
        let cal_id = api
            .manager
            .with_store("cuenta", |store| Ok(calendar(store, "https://x/a/").id))
            .await
            .unwrap();
        let (client, _service) = api.client(":1.7").await;
        let result = call(
            &client,
            "SetCalendarColor",
            &("cuenta", cal_id.to_string(), "#112233"),
        )
        .await;
        assert_eq!(error_name(&result), ACCESS_DENIED);
        assert_eq!(pending_count_of(&api, "cuenta", CALENDAR_AREA).await, 0);
        assert_ne!(
            local_color_of(&api, "cuenta", cal_id).await.as_deref(),
            Some("#112233")
        );

        let mut api = Api::new("api-color-nocal", vec![with_both("cuenta")], Answer::Allow).await;
        let (client, _service) = api.client(":1.7").await;
        let result = call(&client, "SetCalendarColor", &("cuenta", "999", "#112233")).await;
        assert_eq!(error_name(&result), INVALID_ARGS);
        assert_eq!(pending_count_of(&api, "cuenta", CALENDAR_AREA).await, 0);
    }

    /// **La validación de los identificadores va antes del permiso y de la
    /// base**: con un `account_id` con barra y con uno bien formado pero
    /// inexistente, `PutEvent` contesta `InvalidArgs` sin preguntar por el
    /// permiso y sin abrir ninguna base nueva.
    #[tokio::test]
    async fn la_validacion_va_antes_del_permiso_y_de_la_base() {
        let mut api = Api::new(
            "api-write-validate",
            vec![with_both("cuenta")],
            Answer::Allow,
        )
        .await;
        let (client, _service) = api.client(":1.7").await;
        let opened_before = api.keys.state().stored.len();

        // El primero con barra, el segundo bien formado pero inexistente.
        for (i, account) in ["../x", "desconocida"].into_iter().enumerate() {
            let result = call(
                &client,
                "PutEvent",
                &(account, "1", "{\"summary\":\"x\"}", ""),
            )
            .await;
            assert_eq!(error_name(&result), INVALID_ARGS, "caso {i}");
        }

        assert_eq!(
            api.access.permissions.calls(),
            0,
            "no se preguntó por ningún permiso"
        );
        assert_eq!(
            api.keys.state().stored.len(),
            opened_before,
            "no se abrió ninguna base para esos identificadores"
        );
    }

    /// **Una escritura no cruza de colección.** Editar un evento de un
    /// calendario diciendo que es de otro, o borrar «un evento» que en realidad
    /// es un contacto, se rechaza; y lo mismo del lado de los contactos. Nada de
    /// esto encola una op.
    #[tokio::test]
    async fn una_escritura_no_cruza_de_coleccion() {
        let mut api = Api::new(
            "api-write-iso",
            vec![with_both("ev"), with_both("con")],
            Answer::Allow,
        )
        .await;

        // Cuenta «ev»: dos calendarios con un evento en el A, y dos contactos
        // —así hay un id de contacto (el segundo) que no es de ningún evento—.
        let (cal_b, event_id, a_contact_id) = api
            .manager
            .with_store("ev", |store| {
                let a = calendar(store, "https://x/ea/");
                let b = calendar(store, "https://x/eb/");
                let w = window();
                let raw = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:ev1\r\n\
                           SUMMARY:Uno\r\nDTSTART:20260915T120000Z\r\n\
                           END:VEVENT\r\nEND:VCALENDAR\r\n";
                store.apply_calendar_objects(
                    &a,
                    &[ObjectOp::Upsert(object("https://x/ea/1.ics", raw, w))],
                    w,
                    None,
                    CalendarRoom::UNLIMITED,
                )?;
                let event_id = store
                    .object_id_by_href(a.id, "https://x/ea/1.ics")?
                    .unwrap();
                let book = store
                    .upsert_address_books(&[("https://x/ebk/".into(), "Personal".into())])?
                    .remove(0);
                store.apply_contacts(
                    &book,
                    &[
                        ContactOp::Upsert(row("https://x/ebk/1.vcf", "Ana", "a@x.com")),
                        ContactOp::Upsert(row("https://x/ebk/2.vcf", "Beto", "b@x.com")),
                    ],
                    None,
                    u64::MAX,
                )?;
                let a_contact_id = store
                    .contact_id_by_href(book.id, "https://x/ebk/2.vcf")?
                    .unwrap();
                Ok((b.id, event_id, a_contact_id))
            })
            .await
            .unwrap();

        // Cuenta «con»: dos libretas con un contacto en la A, y dos eventos
        // —así hay un id de evento (el segundo) que no es de ningún contacto—.
        let (book_b, contact_id, an_event_id) = api
            .manager
            .with_store("con", |store| {
                let a = store
                    .upsert_address_books(&[("https://x/ca/".into(), "A".into())])?
                    .remove(0);
                let b = store
                    .upsert_address_books(&[("https://x/cb/".into(), "B".into())])?
                    .remove(0);
                store.apply_contacts(
                    &a,
                    &[ContactOp::Upsert(row(
                        "https://x/ca/1.vcf",
                        "Cora",
                        "c@x.com",
                    ))],
                    None,
                    u64::MAX,
                )?;
                let contact_id = store
                    .contact_id_by_href(a.id, "https://x/ca/1.vcf")?
                    .unwrap();
                let cal = calendar(store, "https://x/cc/");
                let w = window();
                let event = |uid: &str| {
                    format!(
                        "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:{uid}\r\n\
                         SUMMARY:{uid}\r\nDTSTART:20260915T120000Z\r\n\
                         END:VEVENT\r\nEND:VCALENDAR\r\n"
                    )
                };
                store.apply_calendar_objects(
                    &cal,
                    &[
                        ObjectOp::Upsert(object("https://x/cc/1.ics", &event("c1"), w)),
                        ObjectOp::Upsert(object("https://x/cc/2.ics", &event("c2"), w)),
                    ],
                    w,
                    None,
                    CalendarRoom::UNLIMITED,
                )?;
                let an_event_id = store
                    .object_id_by_href(cal.id, "https://x/cc/2.ics")?
                    .unwrap();
                Ok((b.id, contact_id, an_event_id))
            })
            .await
            .unwrap();

        let (client, _service) = api.client(":1.7").await;

        // Editar el evento del calendario A diciendo que es del B: rechazado.
        let payload = format!("{{\"id\":{event_id},\"summary\":\"x\"}}");
        let result = call(
            &client,
            "PutEvent",
            &("ev", cal_b.to_string(), payload.as_str(), "\"1\""),
        )
        .await;
        assert_eq!(error_name(&result), INVALID_ARGS);
        assert!(
            error_message(&result).contains("no es de ese calendario"),
            "{}",
            error_message(&result)
        );

        // Borrar «un evento» cuyo id es el de un contacto: no existe.
        let result = call(
            &client,
            "DeleteEvent",
            &("ev", a_contact_id.to_string(), ""),
        )
        .await;
        assert_eq!(error_name(&result), INVALID_ARGS);
        assert!(
            error_message(&result).contains("el evento no existe"),
            "{}",
            error_message(&result)
        );

        // Lo mismo del lado de los contactos.
        let payload = format!("{{\"id\":{contact_id},\"full_name\":\"x\"}}");
        let result = call(
            &client,
            "PutContact",
            &("con", book_b.to_string(), payload.as_str(), "\"1\""),
        )
        .await;
        assert_eq!(error_name(&result), INVALID_ARGS);
        assert!(
            error_message(&result).contains("no es de esa libreta"),
            "{}",
            error_message(&result)
        );

        let result = call(
            &client,
            "DeleteContact",
            &("con", an_event_id.to_string(), ""),
        )
        .await;
        assert_eq!(error_name(&result), INVALID_ARGS);
        assert!(
            error_message(&result).contains("el contacto no existe"),
            "{}",
            error_message(&result)
        );

        assert_eq!(pending_count_of(&api, "ev", CALENDAR_AREA).await, 0);
        assert_eq!(pending_count_of(&api, "con", CONTACTS_AREA).await, 0);
    }

    /// **Lo que se escribe no inyecta una línea nueva.** Un `SUMMARY` con un
    /// salto de línea y un `DTSTART` pegado queda escapado dentro del valor, sin
    /// una propiedad `DTSTART` nueva; y en la vCard el `NOTE` y el valor de una
    /// relación quedan escapados, y la etiqueta se sanea sin meter un parámetro
    /// ni una línea.
    #[tokio::test]
    async fn una_escritura_no_inyecta_lineas() {
        let mut api = Api::new("api-write-inject", vec![with_both("cuenta")], Answer::Allow).await;
        let (cal_id, book_id) = api
            .manager
            .with_store("cuenta", |store| {
                let cal = calendar(store, "https://x/a/");
                let book = store
                    .upsert_address_books(&[("https://x/b/".into(), "Personal".into())])?
                    .remove(0);
                Ok((cal.id, book.id))
            })
            .await
            .unwrap();
        let (client, _service) = api.client(":1.7").await;

        // iCal: un SUMMARY que intenta abrir un DTSTART con un salto de línea.
        let payload = serde_json::json!({ "summary": "X\r\nDTSTART:19990101T000000Z" }).to_string();
        call(
            &client,
            "PutEvent",
            &("cuenta", cal_id.to_string(), payload.as_str(), ""),
        )
        .await
        .unwrap();
        let ops = pending_ops_of(&api, "cuenta", CALENDAR_AREA).await;
        let ical = String::from_utf8(ops[0].payload.clone().unwrap()).unwrap();
        assert!(
            ical.contains(r"SUMMARY:X\nDTSTART:19990101T000000Z"),
            "el salto no quedó escapado dentro del SUMMARY:\n{ical}"
        );
        assert!(
            !ical.contains("\r\nDTSTART:19990101"),
            "se inyectó una propiedad DTSTART:\n{ical}"
        );

        // vCard: NOTE y el valor de la relación con saltos, y una etiqueta con
        // «;TYPE=x:» que intentaría meter un parámetro.
        let payload = serde_json::json!({
            "full_name": "Zeta",
            "note": "linea1\nlinea2",
            "related": [{ "label": ";TYPE=x:", "value": "otro\npegado" }]
        })
        .to_string();
        call(
            &client,
            "PutContact",
            &("cuenta", book_id.to_string(), payload.as_str(), ""),
        )
        .await
        .unwrap();
        let ops = pending_ops_of(&api, "cuenta", CONTACTS_AREA).await;
        let vcard = String::from_utf8(ops[0].payload.clone().unwrap()).unwrap();
        assert!(
            vcard.contains(r"NOTE:linea1\nlinea2"),
            "la nota no quedó escapada:\n{vcard}"
        );
        assert!(
            vcard.contains(r"otro\npegado"),
            "el valor de la relación no quedó escapado:\n{vcard}"
        );
        assert!(
            !vcard.contains(";TYPE=x:"),
            "la etiqueta cruda sobrevivió, con «;», «=» y «:»:\n{vcard}"
        );
        assert!(
            !vcard.contains("\r\npegado"),
            "el valor inyectó una línea nueva:\n{vcard}"
        );
    }

    /// **La cola guarda la op correcta.** `put` al crear encola un `Put` sin
    /// precondición (`base_etag = None`); `put` al editar, un `Put` con el
    /// `if_match` de precondición; `delete` marca la fila guardada y suma un
    /// `Delete`. Cada lote avisa por `Changed(area, cuenta, generación)`.
    #[tokio::test]
    async fn la_cola_guarda_crear_editar_y_borrar() {
        let mut api = Api::new(
            "api-write-queue",
            vec![with_calendar("cuenta", "Trabajo")],
            Answer::Allow,
        )
        .await;
        let (cal_id, e1_href, e1_id, e2_href, e2_id) = api
            .manager
            .with_store("cuenta", |store| {
                let cal = calendar(store, "https://x/a/");
                let w = window();
                let event = |uid: &str| {
                    format!(
                        "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:{uid}\r\n\
                         SUMMARY:{uid}\r\nDTSTART:20260915T120000Z\r\n\
                         END:VEVENT\r\nEND:VCALENDAR\r\n"
                    )
                };
                store.apply_calendar_objects(
                    &cal,
                    &[
                        ObjectOp::Upsert(object("https://x/a/e1.ics", &event("e1"), w)),
                        ObjectOp::Upsert(object("https://x/a/e2.ics", &event("e2"), w)),
                    ],
                    w,
                    None,
                    CalendarRoom::UNLIMITED,
                )?;
                let e1 = store
                    .object_id_by_href(cal.id, "https://x/a/e1.ics")?
                    .unwrap();
                let e2 = store
                    .object_id_by_href(cal.id, "https://x/a/e2.ics")?
                    .unwrap();
                Ok((
                    cal.id,
                    "https://x/a/e1.ics".to_string(),
                    e1,
                    "https://x/a/e2.ics".to_string(),
                    e2,
                ))
            })
            .await
            .unwrap();

        let (client, service) = api.client(":1.7").await;
        service.forward_changes(None);
        let mut signals = changed_stream(&client).await;

        // Crear: un `Put` sin precondición, para un href que no es ni e1 ni e2.
        call(
            &client,
            "PutEvent",
            &("cuenta", cal_id.to_string(), "{\"summary\":\"Nuevo\"}", ""),
        )
        .await
        .unwrap();
        let (area, account_id, _) = next_changed(&mut signals).await;
        assert_eq!((area.as_str(), account_id.as_str()), ("calendar", "cuenta"));
        let ops = pending_ops_of(&api, "cuenta", CALENDAR_AREA).await;
        let created = ops
            .iter()
            .find(|op| op.object_href != e1_href && op.object_href != e2_href)
            .expect("la creación encoló una op");
        assert_eq!(created.kind, PendingKind::Put);
        assert_eq!(created.base_etag, None, "crear va sin precondición");

        // Editar e1: un `Put` con el `if_match` de precondición. El parche toca
        // `summary`, saca `description` con `null` y fija una fecha con
        // parámetros —así se ejercen las tres formas del parche de texto y de
        // fecha—.
        let payload = format!(
            "{{\"id\":{e1_id},\"summary\":\"Editado\",\"description\":null,\
               \"start\":{{\"value\":\"20270101T120000\",\"params\":[\"TZID=Europe/Madrid\"]}}}}"
        );
        call(
            &client,
            "PutEvent",
            &(
                "cuenta",
                cal_id.to_string(),
                payload.as_str(),
                "\"etag-e1\"",
            ),
        )
        .await
        .unwrap();
        next_changed(&mut signals).await;
        let ops = pending_ops_of(&api, "cuenta", CALENDAR_AREA).await;
        let edited = ops
            .iter()
            .find(|op| op.object_href == e1_href)
            .expect("la edición encoló una op");
        assert_eq!(edited.kind, PendingKind::Put);
        assert_eq!(edited.base_etag.as_deref(), Some("\"etag-e1\""));
        let ical = String::from_utf8(edited.payload.clone().unwrap()).unwrap();
        assert!(
            ical.contains("DTSTART;TZID=Europe/Madrid:20270101T120000"),
            "la fecha con parámetros no se escribió:\n{ical}"
        );

        // Borrar e2: un `Delete`, y la fila guardada marcada «delete».
        call(
            &client,
            "DeleteEvent",
            &("cuenta", e2_id.to_string(), "\"etag-e2\""),
        )
        .await
        .unwrap();
        next_changed(&mut signals).await;
        let ops = pending_ops_of(&api, "cuenta", CALENDAR_AREA).await;
        let deleted = ops
            .iter()
            .find(|op| op.object_href == e2_href)
            .expect("el borrado encoló una op");
        assert_eq!(deleted.kind, PendingKind::Delete);
        let marked: Option<String> = api
            .manager
            .read_store("cuenta", move |store| {
                Ok(store
                    .connection()
                    .query_row(
                        "SELECT pending_op FROM calendar_objects WHERE id = ?1",
                        rusqlite::params![e2_id],
                        |r| r.get::<_, Option<String>>(0),
                    )
                    .unwrap())
            })
            .await
            .unwrap();
        assert_eq!(
            marked.as_deref(),
            Some("delete"),
            "la fila del borrado tiene que quedar marcada hasta confirmar"
        );
    }

    /// **Las tareas se escriben por el bus como los eventos.** `PutTask` crea un
    /// `VTODO` (un `Put` sin precondición, con un crudo que es un `VTODO`) y lo
    /// edita (un `Put` con precondición, fijando el estado y el porcentaje y
    /// subiendo el `SEQUENCE`), y `DeleteTask` marca la fila y suma un `Delete`.
    /// Cada lote avisa por `Changed`. Cubre las dos ramas de `put_task_in_store`
    /// y el camino feliz de `delete_task`.
    #[tokio::test]
    async fn las_tareas_se_crean_editan_y_borran_por_el_bus() {
        let mut api = Api::new(
            "api-write-tasks",
            vec![with_calendar("cuenta", "Trabajo")],
            Answer::Allow,
        )
        .await;
        let (cal_id, t1_href, t1_id) = api
            .manager
            .with_store("cuenta", |store| {
                let cal = calendar(store, "https://x/a/");
                let w = window();
                let todo = "BEGIN:VCALENDAR\r\nBEGIN:VTODO\r\nUID:t1\r\nSUMMARY:Vieja\r\n\
                    DUE:20261001T100000Z\r\nSTATUS:NEEDS-ACTION\r\nEND:VTODO\r\nEND:VCALENDAR\r\n";
                store.apply_calendar_objects(
                    &cal,
                    &[ObjectOp::Upsert(object("https://x/a/t1.ics", todo, w))],
                    w,
                    None,
                    CalendarRoom::UNLIMITED,
                )?;
                let t1 = store
                    .object_id_by_href(cal.id, "https://x/a/t1.ics")?
                    .unwrap();
                Ok((cal.id, "https://x/a/t1.ics".to_string(), t1))
            })
            .await
            .unwrap();

        let (client, service) = api.client(":1.7").await;
        service.forward_changes(None);
        let mut signals = changed_stream(&client).await;

        // Crear: un `Put` sin precondición, para un href que no es t1, y el crudo
        // que se encola es un `VTODO`.
        let payload = serde_json::json!({
            "summary": "Comprar pan",
            "due": { "value": "20261101T090000Z" },
            "status": "NEEDS-ACTION",
            "priority": 2
        })
        .to_string();
        let created_json = call(
            &client,
            "PutTask",
            &("cuenta", cal_id.to_string(), payload.as_str(), ""),
        )
        .await
        .unwrap();
        // La respuesta trae `task_id`, no `event_id`.
        let created_value: serde_json::Value = serde_json::from_str(&created_json).unwrap();
        assert!(
            created_value
                .get("task_id")
                .and_then(|v| v.as_str())
                .is_some(),
            "la respuesta de PutTask lleva task_id: {created_json}"
        );
        let (area, account_id, _) = next_changed(&mut signals).await;
        assert_eq!((area.as_str(), account_id.as_str()), ("calendar", "cuenta"));
        let ops = pending_ops_of(&api, "cuenta", CALENDAR_AREA).await;
        let created = ops
            .iter()
            .find(|op| op.object_href != t1_href)
            .expect("la creación encoló una op");
        assert_eq!(created.kind, PendingKind::Put);
        assert_eq!(created.base_etag, None, "crear va sin precondición");
        let ical = String::from_utf8(created.payload.clone().unwrap()).unwrap();
        assert!(
            ical.contains("BEGIN:VTODO"),
            "el crudo no es un VTODO:\n{ical}"
        );
        assert!(ical.contains("PRIORITY:2"), "{ical}");

        // Editar t1: un `Put` con precondición, que fija el estado y el
        // porcentaje y sube el `SEQUENCE` (no estaba → 1).
        let payload =
            format!("{{\"id\":{t1_id},\"status\":\"COMPLETED\",\"percent_complete\":100}}");
        call(
            &client,
            "PutTask",
            &(
                "cuenta",
                cal_id.to_string(),
                payload.as_str(),
                "\"etag-t1\"",
            ),
        )
        .await
        .unwrap();
        next_changed(&mut signals).await;
        let ops = pending_ops_of(&api, "cuenta", CALENDAR_AREA).await;
        let edited = ops
            .iter()
            .find(|op| op.object_href == t1_href)
            .expect("la edición encoló una op");
        assert_eq!(edited.kind, PendingKind::Put);
        assert_eq!(edited.base_etag.as_deref(), Some("\"etag-t1\""));
        let ical = String::from_utf8(edited.payload.clone().unwrap()).unwrap();
        assert!(ical.contains("STATUS:COMPLETED"), "{ical}");
        assert!(ical.contains("PERCENT-COMPLETE:100"), "{ical}");
        assert!(ical.contains("SEQUENCE:1"), "{ical}");

        // Borrar t1: un `Delete`, y la fila marcada «delete».
        call(
            &client,
            "DeleteTask",
            &("cuenta", t1_id.to_string(), "\"etag-t1\""),
        )
        .await
        .unwrap();
        next_changed(&mut signals).await;
        let ops = pending_ops_of(&api, "cuenta", CALENDAR_AREA).await;
        let deleted = ops
            .iter()
            .find(|op| op.object_href == t1_href)
            .expect("el borrado encoló una op");
        assert_eq!(deleted.kind, PendingKind::Delete);
    }

    /// **Las dos escrituras de tareas autorizan antes de actuar y validan antes
    /// de tocar nada.** Con el permiso en «no», `PutTask` y `DeleteTask`
    /// contestan `AccessDenied` y no encolan; con el permiso en «sí», un estado
    /// desconocido y un porcentaje fuera de rango dan `InvalidArgs` sin encolar y
    /// con el texto fijo —sin un pedazo del cuerpo—.
    #[tokio::test]
    async fn las_escrituras_de_tareas_autorizan_y_validan() {
        // Con el permiso en «no»: ninguna de las dos actúa.
        let mut denied = Api::new(
            "api-task-deny",
            vec![with_calendar("cuenta", "Trabajo")],
            Answer::Deny,
        )
        .await;
        let cal_id = denied
            .manager
            .with_store("cuenta", |store| Ok(calendar(store, "https://x/a/").id))
            .await
            .unwrap();
        let (client, _service) = denied.client(":1.7").await;
        for (method, result) in [
            (
                "PutTask",
                call(
                    &client,
                    "PutTask",
                    &("cuenta", cal_id.to_string(), "{\"summary\":\"x\"}", ""),
                )
                .await,
            ),
            (
                "DeleteTask",
                call(&client, "DeleteTask", &("cuenta", "1", "")).await,
            ),
        ] {
            assert_eq!(error_name(&result), ACCESS_DENIED, "{method} sin permiso");
        }
        assert_eq!(pending_count_of(&denied, "cuenta", CALENDAR_AREA).await, 0);

        // Con el permiso en «sí»: un cuerpo mal formado no toca disco.
        let mut api = Api::new(
            "api-task-validate",
            vec![with_calendar("cuenta", "Trabajo")],
            Answer::Allow,
        )
        .await;
        let cal_id = api
            .manager
            .with_store("cuenta", |store| Ok(calendar(store, "https://x/a/").id))
            .await
            .unwrap();
        let (client, _service) = api.client(":1.7").await;
        for body in [
            "{\"status\":\"ALMOST\"}",
            "{\"percent_complete\":150}",
            "{\"priority\":42}",
        ] {
            let result = call(
                &client,
                "PutTask",
                &("cuenta", cal_id.to_string(), body, ""),
            )
            .await;
            assert_eq!(error_name(&result), INVALID_ARGS, "cuerpo {body}");
            // El texto del error no repite el cuerpo que se mandó.
            assert!(
                !error_message(&result).contains("ALMOST"),
                "el error repitió el cuerpo: {}",
                error_message(&result)
            );
        }
        assert_eq!(pending_count_of(&api, "cuenta", CALENDAR_AREA).await, 0);
    }

    /// Lo mismo del lado de los contactos: `PutContact` crea (un `Put` sin
    /// precondición) y edita (un `Put` con precondición, sacando un campo con
    /// `null` y fijando una relación), y `DeleteContact` marca la fila y suma un
    /// `Delete`. Cubre las dos ramas de `put_contact_in_store` y el camino feliz
    /// de `delete_contact`.
    #[tokio::test]
    async fn la_cola_de_contactos_guarda_crear_editar_y_borrar() {
        let mut api = Api::new(
            "api-write-queue-contacts",
            vec![with_contacts("cuenta")],
            Answer::Allow,
        )
        .await;
        let (book_id, c1_href, c1_id, c2_href, c2_id) = api
            .manager
            .with_store("cuenta", |store| {
                let book = store
                    .upsert_address_books(&[("https://x/a/".into(), "Personal".into())])?
                    .remove(0);
                store.apply_contacts(
                    &book,
                    &[
                        ContactOp::Upsert(row("https://x/a/c1.vcf", "Ana", "ana@x.com")),
                        ContactOp::Upsert(row("https://x/a/c2.vcf", "Beto", "beto@x.com")),
                    ],
                    None,
                    u64::MAX,
                )?;
                let c1 = store
                    .contact_id_by_href(book.id, "https://x/a/c1.vcf")?
                    .unwrap();
                let c2 = store
                    .contact_id_by_href(book.id, "https://x/a/c2.vcf")?
                    .unwrap();
                Ok((
                    book.id,
                    "https://x/a/c1.vcf".to_string(),
                    c1,
                    "https://x/a/c2.vcf".to_string(),
                    c2,
                ))
            })
            .await
            .unwrap();

        let (client, _service) = api.client(":1.7").await;

        // Crear: un `Put` sin precondición, para un href nuevo.
        call(
            &client,
            "PutContact",
            &(
                "cuenta",
                book_id.to_string(),
                "{\"full_name\":\"Nuevo\"}",
                "",
            ),
        )
        .await
        .unwrap();
        let ops = pending_ops_of(&api, "cuenta", CONTACTS_AREA).await;
        let created = ops
            .iter()
            .find(|op| op.object_href != c1_href && op.object_href != c2_href)
            .expect("la creación encoló una op");
        assert_eq!(created.kind, PendingKind::Put);
        assert_eq!(created.base_etag, None, "crear va sin precondición");

        // Editar c1: `Put` con precondición; «note» en `null` se saca y
        // «related» se fija.
        let payload = format!(
            "{{\"id\":{c1_id},\"full_name\":\"Ana María\",\"note\":null,\
               \"related\":[{{\"label\":\"spouse\",\"value\":\"Juan\"}}]}}"
        );
        call(
            &client,
            "PutContact",
            &(
                "cuenta",
                book_id.to_string(),
                payload.as_str(),
                "\"etag-c1\"",
            ),
        )
        .await
        .unwrap();
        let ops = pending_ops_of(&api, "cuenta", CONTACTS_AREA).await;
        let edited = ops
            .iter()
            .find(|op| op.object_href == c1_href)
            .expect("la edición encoló una op");
        assert_eq!(edited.kind, PendingKind::Put);
        assert_eq!(edited.base_etag.as_deref(), Some("\"etag-c1\""));
        let vcard = String::from_utf8(edited.payload.clone().unwrap()).unwrap();
        assert!(
            vcard.contains("RELATED;TYPE=spouse:Juan"),
            "la relación no se escribió:\n{vcard}"
        );

        // Borrar c2: un `Delete`, y la fila guardada marcada «delete».
        call(
            &client,
            "DeleteContact",
            &("cuenta", c2_id.to_string(), "\"etag-c2\""),
        )
        .await
        .unwrap();
        let ops = pending_ops_of(&api, "cuenta", CONTACTS_AREA).await;
        let deleted = ops
            .iter()
            .find(|op| op.object_href == c2_href)
            .expect("el borrado encoló una op");
        assert_eq!(deleted.kind, PendingKind::Delete);
        let marked: Option<String> = api
            .manager
            .read_store("cuenta", move |store| {
                Ok(store
                    .connection()
                    .query_row(
                        "SELECT pending_op FROM contacts WHERE id = ?1",
                        rusqlite::params![c2_id],
                        |r| r.get::<_, Option<String>>(0),
                    )
                    .unwrap())
            })
            .await
            .unwrap();
        assert_eq!(
            marked.as_deref(),
            Some("delete"),
            "la fila del borrado tiene que quedar marcada hasta confirmar"
        );
    }

    /// **El cupo de escritura por llamante corta la ráfaga.** `WRITE_BURST`
    /// escrituras de un mismo nombre único sobre una cuenta pasan; la siguiente
    /// contesta `LimitsExceeded`. Las que pasaron quedaron encoladas.
    #[tokio::test]
    async fn el_cupo_de_escritura_corta_la_rafaga_del_llamante() {
        let mut api = Api::new(
            "api-write-burst",
            vec![with_calendar("cuenta", "Trabajo")],
            Answer::Allow,
        )
        .await;
        let cal_id = api
            .manager
            .with_store("cuenta", |store| Ok(calendar(store, "https://x/a/").id))
            .await
            .unwrap();
        let (client, _service) = api.client(":1.7").await;

        for n in 0..access::WRITE_BURST {
            let payload = format!("{{\"summary\":\"n{n}\"}}");
            call(
                &client,
                "PutEvent",
                &("cuenta", cal_id.to_string(), payload.as_str(), ""),
            )
            .await
            .unwrap_or_else(|e| panic!("la escritura {n} tenía que pasar: {e}"));
        }
        let result = call(
            &client,
            "PutEvent",
            &(
                "cuenta",
                cal_id.to_string(),
                "{\"summary\":\"una de mas\"}",
                "",
            ),
        )
        .await;
        assert_eq!(error_name(&result), LIMITS_EXCEEDED);
        assert_eq!(
            pending_count_of(&api, "cuenta", CALENDAR_AREA).await,
            access::WRITE_BURST as i64,
            "las que pasaron quedaron encoladas; la de más no"
        );
    }

    /// **Un error de una escritura no filtra el cuerpo.** Un JSON roto, un JSON
    /// que no es un objeto y una fecha mal formada contestan `InvalidArgs` con
    /// un texto fijo que no lleva ningún pedazo del cuerpo, sin pánico, y sin
    /// encolar nada.
    #[tokio::test]
    async fn un_error_de_escritura_no_filtra_el_cuerpo() {
        let mut api = Api::new(
            "api-write-error",
            vec![with_calendar("cuenta", "Trabajo")],
            Answer::Allow,
        )
        .await;
        let cal_id = api
            .manager
            .with_store("cuenta", |store| Ok(calendar(store, "https://x/a/").id))
            .await
            .unwrap();
        let (client, _service) = api.client(":1.7").await;

        // Cada cuerpo lleva la marca «SECRETO», que no puede aparecer en el error.
        let cases: [(&str, &str); 3] = [
            ("{\"SECRETO", "el cuerpo no es JSON válido"),
            ("[\"SECRETO\"]", "el cuerpo no es un objeto JSON"),
            (
                "{\"start\":{\"value\":\"SECRETO-19990101\"}}",
                "la fecha no tiene el formato de iCalendar",
            ),
        ];
        for (i, (payload, expected)) in cases.into_iter().enumerate() {
            let result = call(
                &client,
                "PutEvent",
                &("cuenta", cal_id.to_string(), payload, ""),
            )
            .await;
            assert_eq!(error_name(&result), INVALID_ARGS, "caso {i}");
            let message = error_message(&result);
            assert_eq!(message, expected, "el texto no es el fijo para el caso {i}");
            assert!(
                !message.contains("SECRETO"),
                "el error filtró el cuerpo: {message}"
            );
        }
        assert_eq!(pending_count_of(&api, "cuenta", CALENDAR_AREA).await, 0);
    }

    /// El sincronizador con el llavero de verdad encima: el
    /// [`SecretServiceKeys`] de verdad, conectado por una conexión punto a
    /// punto al llavero falso de `key.rs` ([`fake_keyring`]), una base de
    /// verdad con su clave en ese llavero, y el servicio con su espectador de
    /// avisos ya escuchando.
    ///
    /// Es un fixture aparte de [`Api`] a propósito: `Api` usa
    /// [`crate::store::key::fake::FakeKeys`], y con un `KeySource` falso
    /// `watch_keyring` **no se puede probar**, porque no se puede ni escribir:
    /// [`crate::store::key::SecretServiceKeys::lock_changes`] e
    /// `is_from_keyring` son del cliente de verdad de
    /// `org.freedesktop.secrets`, y por eso el impl de [`StoreService`] que los
    /// tiene es el de `SecretServiceKeys` y no el de cualquier `K`.
    struct Watched {
        /// Para que la carpeta de las bases no se borre a mitad de la prueba.
        _temp: TempDir,
        manager: Arc<StoreManager<SecretServiceKeys>>,
        /// El otro extremo del hilo: el llavero falso, el que manda el aviso.
        keyring: zbus::Connection,
        shared: Shared,
        /// Las dos puntas de la conexión del servicio. La del servicio porque es
        /// la que tiene el emisor de señales; la del otro, porque una
        /// `UnixStream::pair()` a la que se le suelta un extremo se rompe.
        _service: (zbus::Connection, zbus::Connection),
    }

    impl Watched {
        async fn new(label: &str) -> Self {
            let temp = TempDir::new(label);
            let (keys, keyring, shared) = fake_keyring().await;
            let manager = Arc::new(StoreManager::new(
                keys,
                Ok(Locations {
                    stores: temp.0.join("data/stores"),
                    settings: temp.0.join("data/stores.json"),
                }),
            ));
            manager
                .accounts_listed(
                    listing_from(&Ok(vec![account("cuenta", false)])),
                    Instant::now(),
                )
                .await;
            assert!(
                manager.is_open("cuenta").await,
                "la base se abre con el llavero de verdad, y su clave"
            );

            // La conexión del servicio, que `serve` necesita para sacar el
            // emisor de señales. Es otro par, aparte del del llavero.
            let (service_end, peer_end) = tokio::net::UnixStream::pair().unwrap();
            let service = zbus::connection::Builder::unix_stream(service_end)
                .server(zbus::Guid::generate())
                .unwrap()
                .p2p()
                .build();
            let peer = zbus::connection::Builder::unix_stream(peer_end)
                .p2p()
                .build();
            let (service, peer) = tokio::join!(service, peer);
            let (service, peer) = (service.unwrap(), peer.unwrap());
            // Lo que haría el bus: cada mensaje de este cliente sale con su
            // nombre único como remitente.
            peer.set_unique_name(":1.9").unwrap();

            let access = AccessFixture::new(Answer::Allow).await;
            StoreService::<SecretServiceKeys>::serve(
                &service,
                Arc::clone(&manager),
                None,
                None,
                None,
                Arc::clone(&access.access),
            )
            .await
            .unwrap()
            .watch_keyring();

            Self {
                _temp: temp,
                manager,
                keyring,
                shared,
                _service: (service, peer),
            }
        }

        async fn state(&self) -> StoreState {
            self.manager
                .status()
                .await
                .accounts
                .into_iter()
                .find(|a| a.account_id == "cuenta")
                .map(|a| a.state)
                .expect("la cuenta figura en el estado")
        }

        /// El llavero se bloquea y avisa, como lo hace `vasak-keyring`: el
        /// mensaje de verdad, por el hilo, desde el otro extremo.
        async fn lock(&self) {
            lock_and_announce(&self.keyring, &self.shared)
                .await
                .expect("el llavero falso pudo avisar del bloqueo");
        }

        /// Y al revés: desbloquea y avisa.
        async fn unlock(&self) {
            unlock_and_announce(&self.keyring, &self.shared)
                .await
                .expect("el llavero falso pudo avisar del desbloqueo");
        }

        /// Espera a que la base esté como se le pide, y dice si llegó.
        async fn wait_open(&self, abierta: bool) -> bool {
            tokio::time::timeout(ESPERA, async {
                while self.manager.is_open("cuenta").await != abierta {
                    tokio::time::sleep(ESPERA_PASO).await;
                }
            })
            .await
            .is_ok()
        }
    }

    /// Cuánto se le da a una reacción del espectador antes de darla por perdida,
    /// y cada cuánto se mira. El espectador espera [`SETTLE`] —un segundo— y
    /// después pasa la tabla, que va al llavero por el hilo; en un runner
    /// cargado eso no es instantáneo, así que el margen es holgado.
    const ESPERA: Duration = Duration::from_secs(20);
    const ESPERA_PASO: Duration = Duration::from_millis(50);

    /// Cuánto se espera a que el espectador esté de verdad suscrito antes de
    /// mandar el primer aviso. Suscribirse no es una ida al bus —en una
    /// conexión punto a punto la regla se registra localmente—, así que esto es
    /// holgado a propósito: si el aviso saliera antes de la suscripción, el
    /// mensaje se perdería y la prueba fallaría sin motivo.
    const ESPERA_SUSCRIPCION: Duration = Duration::from_millis(500);

    /// El aviso de bloqueo **llega por el bus y cierra la base**, sin que nadie
    /// llame a `refresh` a mano y sin que corran los 300 segundos.
    ///
    /// Ésta es la mitad de la cadena que las pruebas de `lifecycle.rs` no
    /// cubren. Esas empiezan aquí: cambian el estado del llavero falso y llaman
    /// a [`StoreManager::refresh`] ellas mismas, así que pasan aunque el
    /// espectador deje de reaccionar —si alguien renombra el aviso, cambia la
    /// suscripción o toca el filtro, siguen verdes y la ventana de 300 segundos
    /// vuelve sin que nadie lo note—. Esta arranca antes, en el otro extremo del
    /// hilo: el `PropertiesChanged` de `Locked` que emite un
    /// [`SecretServiceKeys`] de verdad, y [`StoreService::watch_keyring`] es lo
    /// único que reacciona.
    ///
    /// El reloj va **sin pausar**, al revés que las de `lifecycle.rs`, y por un
    /// motivo que vale la pena: aquí hay D-Bus de verdad, y el reloj de un tokio
    /// pausado adelanta sus propios temporizadores mientras las llamadas de
    /// bus —que son de verdad— todavía vuelan. Con `start_paused` el tiempo
    /// virtual se acababa antes de que terminara una ida al llavero, y la
    /// prueba moría por tiempo agotado sin que el espectador tuviera culpa. Los
    /// 300 segundos no los mide el reloj de todos modos: en esta prueba **no
    /// hay revisión por reloj**, porque [`StoreManager::run`] —lo único que la
    /// tiene— no llega a llamarse, y lo que se comprueba es que la reacción
    /// tarda un segundo y no cinco minutos.
    #[tokio::test]
    async fn el_aviso_que_manda_el_llavero_cierra_la_base() {
        let w = Watched::new("watch-keyring").await;
        assert_eq!(w.state().await, StoreState::Open, "la base está abierta");

        // El control negativo: se le da tiempo a suscribirse, y con el
        // espectador ya escuchando y sin que llegue nada, la base sigue
        // abierta. Sin este tramo, la prueba de abajo probaría que la base se
        // cierra, que también ocurre si el espectador no hace nada y la cierra
        // otra cosa.
        tokio::time::sleep(ESPERA_SUSCRIPCION).await;
        assert!(
            w.manager.is_open("cuenta").await,
            "sin aviso no se cierra: lo que reacciona es al aviso, no al reloj"
        );

        // Y ahora sí: el llavero se bloquea y avisa.
        let antes = Instant::now();
        w.lock().await;
        assert!(
            w.wait_open(false).await,
            "el aviso no cerró la base: el espectador no reaccionó al bloqueo"
        );
        let tardo = Instant::now() - antes;
        assert!(
            tardo < crate::POLL_INTERVAL,
            "y tardó {tardo:?}, que no es la revisión de cada cinco minutos"
        );
        assert_eq!(w.state().await, StoreState::Locked, "y queda bloqueada");

        // Y al desbloquear vuelve por el mismo camino, sin que nadie llame a
        // `refresh` a mano: es el mismo espectador, y por eso el aviso de vuelta
        // importa tanto como el de ida.
        w.unlock().await;
        assert!(
            w.wait_open(true).await,
            "el desbloqueo tampoco llegó, y es el mismo código que el de ida"
        );
        assert_eq!(w.state().await, StoreState::Open, "y vuelve a abrir");
    }

    // -----------------------------------------------------------------------
    // GetMessage y el corte de los cuerpos largos
    // -----------------------------------------------------------------------

    /// Un mensaje con un cuerpo de texto de más de 256 KiB, escrito como lo
    /// escribe la sincronización. Devuelve su `id`.
    async fn with_long_message(api: &Api, text: String) -> i64 {
        use crate::store::email::{
            MailboxListing, MailboxRole, MessageBodyRow, MessageOp, MessageRow,
        };
        api.manager
            .with_store("cuenta", move |store| {
                let inbox = store
                    .upsert_mailboxes(&[MailboxListing {
                        name: "INBOX".into(),
                        display_name: "INBOX".into(),
                        role: MailboxRole::Inbox,
                    }])?
                    .remove(0)
                    .id;
                store.apply_messages(
                    vec![MessageOp::Upsert(Box::new(MessageRow {
                        mailbox_id: inbox,
                        uid: 1,
                        message_id: Some("<largo@x>".into()),
                        from_addr: "ana@x.com".into(),
                        to_addrs: "yo@x.com".into(),
                        cc_addrs: String::new(),
                        bcc_addrs: String::new(),
                        reply_to: None,
                        subject: "Largo".into(),
                        date_ts: 100,
                        sort_key: 100,
                        flags_seen: false,
                        flags_answered: false,
                        flags_flagged: false,
                        flags_draft: false,
                        flags_deleted: false,
                        has_attachments: false,
                        size: 300_000,
                    }))],
                    inbox,
                )?;
                let id: i64 = store
                    .connection()
                    .query_row("SELECT id FROM messages WHERE uid = 1", [], |row| {
                        row.get(0)
                    })
                    .unwrap();
                store.upsert_message_body(MessageBodyRow {
                    message_id: id,
                    text_body: Some(text.clone()),
                    html_body: Some(format!("<p>{text}</p>")),
                    truncated: false,
                    smime_status: None,
                    smime_signer: None,
                    smime_not_after: None,
                    smime_encrypted: None,
                    pgp_status: None,
                    pgp_signer: None,
                    pgp_encrypted: None,
                    auth_spf: None,
                    auth_dkim: None,
                    auth_dmarc: None,
                    auth_authserv_id: None,
                })?;
                Ok(id)
            })
            .await
            .unwrap()
    }

    /// **El corte de 256 KiB no puede caer en el medio de una «ñ».**
    ///
    /// El cuerpo lo escribió un desconocido. Cortarlo con `String::truncate`
    /// en un byte que no es borde de carácter hace caer el proceso que
    /// atiende el pedido: con un mensaje armado a propósito, alcanza con que
    /// la aplicación lo abra.
    #[tokio::test]
    async fn get_message_corta_un_cuerpo_largo_sin_partir_un_caracter() {
        const MAX: usize = 256 * 1024;
        let mut api = Api::new(
            "api-cuerpo-largo",
            vec![account("cuenta", false)],
            Answer::Allow,
        )
        .await;
        // La «ñ» ocupa los bytes MAX-1 y MAX: el corte cae entre los dos.
        let text = format!("{}ñ{}", "a".repeat(MAX - 1), "b".repeat(1000));
        assert!(!text.is_char_boundary(MAX));
        let id = with_long_message(&api, text).await;
        let (client, _service) = api.client(":1.7").await;

        let reply = tokio::time::timeout(
            Duration::from_secs(10),
            call(&client, "GetMessage", &("cuenta", id)),
        )
        .await
        .expect("GetMessage no contestó: el servicio se cayó al cortar el cuerpo");
        let message: serde_json::Value =
            serde_json::from_str(&reply.expect("GetMessage falló")).unwrap();

        let body = message["text_body"].as_str().unwrap();
        assert_eq!(body.len(), MAX - 1, "se corta antes de la «ñ», no después");
        assert!(body.chars().all(|c| c == 'a'));
        assert!(message["html_body"].as_str().unwrap().len() <= MAX);
        assert_eq!(message["truncated"], true);
    }

    #[test]
    fn truncate_at_char_no_corta_lo_que_entra() {
        let mut text = String::from("canción");
        assert!(!truncate_at_char(&mut text, 100));
        let exact = text.len();
        assert!(!truncate_at_char(&mut text, exact));
        assert_eq!(text, "canción");
    }

    #[test]
    fn truncate_at_char_retrocede_hasta_el_borde_de_un_caracter() {
        // «ó» son dos bytes (5 y 6); «🎵» son cuatro.
        let mut text = String::from("canción");
        assert!(truncate_at_char(&mut text, 6));
        assert_eq!(text, "canci");

        let mut text = String::from("a🎵b");
        assert!(truncate_at_char(&mut text, 4));
        assert_eq!(text, "a");

        let mut text = String::from("abc");
        assert!(truncate_at_char(&mut text, 2));
        assert_eq!(text, "ab");

        let mut text = String::from("ñ");
        assert!(truncate_at_char(&mut text, 1));
        assert_eq!(text, "");
    }

    /// El aviso de la sesión en vivo —IDLE, marcar, mover— pide una vuelta del
    /// correo sin esperar: con la fila llena se descarta en vez de frenar a
    /// quien avisa, que es la conexión con el servidor.
    ///
    /// La fila es global y se fija una sola vez: ésta es la única prueba que la
    /// fija.
    #[tokio::test]
    async fn avisar_al_correo_pide_una_vuelta_sin_bloquear_y_sin_perderla() {
        // Antes de que haya fila, avisar no hace nada y no falla.
        if EMAIL_NUDGE.get().is_none() {
            nudge_email("nadie");
        }
        let (queue, mut pending) = mpsc::channel(1);
        assert!(EMAIL_NUDGE.set(queue).is_ok(), "otra prueba fijó la fila");

        // La fila es de uno: «otra» no entra, pero no se pierde. Y avisar
        // dos veces de la misma cuenta mientras espera no la pone dos veces.
        nudge_email("cuenta");
        nudge_email("otra");
        nudge_email("otra");
        assert_eq!(pending.recv().await.unwrap(), "cuenta");
        assert_eq!(pending.recv().await.unwrap(), "otra");
        tokio::task::yield_now().await;
        assert!(pending.try_recv().is_err(), "«otra» quedó una sola vez");
    }

    /// Sin el almacén de la sesión —una cuenta sin almacén, o antes de que el
    /// servicio arranque—, reflejar lo hecho en vivo no hace nada y no falla:
    /// la próxima vuelta pone la base al día igual.
    #[tokio::test]
    async fn reflejar_en_vivo_sin_almacen_no_hace_nada() {
        assert!(LIVE_STORE.get().is_none());
        store_mark_seen("cuenta", "INBOX", 7).await;
        store_forget("cuenta", "INBOX", 7).await;
        assert!(LIVE_STORE.get().is_none());
    }

    // ── Direcciones postales: el cuerpo de PutContact ──────────────────────

    fn addresses_of(payload: serde_json::Value) -> Result<Change<Vec<PostalAddress>>, StoreError> {
        addresses_change(payload.as_object().unwrap(), "addresses")
    }

    /// Ausente no toca, `null` las saca todas, una lista las fija con cada
    /// componente (los que faltan, vacíos) y la etiqueta en `label` o en `type`.
    #[test]
    fn las_direcciones_del_cuerpo_se_traducen_a_su_cambio() {
        assert_eq!(addresses_of(serde_json::json!({})).unwrap(), Change::Leave);
        assert_eq!(
            addresses_of(serde_json::json!({ "addresses": null })).unwrap(),
            Change::Clear
        );
        assert_eq!(
            addresses_of(serde_json::json!({ "addresses": [] })).unwrap(),
            Change::Set(vec![])
        );
        let set = addresses_of(serde_json::json!({ "addresses": [
            { "label": "casa", "po_box": "CC 1", "extended": "Piso 2", "street": "Calle 3",
              "city": "Rosario", "region": "Santa Fe", "postal_code": "2000", "country": "AR" },
            { "type": "trabajo", "street": "Otra 4", "city": null },
        ]}))
        .unwrap();
        assert_eq!(
            set,
            Change::Set(vec![
                PostalAddress {
                    label: "casa".into(),
                    po_box: "CC 1".into(),
                    extended: "Piso 2".into(),
                    street: "Calle 3".into(),
                    city: "Rosario".into(),
                    region: "Santa Fe".into(),
                    postal_code: "2000".into(),
                    country: "AR".into(),
                },
                PostalAddress {
                    label: "trabajo".into(),
                    street: "Otra 4".into(),
                    ..Default::default()
                },
            ])
        );
    }

    /// Cualquier otra forma es un argumento inválido, y el mensaje no lleva nada
    /// del cuerpo.
    #[test]
    fn una_direccion_con_un_tipo_invalido_es_un_argumento_invalido() {
        for bad in [
            serde_json::json!({ "addresses": "Calle 1" }),
            serde_json::json!({ "addresses": 3 }),
            serde_json::json!({ "addresses": ["Calle 1"] }),
            serde_json::json!({ "addresses": [{ "street": 7 }] }),
            serde_json::json!({ "addresses": [{ "city": ["x"] }] }),
            serde_json::json!({ "addresses": [{ "label": 1 }] }),
        ] {
            match addresses_of(bad.clone()) {
                Err(StoreError::InvalidArgument(message)) => {
                    assert!(!message.contains("Calle 1"), "{message}");
                }
                other => panic!("{bad}: tenía que ser un argumento inválido, fue {other:?}"),
            }
        }
    }

    /// Por el bus: `PutContact` con `addresses` encola una vCard con la `ADR`, y
    /// los componentes adversarios quedan escapados, sin una línea ni un
    /// parámetro nuevos.
    #[tokio::test]
    async fn put_contact_con_direcciones_escribe_la_adr_escapada() {
        let mut api = Api::new(
            "api-write-adr",
            vec![with_contacts("cuenta")],
            Answer::Allow,
        )
        .await;
        let book_id = api
            .manager
            .with_store("cuenta", |store| {
                Ok(store
                    .upsert_address_books(&[("https://x/b/".into(), "Personal".into())])?
                    .remove(0)
                    .id)
            })
            .await
            .unwrap();
        let (client, _service) = api.client(":1.7").await;

        let payload = serde_json::json!({
            "full_name": "Zeta",
            "addresses": [{
                "label": "casa;X-EVIL=1",
                "street": "Calle 1; esq. 2",
                "city": "Rosario\r\nX-EVIL:1",
            }]
        })
        .to_string();
        call(
            &client,
            "PutContact",
            &("cuenta", book_id.to_string(), payload.as_str(), ""),
        )
        .await
        .unwrap();
        let ops = pending_ops_of(&api, "cuenta", CONTACTS_AREA).await;
        let vcard = String::from_utf8(ops[0].payload.clone().unwrap()).unwrap();
        assert!(
            vcard.contains(r"ADR;TYPE=casaX-EVIL1:;;Calle 1\; esq. 2;Rosario\nX-EVIL:1;;;"),
            "la dirección no quedó escapada:\n{vcard}"
        );
        assert!(
            !vcard.lines().any(|l| l.starts_with("X-EVIL")),
            "se inyectó una propiedad:\n{vcard}"
        );
        // Y un cuerpo con una dirección mal formada no encola nada.
        let before = pending_ops_of(&api, "cuenta", CONTACTS_AREA).await.len();
        let result = call(
            &client,
            "PutContact",
            &(
                "cuenta",
                book_id.to_string(),
                "{\"full_name\":\"Y\",\"addresses\":[{\"street\":7}]}",
                "",
            ),
        )
        .await;
        assert!(result.is_err(), "una dirección inválida tenía que fallar");
        assert_eq!(
            pending_ops_of(&api, "cuenta", CONTACTS_AREA).await.len(),
            before
        );
    }

    // ── RSVP: del JSON al parche ─────────────────────────────────────────────

    fn json_map(text: &str) -> serde_json::Map<String, serde_json::Value> {
        match serde_json::from_str(text).unwrap() {
            serde_json::Value::Object(map) => map,
            other => panic!("se esperaba un objeto: {other}"),
        }
    }

    #[test]
    fn las_categorias_del_cuerpo_son_una_lista_de_textos() {
        let cambio = |body: &str| string_list_change(&json_map(body), "categories");
        assert_eq!(cambio(r#"{"summary":"X"}"#).unwrap(), Change::Leave);
        assert_eq!(cambio(r#"{"categories":null}"#).unwrap(), Change::Clear);
        assert_eq!(
            cambio(r#"{"categories":["a","b"]}"#).unwrap(),
            Change::Set(vec!["a".to_string(), "b".to_string()])
        );
        assert_eq!(cambio(r#"{"categories":[]}"#).unwrap(), Change::Set(vec![]));
        for body in [
            r#"{"categories":[1]}"#,
            r#"{"categories":["a",null]}"#,
            r#"{"categories":7}"#,
            r#"{"categories":"a"}"#,
            r#"{"categories":{}}"#,
        ] {
            assert!(
                matches!(cambio(body), Err(StoreError::InvalidArgument(_))),
                "{body} tenía que rechazarse"
            );
        }
    }

    #[test]
    fn el_parche_de_evento_cablea_las_x_props() {
        let obj = json_map(r#"{"x_props":{"X-VASAK-GOAL":"g1"}}"#);
        let patch = event_patch_from(&obj, "a@b.c").unwrap();
        assert_eq!(
            patch.x_props,
            vec![("X-VASAK-GOAL".to_string(), "g1".to_string())]
        );
        assert!(!patch.is_empty());
        // Ausente: ninguna.
        assert!(event_patch_from(&json_map("{}"), "a@b.c")
            .unwrap()
            .x_props
            .is_empty());
        // Un valor que no es texto, o algo que no es un objeto, es inválido.
        for body in [
            r#"{"x_props":{"X-VASAK-GOAL":1}}"#,
            r#"{"x_props":{"X-VASAK-GOAL":null}}"#,
            r#"{"x_props":["X-VASAK-GOAL"]}"#,
            r#"{"x_props":"X-VASAK-GOAL"}"#,
        ] {
            assert!(
                matches!(
                    event_patch_from(&json_map(body), "a@b.c"),
                    Err(StoreError::InvalidArgument(_))
                ),
                "{body} tenía que rechazarse"
            );
        }
    }

    #[test]
    fn el_parche_de_evento_cablea_las_categorias() {
        let obj = json_map(r#"{"categories":["x"]}"#);
        let patch = event_patch_from(&obj, "a@b.c").unwrap();
        assert_eq!(patch.categories, Change::Set(vec!["x".to_string()]));
        assert!(!patch.is_empty());
        assert!(event_patch_from(&json_map(r#"{"categories":[1]}"#), "a@b.c").is_err());
    }

    #[test]
    fn el_partstat_del_cuerpo_es_una_de_las_tres_respuestas() {
        for (text, expected) in [
            ("accepted", Partstat::Accepted),
            ("declined", Partstat::Declined),
            ("tentative", Partstat::Tentative),
        ] {
            let obj = json_map(&format!(r#"{{"partstat":"{text}"}}"#));
            assert_eq!(
                partstat_change(&obj, "partstat").unwrap(),
                Change::Set(expected),
                "{text}"
            );
        }
    }

    #[test]
    fn un_cuerpo_sin_partstat_no_contesta_nada() {
        let obj = json_map(r#"{"summary":"X"}"#);
        assert_eq!(partstat_change(&obj, "partstat").unwrap(), Change::Leave);
    }

    #[test]
    fn un_partstat_fuera_del_dominio_es_un_argumento_invalido() {
        for body in [
            r#"{"partstat":"needs-action"}"#,
            r#"{"partstat":"delegated"}"#,
            r#"{"partstat":"ACCEPTED\r\nX-EVIL:1"}"#,
            r#"{"partstat":""}"#,
            r#"{"partstat":null}"#,
            r#"{"partstat":7}"#,
            r#"{"partstat":true}"#,
        ] {
            let obj = json_map(body);
            assert!(
                matches!(
                    partstat_change(&obj, "partstat"),
                    Err(StoreError::InvalidArgument(_))
                ),
                "{body} tenía que rechazarse"
            );
        }
    }

    /// La dirección con la que se empareja sale de la cuenta, **no** del cuerpo:
    /// un `my_address` mandado por el cliente se ignora.
    #[test]
    fn el_parche_de_evento_cablea_partstat_y_toma_mi_direccion_de_la_cuenta() {
        let obj = json_map(r#"{"partstat":"declined","my_address":"otro@x.com"}"#);
        let patch = event_patch_from(&obj, "juan@example.com").unwrap();
        assert_eq!(patch.partstat, Change::Set(Partstat::Declined));
        assert_eq!(patch.my_address, "juan@example.com");
        assert!(!patch.is_empty());

        let sin = event_patch_from(&json_map("{}"), "juan@example.com").unwrap();
        assert_eq!(sin.partstat, Change::Leave);
        assert!(sin.is_empty(), "la dirección sola no es un cambio");

        assert!(event_patch_from(&json_map(r#"{"partstat":"nope"}"#), "j@x").is_err());
    }
}
