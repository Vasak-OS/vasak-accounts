//! El calendario en la base: lo que escribe la sincronización.
//!
//! Sólo escritura, lo que la sincronización necesita leer para decidir qué
//! pedir (los ETag y el token de cada calendario) y la ventana. Listar para las
//! aplicaciones vive en `calendar_read.rs`, sobre las conexiones de lectura.
//!
//! ── Lo que se guarda de cada objeto ─────────────────────────────────────────
//!
//! **El iCalendar crudo**, que es la fuente de verdad (decisión 3 del taller), y
//! derivado de él: lo que hace falta para listar ([`ObjectIndex`]) y, si es un
//! evento, **sus ocurrencias** ya expandidas, con sus recordatorios. Derivar es
//! CPU —leer el archivo, expandir la serie— y lo hace [`derive_with_occurrences`], que
//! quien escribe llama fuera del bucle de eventos y fuera de la cerradura del
//! almacén: el lote llega a la transacción ya armado.
//!
//! ── La ventana ──────────────────────────────────────────────────────────────
//!
//! Supuesto 3 del diseño: se guardan todos los objetos, y las ocurrencias de
//! las **series** se expanden en `[hoy − 12 meses, hoy + 24 meses]`
//! ([`Window::around`]). Un evento que no se repite se guarda entero, esté
//! donde esté. La ventana vive en `store_meta` (`calendar.window`), y cada
//! serie anota qué rango cubren sus ocurrencias (`expanded_from`,
//! `expanded_to`): lo que se lee fuera de ese rango se expande en el momento
//! desde `raw_ical`.
//!
//! **Una vez por día la ventana se corre** ([`Store::stale_series`] y
//! [`Store::apply_window_shift`]), sin volver a la red: de cada serie se borra
//! lo que quedó afuera y se expande lo que entró, de a lotes, cada uno en su
//! transacción. Una serie recortada por un tope se vuelve a expandir entera.
//! Un lote que escribe con una ventana que ya no es la de la base no escribe
//! nada ([`CalendarApplied::WindowMoved`]).
//!
//! ── Los lotes ───────────────────────────────────────────────────────────────
//!
//! Como en los contactos: una transacción lleva como mucho
//! [`WRITE_BATCH_ROWS`] objetos —y [`WRITE_BATCH_OCCURRENCES`] ocurrencias—,
//! el token va con el último lote de cada calendario, y cada lote que cambia
//! algo sube la generación del área `calendar` en su misma transacción.

use std::collections::HashMap;

use chrono::{DateTime, Months, TimeZone, Utc};
use rusqlite::OptionalExtension;

use super::lifecycle::CALENDAR_AREA;
use super::{bump_generation, classify, Store, StoreError};
use crate::ical::recurrence::{EventSeries, ExpansionLimits, Occurrence};
use crate::ical::{self, Component, DateValue, ZoneKind, MAX_TEXT};

/// Cuántos objetos entran en una transacción, como mucho.
pub const WRITE_BATCH_ROWS: usize = 500;

/// Cuánto iCalendar crudo entra en un lote.
pub const WRITE_BATCH_BYTES: usize = 8 * 1024 * 1024;

/// Cuántas ocurrencias entran en un lote: quinientas series de a mil veces
/// serían medio millón de filas en una transacción.
pub const WRITE_BATCH_OCCURRENCES: usize = 20_000;

/// Cuántos recordatorios entran en un lote: hasta diez por ocurrencia, así
/// que el tope de ocurrencias solo dejaba pasar doscientos mil.
pub const WRITE_BATCH_ALARMS: usize = 20_000;

/// Cuántas series se vuelven a expandir por lote al correr la ventana.
pub const SHIFT_BATCH_ROWS: usize = 100;

/// La clave de `store_meta` donde vive la ventana.
const WINDOW_KEY: &str = "calendar.window";

/// La clave de `store_meta` con el aviso por defecto (`vasak-calendar#11`) que
/// ya se aplicó a lo que está guardado: los segundos antes del comienzo, o vacío
/// si estaba apagado. Sirve para re-derivar sólo cuando la preferencia cambió.
const DEFAULT_REMINDER_KEY: &str = "calendar.default_reminder";

/// El rango de las ocurrencias guardadas de las series, en segundos UTC:
/// `[start, end)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Window {
    pub start: i64,
    pub end: i64,
}

impl Window {
    /// La ventana de un día: desde la medianoche UTC de hace doce meses hasta
    /// la de dentro de veinticuatro. Cambia una vez por día.
    pub fn around(now: DateTime<Utc>) -> Self {
        let today = now.date_naive();
        let start = today
            .checked_sub_months(Months::new(12))
            .unwrap_or(today)
            .and_hms_opt(0, 0, 0)
            .expect("la medianoche existe");
        let end = today
            .checked_add_months(Months::new(24))
            .unwrap_or(today)
            .and_hms_opt(0, 0, 0)
            .expect("la medianoche existe");
        Self {
            start: Utc.from_utc_datetime(&start).timestamp(),
            end: Utc.from_utc_datetime(&end).timestamp(),
        }
    }

    pub(crate) fn encode(self) -> String {
        format!("{},{}", self.start, self.end)
    }

    fn decode(text: &str) -> Option<Self> {
        let (start, end) = text.split_once(',')?;
        let window = Self {
            start: start.parse().ok()?,
            end: end.parse().ok()?,
        };
        (window.start < window.end).then_some(window)
    }
}

/// Un calendario tal como está en la base.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredCalendar {
    pub id: i64,
    pub href: String,
    pub ctag: Option<String>,
}

/// Un calendario como lo listó el servidor, para darlo de alta.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CalendarListing {
    pub href: String,
    pub display_name: String,
    pub color: Option<String>,
    pub components: Vec<String>,
}

/// Cómo terminó la expansión de un objeto.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExpansionState {
    Complete,
    /// Pasó un tope: se guardaron las ocurrencias que entraron.
    Truncated,
    /// La regla no se entendió: quedaron la primera vez y las `RDATE`.
    Invalid,
}

impl ExpansionState {
    fn as_str(self) -> &'static str {
        match self {
            ExpansionState::Complete => "complete",
            ExpansionState::Truncated => "truncated",
            ExpansionState::Invalid => "invalid",
        }
    }
}

/// Lo que se deriva de un objeto para listarlo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectIndex {
    pub uid: String,
    /// `VEVENT`, `VTODO`, o vacío si no es ninguno de los dos.
    pub component: &'static str,
    pub summary: String,
    /// El comienzo; en una tarea, su `DTSTART` si tiene.
    pub starts_at: Option<i64>,
    /// El fin; en una tarea, **el vencimiento** (`DUE`).
    pub ends_at: Option<i64>,
    pub all_day: bool,
    pub recurring: bool,
    pub zone: ZoneKind,
    /// `STATUS` en minúsculas, o vacío.
    pub status: String,
    /// `PRIORITY` de 1 a 9; 0 —«sin definir»— es `None`.
    pub priority: Option<i64>,
    pub completed_at: Option<i64>,
    /// Si la tarea está hecha: `COMPLETED`, `STATUS:COMPLETED` o el cien por
    /// ciento.
    pub done: bool,
    /// Para ordenar las tareas: el vencimiento, y las que no tienen, al final.
    pub sort_key: i64,
    /// La vez más larga, en segundos.
    pub span: i64,
    pub expansion: ExpansionState,
    /// El rango que cubren las ocurrencias guardadas, si es una serie.
    pub expanded: Option<Window>,
    /// Los títulos de sus excepciones que no son el suyo, por su lugar: lo
    /// que nombra `occurrences.title` ([`EventSeries::titles`]).
    pub titles: Vec<(u32, String)>,
    /// Las categorías del evento (`CATEGORIES`), para agrupar y filtrar. En una
    /// serie, las de la cabecera; se guardan por objeto, no por ocurrencia.
    pub categories: Vec<String>,
    /// El color propio del evento (`COLOR`, RFC 7986), distinto del del
    /// calendario. `None` si no trae ninguno.
    pub color: Option<String>,
    /// El objetivo al que pertenece el bloque (`X-VASAK-GOAL`), para agrupar los
    /// bloques de un hábito y contar «2 de 3» sin re-parsear el crudo por fila.
    /// `None` en un evento común. Una tarea nunca lleva uno.
    pub goal: Option<String>,
    /// Si el bloque está marcado hecho (`X-VASAK-GOAL-DONE`). Se guarda derivado,
    /// por el mismo motivo que `goal`: el progreso y la reubicación lo leen del
    /// índice, no del crudo. `false` en un evento común y en una tarea.
    pub goal_done: bool,
}

/// Un objeto para guardar: el crudo, lo derivado y sus ocurrencias.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectRow {
    pub href: String,
    pub etag: Option<String>,
    pub raw_ical: String,
    pub index: ObjectIndex,
    pub occurrences: Vec<Occurrence>,
}

/// Lo que se hace con un objeto.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObjectOp {
    Upsert(Box<ObjectRow>),
    Delete(String),
}

impl ObjectOp {
    /// Cuántas ocurrencias lleva.
    pub fn occurrences(&self) -> usize {
        match self {
            ObjectOp::Upsert(row) => row.occurrences.len(),
            ObjectOp::Delete(_) => 0,
        }
    }

    /// Cuántos recordatorios lleva.
    pub fn alarms(&self) -> usize {
        match self {
            ObjectOp::Upsert(row) => alarm_rows(&row.occurrences),
            ObjectOp::Delete(_) => 0,
        }
    }
}

/// Cuántas filas de `alarms` escriben unas ocurrencias.
fn alarm_rows(occurrences: &[Occurrence]) -> usize {
    occurrences.iter().map(|o| o.alarms.len()).sum()
}

/// Las categorías para guardar en la columna: un arreglo JSON, que soporta una
/// coma dentro de un valor sin perderla. Una lista vacía va como `[]`.
pub fn categories_json(categories: &[String]) -> String {
    serde_json::to_string(categories).unwrap_or_else(|_| "[]".to_string())
}

/// Las categorías leídas de la columna. Lo que no es un arreglo JSON de textos
/// —una base vieja, un valor roto— queda en una lista vacía, nunca un error.
pub fn categories_from_json(stored: &str) -> Vec<String> {
    serde_json::from_str(stored).unwrap_or_default()
}

/// Lo que le queda a una cuenta: bytes de iCalendar crudo, ocurrencias y
/// recordatorios. Un lote se mide contra esto por su cambio neto, en su
/// transacción.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CalendarRoom {
    pub bytes: u64,
    pub occurrences: u64,
    pub alarms: u64,
}

impl CalendarRoom {
    /// Sin tope: lo que no se mide —los bytes al correr la ventana— y las
    /// pruebas.
    pub const UNLIMITED: CalendarRoom = CalendarRoom {
        bytes: u64::MAX,
        occurrences: u64::MAX,
        alarms: u64::MAX,
    };

    /// Si un cambio neto no entra.
    fn exceeded_by(self, bytes: i64, occurrences: i64, alarms: i64) -> bool {
        let over = |net: i64, room: u64| net > 0 && net as u64 > room;
        over(bytes, self.bytes) || over(occurrences, self.occurrences) || over(alarms, self.alarms)
    }
}

/// Dónde quedó un calendario al terminar: va con el último lote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CalendarProgress {
    pub token: Option<String>,
    pub ctag: Option<String>,
}

/// Cómo quedó un lote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CalendarApplied {
    /// Escrito: cuánto cambiaron los bytes de iCalendar crudo, las
    /// ocurrencias y los recordatorios de la cuenta.
    Written {
        net_bytes: i64,
        net_occurrences: i64,
        net_alarms: i64,
    },
    /// No se escribió nada: la cuenta crecería más de lo que había lugar.
    OverCap,
    /// No se escribió nada: la ventana de la base ya no es con la que se
    /// expandió el lote.
    WindowMoved,
}

fn now_text() -> String {
    chrono::Utc::now().to_rfc3339()
}

fn instant(date: Option<DateValue>, zones: &ical::timezones::Zones) -> Option<i64> {
    date.and_then(|d| d.resolve(zones))
        .map(|(moment, _)| moment.timestamp())
}

/// Deriva lo que se guarda de un objeto: lo que se lista y, si es un evento,
/// sus ocurrencias en la ventana. **Es CPU**: se llama fuera del bucle de
/// eventos.
///
/// Un recurso de CalDAV lleva un solo tipo de componente; si trae eventos y
/// tareas mezclados, vale el primero. Un evento **cancelado entero**
/// (`STATUS:CANCELLED` en la serie) se guarda sin ocurrencias: no ocupa lugar
/// en el día de nadie. Un recurso que no es ni evento ni tarea se guarda con lo
/// derivado vacío, para que su ETag no lo vuelva a pedir.
#[cfg(test)]
pub fn derive_object(raw: &str, window: Window, limits: &ExpansionLimits) -> ObjectIndex {
    derive_with_occurrences(raw, window, limits).0
}

/// Lo mismo, con las ocurrencias: es lo que escribe la sincronización.
pub fn derive_with_occurrences(
    raw: &str,
    window: Window,
    limits: &ExpansionLimits,
) -> (ObjectIndex, Vec<Occurrence>) {
    let document = ical::parse_document(raw);
    let first = document
        .components
        .iter()
        .find(|c| c.name == "VEVENT" || c.name == "VTODO");
    match first.map(|c| c.name.as_str()) {
        Some("VEVENT") => derive_event(&document, window, limits),
        Some("VTODO") => (derive_task(first.expect("hay uno"), &document), Vec::new()),
        _ => (empty_index(), Vec::new()),
    }
}

fn empty_index() -> ObjectIndex {
    ObjectIndex {
        uid: String::new(),
        component: "",
        summary: String::new(),
        starts_at: None,
        ends_at: None,
        all_day: false,
        recurring: false,
        zone: ZoneKind::Utc,
        status: String::new(),
        priority: None,
        completed_at: None,
        done: false,
        sort_key: i64::MAX,
        span: 0,
        expansion: ExpansionState::Complete,
        expanded: None,
        titles: Vec::new(),
        categories: Vec::new(),
        goal: None,
        goal_done: false,
        color: None,
    }
}

fn status_of(component: &Component) -> String {
    component
        .value("STATUS")
        .map(|s| ical::visible(s, 32).to_ascii_lowercase())
        .unwrap_or_default()
}

fn derive_event(
    document: &ical::Document,
    window: Window,
    limits: &ExpansionLimits,
) -> (ObjectIndex, Vec<Occurrence>) {
    let Some(series) = EventSeries::from_document(document, limits) else {
        return (empty_index(), Vec::new());
    };
    // Lo que se lista sale de la serie, o de la primera excepción si el
    // recurso sólo trae excepciones.
    let uid = document
        .components
        .iter()
        .find(|c| c.name == "VEVENT")
        .and_then(|c| c.value("UID"))
        .unwrap_or("")
        .to_string();
    let head = document
        .components
        .iter()
        .filter(|c| c.name == "VEVENT" && c.value("UID").unwrap_or("") == uid)
        .min_by_key(|c| c.first("RECURRENCE-ID").is_some())
        .expect("la serie existe, así que hay un VEVENT");
    let event = ical::event_of(head, &document.zones);
    let cancelled = head.first("RECURRENCE-ID").is_none()
        && head
            .value("STATUS")
            .is_some_and(|s| s.eq_ignore_ascii_case("CANCELLED"));

    let recurring = series.is_recurring();
    let expansion = if cancelled {
        Default::default()
    } else {
        series.materialize(window.start, window.end, limits)
    };
    let state = if expansion.invalid_rule {
        ExpansionState::Invalid
    } else if expansion.truncated {
        ExpansionState::Truncated
    } else {
        ExpansionState::Complete
    };
    let span = expansion
        .occurrences
        .iter()
        .map(|o| o.end.saturating_sub(o.start))
        .chain([series.max_span()])
        .max()
        .unwrap_or(0)
        .max(0);
    let starts_at = event
        .as_ref()
        .and_then(|e| chrono::DateTime::parse_from_rfc3339(&e.start).ok())
        .map(|m| m.timestamp());
    let ends_at = event
        .as_ref()
        .and_then(|e| chrono::DateTime::parse_from_rfc3339(&e.end).ok())
        .map(|m| m.timestamp());
    let index = ObjectIndex {
        uid: ical::clipped(&uid, MAX_TEXT),
        component: "VEVENT",
        summary: event.as_ref().map(|e| e.title.clone()).unwrap_or_default(),
        starts_at,
        ends_at,
        all_day: event.as_ref().is_some_and(|e| e.all_day),
        recurring,
        zone: series.zone_kind(),
        status: status_of(head),
        priority: None,
        completed_at: None,
        done: false,
        sort_key: starts_at.unwrap_or(i64::MAX),
        span,
        expansion: state,
        expanded: recurring.then_some(window),
        titles: series
            .titles()
            .into_iter()
            .map(|(position, title)| (position, title.to_string()))
            .collect(),
        categories: ical::categories_of(head),
        color: ical::color_of(head),
        goal: ical::goal_of(head),
        goal_done: ical::goal_done_of(head),
    };
    (index, expansion.occurrences)
}

fn derive_task(task: &Component, document: &ical::Document) -> ObjectIndex {
    let due = task.date("DUE");
    let start = task.date("DTSTART");
    let zone = due
        .as_ref()
        .or(start.as_ref())
        .map_or(ZoneKind::Utc, |d| d.zone(&document.zones).1);
    let all_day = due
        .as_ref()
        .or(start.as_ref())
        .is_some_and(DateValue::is_date);
    let ends_at = instant(due, &document.zones);
    let status = status_of(task);
    let completed_at = instant(task.date("COMPLETED"), &document.zones);
    let percent = task
        .value("PERCENT-COMPLETE")
        .and_then(|p| p.parse::<u32>().ok());
    ObjectIndex {
        uid: ical::clipped(task.value("UID").unwrap_or(""), MAX_TEXT),
        component: "VTODO",
        summary: task.text("SUMMARY", MAX_TEXT).unwrap_or_default(),
        starts_at: instant(start, &document.zones),
        ends_at,
        all_day,
        recurring: task.first("RRULE").is_some(),
        zone,
        done: status == "completed" || completed_at.is_some() || percent == Some(100),
        status,
        priority: task
            .value("PRIORITY")
            .and_then(|p| p.parse::<i64>().ok())
            .filter(|p| (1..=9).contains(p)),
        completed_at,
        sort_key: ends_at.unwrap_or(i64::MAX),
        span: 0,
        expansion: ExpansionState::Complete,
        expanded: None,
        titles: Vec::new(),
        categories: ical::categories_of(task),
        color: ical::color_of(task),
        goal: None,
        goal_done: false,
    }
}

/// Una serie que hay que volver a expandir porque la ventana se corrió.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaleSeries {
    pub id: i64,
    pub calendar_id: i64,
    pub raw_ical: String,
    /// El rango que cubren hoy sus ocurrencias guardadas.
    pub expanded: Option<Window>,
    pub truncated: bool,
}

/// Lo que se escribe de una serie al correr la ventana.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeriesShift {
    pub id: i64,
    pub calendar_id: i64,
    /// El rango que se esperaba encontrar: si el objeto cambió mientras se
    /// expandía —lo reescribió la sincronización—, no se toca.
    pub expected: Option<Window>,
    /// Si se reemplazan todas sus ocurrencias; si no, se borran sólo las que
    /// quedaron fuera de la ventana nueva.
    pub replace_all: bool,
    pub added: Vec<Occurrence>,
    pub expansion: ExpansionState,
    pub span: i64,
}

/// Lo que hay que escribir de una serie para la ventana nueva: todo, si nunca
/// se expandió, si quedó recortada o si la ventana vieja no toca la nueva; si
/// no, sólo lo que entró.
pub fn shift_series(stale: &StaleSeries, target: Window, limits: &ExpansionLimits) -> SeriesShift {
    let document = ical::parse_document(&stale.raw_ical);
    let series = EventSeries::from_document(&document, limits);
    let full = |series: &EventSeries| series.materialize(target.start, target.end, limits);
    let (replace_all, occurrences, truncated, invalid) = match (&series, stale.expanded) {
        (None, _) => (true, Vec::new(), false, false),
        (Some(series), Some(old))
            if !stale.truncated && old.start < target.end && target.start < old.end =>
        {
            let mut added = Vec::new();
            let mut truncated = false;
            let mut invalid = false;
            for (from, to) in [
                (target.start, old.start.min(target.end)),
                (old.end.max(target.start), target.end),
            ] {
                if from < to {
                    let part = series.materialize(from, to, limits);
                    truncated |= part.truncated;
                    invalid |= part.invalid_rule;
                    added.extend(part.occurrences);
                }
            }
            (false, added, truncated, invalid)
        }
        (Some(series), _) => {
            let expansion = full(series);
            (
                true,
                expansion.occurrences,
                expansion.truncated,
                expansion.invalid_rule,
            )
        }
    };
    let span = occurrences
        .iter()
        .map(|o| o.end.saturating_sub(o.start))
        .chain(series.as_ref().map(EventSeries::max_span))
        .max()
        .unwrap_or(0)
        .max(0);
    SeriesShift {
        id: stale.id,
        calendar_id: stale.calendar_id,
        expected: stale.expanded,
        replace_all,
        added: occurrences,
        expansion: if invalid {
            ExpansionState::Invalid
        } else if truncated {
            ExpansionState::Truncated
        } else {
            ExpansionState::Complete
        },
        span,
    }
}

impl Store {
    /// Los calendarios guardados.
    pub fn calendars(&self) -> Result<Vec<StoredCalendar>, StoreError> {
        let mut statement = self
            .connection
            .prepare("SELECT id, href, ctag FROM calendars ORDER BY id")
            .map_err(classify)?;
        let rows = statement
            .query_map([], |row| {
                Ok(StoredCalendar {
                    id: row.get(0)?,
                    href: row.get(1)?,
                    ctag: row.get(2)?,
                })
            })
            .map_err(classify)?;
        rows.collect::<Result<_, _>>().map_err(classify)
    }

    /// Da de alta los calendarios que listó el servidor, o les actualiza el
    /// nombre, el color y los componentes. No toca el `getctag`, que cambia
    /// recién al terminar cada uno. No borra los que faltan: eso va por
    /// [`Self::remove_calendar_chunk`].
    pub fn upsert_calendars(
        &mut self,
        calendars: &[CalendarListing],
    ) -> Result<Vec<StoredCalendar>, StoreError> {
        let transaction = self.connection.transaction().map_err(classify)?;
        let mut stored = Vec::with_capacity(calendars.len());
        let mut changed = false;
        {
            let mut current = transaction
                .prepare_cached(
                    "SELECT display_name, color, components FROM calendars WHERE href = ?1",
                )
                .map_err(classify)?;
            let mut upsert = transaction
                .prepare_cached(
                    "INSERT INTO calendars (href, display_name, color, components, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5)
                     ON CONFLICT (href) DO UPDATE SET
                       display_name = excluded.display_name, color = excluded.color,
                       components = excluded.components
                     RETURNING id, href, ctag",
                )
                .map_err(classify)?;
            for calendar in calendars {
                let components = calendar.components.join(",");
                let before: Option<(String, Option<String>, String)> = current
                    .query_row([&calendar.href], |row| {
                        Ok((row.get(0)?, row.get(1)?, row.get(2)?))
                    })
                    .optional()
                    .map_err(classify)?;
                changed |= before
                    != Some((
                        calendar.display_name.clone(),
                        calendar.color.clone(),
                        components.clone(),
                    ));
                stored.push(
                    upsert
                        .query_row(
                            rusqlite::params![
                                calendar.href,
                                calendar.display_name,
                                calendar.color,
                                components,
                                now_text()
                            ],
                            |row| {
                                Ok(StoredCalendar {
                                    id: row.get(0)?,
                                    href: row.get(1)?,
                                    ctag: row.get(2)?,
                                })
                            },
                        )
                        .map_err(classify)?,
                );
            }
        }
        let generation = if changed {
            Some(bump_generation(&transaction, CALENDAR_AREA)?)
        } else {
            None
        };
        transaction.commit().map_err(classify)?;
        if let Some(generation) = generation {
            self.note_change(CALENDAR_AREA, generation);
        }
        Ok(stored)
    }

    /// Borra una tanda de los objetos de un calendario que ya no está —con sus
    /// ocurrencias y recordatorios, por la cascada— y el calendario mismo
    /// cuando no le queda ninguno. Devuelve cuántos objetos se borraron: se
    /// llama hasta que devuelve cero.
    pub fn remove_calendar_chunk(&mut self, calendar_id: i64) -> Result<usize, StoreError> {
        let transaction = self.connection.transaction().map_err(classify)?;
        // No se lleva un cambio local sin confirmar: una fila marcada
        // (`pending_op`) se deja, igual que el guard de `apply_calendar_objects`
        // en la bajada. El empuje la resuelve y un re-sync posterior la limpia.
        let removed = transaction
            .execute(
                "DELETE FROM calendar_objects WHERE id IN
                   (SELECT id FROM calendar_objects
                     WHERE calendar_id = ?1 AND pending_op IS NULL LIMIT ?2)",
                rusqlite::params![calendar_id, WRITE_BATCH_ROWS as i64],
            )
            .map_err(classify)?;
        let mut changed = removed > 0;
        if removed == 0 {
            // El calendario se borra sólo cuando no le queda ningún objeto: si
            // sobreviven filas marcadas, borrarlo las arrastraría por la cascada
            // (`ON DELETE CASCADE`) y perdería el cambio local que el guard de
            // arriba acaba de proteger.
            changed |= transaction
                .execute(
                    "DELETE FROM calendars WHERE id = ?1
                      AND NOT EXISTS
                        (SELECT 1 FROM calendar_objects WHERE calendar_id = ?1)",
                    [calendar_id],
                )
                .map_err(classify)?
                > 0;
        }
        let generation = if changed {
            Some(bump_generation(&transaction, CALENDAR_AREA)?)
        } else {
            None
        };
        transaction.commit().map_err(classify)?;
        if let Some(generation) = generation {
            self.note_change(CALENDAR_AREA, generation);
        }
        Ok(removed)
    }

    /// El `sync-token` guardado de un calendario.
    pub fn calendar_sync_token(&self, href: &str) -> Result<Option<String>, StoreError> {
        self.connection
            .query_row(
                "SELECT token FROM sync_state WHERE area = 'calendar' AND collection = ?1",
                [href],
                |row| row.get::<_, Option<String>>(0),
            )
            .optional()
            .map(Option::flatten)
            .map_err(classify)
    }

    /// El ETag de cada objeto guardado de un calendario, por dirección.
    pub fn calendar_object_etags(
        &self,
        calendar_id: i64,
    ) -> Result<HashMap<String, Option<String>>, StoreError> {
        let mut statement = self
            .connection
            .prepare("SELECT href, etag FROM calendar_objects WHERE calendar_id = ?1")
            .map_err(classify)?;
        let rows = statement
            .query_map([calendar_id], |row| Ok((row.get(0)?, row.get(1)?)))
            .map_err(classify)?;
        rows.collect::<Result<_, _>>().map_err(classify)
    }

    /// Cuántos bytes ocupa el iCalendar crudo de toda la cuenta.
    pub fn calendar_raw_bytes(&self) -> Result<u64, StoreError> {
        self.connection
            .query_row(
                "SELECT coalesce(sum(octet_length(raw_ical)), 0) FROM calendar_objects",
                [],
                |row| row.get::<_, i64>(0),
            )
            .map(|bytes| bytes.max(0) as u64)
            .map_err(classify)
    }

    /// Cuántas ocurrencias hay guardadas en la cuenta.
    pub fn occurrence_count(&self) -> Result<u64, StoreError> {
        self.connection
            .query_row("SELECT count(*) FROM occurrences", [], |row| {
                row.get::<_, i64>(0)
            })
            .map(|count| count.max(0) as u64)
            .map_err(classify)
    }

    /// Cuántos recordatorios hay guardados en la cuenta.
    pub fn alarm_count(&self) -> Result<u64, StoreError> {
        self.connection
            .query_row("SELECT count(*) FROM alarms", [], |row| {
                row.get::<_, i64>(0)
            })
            .map(|count| count.max(0) as u64)
            .map_err(classify)
    }

    /// La ventana de la base, si ya se escribió algo del calendario.
    pub fn calendar_window(&self) -> Result<Option<Window>, StoreError> {
        read_window(&self.connection)
    }

    /// Re-aplica el aviso por defecto (`vasak-calendar#11`) a lo ya guardado
    /// cuando la preferencia cambió desde la última vez que se aplicó.
    ///
    /// El sync es incremental: un evento cuyo `ETag`/`CTag` no cambió no se
    /// vuelve a bajar ni a re-expandir, así que cambiar «el aviso por defecto» en
    /// la ventana no tocaría sus alarmas ya materializadas hasta que el evento
    /// cambie en el servidor —que puede no pasar nunca—. Esto cierra esa brecha:
    /// compara la preferencia de ahora contra la última aplicada (en
    /// `store_meta`) y, si cambió, **recalcula sólo las alarmas por defecto**, sin
    /// tocar las ocurrencias guardadas.
    ///
    /// Un cambio de preferencia sólo afecta a las alarmas por defecto (sintéticas,
    /// de los eventos **sin `VALARM`**), no al conjunto de ocurrencias. Por eso NO
    /// se re-expande: para cada evento sin `VALARM` propio se borran sus alarmas
    /// —que son todas el default sintético— y se reinsertan desde las **ocurrencias
    /// ya guardadas** (su `starts_at` menos el aviso nuevo, salvo las de todo el
    /// día). Así se cubren TODAS las ocurrencias guardadas: no hay una re-expansión
    /// que su deadline pueda recortar a un prefijo y dejar la cola con el aviso
    /// viejo. Las filas de `occurrences` —y sus pospuestos, que cuelgan de ellas
    /// por la cascada— no se tocan, así que el total de ocurrencias no cambia ni
    /// puede pasar `max_account_occurrences`. Un evento cuyo **maestro** trae
    /// `VALARM` se salta por completo: ninguna de sus ocurrencias recibe el
    /// default, sus alarmas son las del `VALARM`.
    ///
    /// **Series mixtas**: si el maestro no trae `VALARM` pero alguna excepción
    /// (`RECURRENCE-ID`) sí, sólo esas instancias conservan su `VALARM`; al resto
    /// del maestro se le re-deriva el default por instancia, excluyendo del borrado
    /// y la reinserción las identidades de esas excepciones (su `recurrence_id`).
    /// Se identifican parseando el `raw_ical` —sin re-expandir— con
    /// [`valarm_layout`], que mira sólo los `VEVENT` del `UID` del recurso y acota
    /// las excepciones a `max_overrides`, igual que la expansión que pobló
    /// `occurrences`.
    ///
    /// Devuelve cuántos eventos se recorrieron (0 si la preferencia no cambió, si
    /// todavía no hay nada guardado, o si el resultado pasaría
    /// `max_account_alarms` —ver abajo—).
    ///
    /// **El tope de alarmas por cuenta**: encender el aviso por defecto agrega una
    /// alarma a cada ocurrencia con hora sin `VALARM`, **encima** de las de los
    /// eventos con `VALARM` propio que ya gastaron su presupuesto, así que el total
    /// de alarmas sí puede crecer y pasar `max_account_alarms` (un full-sync
    /// cortaría con `AccountTooLarge`; este camino tiene que cortar igual). Si
    /// pasaría el tope, se descarta todo (rollback) y sólo se deja la marca al
    /// día, para no reintentar cada vuelta.
    ///
    /// shortcut: recorre todos los eventos en una transacción bajo el lock del
    /// almacén, sin lotear. No re-expande: parsea el `raw_ical` sólo para ver qué
    /// `VALARM` trae (maestro y excepciones), y la alarma por defecto la calcula con
    /// SQL sobre las ocurrencias ya guardadas. Para un calendario enorme convendría
    /// lotear con un cursor; subir si una vuelta se queda sin tiempo acá.
    pub fn reconcile_default_reminders(
        &mut self,
        limits: &ExpansionLimits,
        max_account_alarms: u64,
    ) -> Result<usize, StoreError> {
        let desired = encode_default_reminder(limits.default_reminder);
        if read_default_reminder(&self.connection)?.as_deref() == Some(desired.as_str()) {
            return Ok(0);
        }
        // Sin ventana guardada no hay ocurrencias materializadas que reconciliar:
        // se deja la marca al día y el primer sync de verdad las materializa con el
        // valor nuevo.
        if read_window(&self.connection)?.is_none() {
            write_default_reminder(&self.connection, &desired)?;
            return Ok(0);
        }

        let transaction = self.connection.transaction().map_err(classify)?;
        let events: Vec<(i64, String)> = {
            let mut statement = transaction
                .prepare(
                    "SELECT id, raw_ical FROM calendar_objects
                      WHERE component = 'VEVENT' ORDER BY id",
                )
                .map_err(classify)?;
            let rows = statement
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
                .map_err(classify)?;
            rows.collect::<Result<_, _>>().map_err(classify)?
        };

        let offset = limits.default_reminder;
        let mut count = 0usize;
        for (id, raw_ical) in events {
            let layout = valarm_layout(&raw_ical, limits.max_overrides);
            // Un evento cuyo maestro trae `VALARM` no recibe el aviso por defecto en
            // ninguna ocurrencia: se salta entero, sus alarmas son las del `VALARM`.
            if layout.master_has_valarm {
                continue;
            }
            // En una serie mixta —maestro sin `VALARM`, alguna excepción con la
            // suya— esas instancias conservan su alarma propia y quedan fuera de la
            // re-derivación; al resto del maestro, todas sus alarmas guardadas son el
            // default sintético y se recomputan **desde las ocurrencias ya guardadas,
            // sin re-expandir**: así se cubren todas —una re-expansión recortada por
            // su deadline podría dejar la cola con el valor viejo— sin tocar las filas
            // de `occurrences` ni sus pospuestos. `exclude` es vacío en el caso común
            // (sin excepciones con `VALARM`), donde esto es el borrado + reinserción
            // de siempre.
            let exclude = layout.override_valarm_rids;
            let mut delete_sql = String::from("DELETE FROM alarms WHERE object_id = ?");
            let mut delete_params: Vec<i64> = vec![id];
            append_recurrence_exclusion(&mut delete_sql, &mut delete_params, &exclude);
            transaction
                .prepare_cached(&delete_sql)
                .and_then(|mut s| s.execute(rusqlite::params_from_iter(delete_params.iter())))
                .map_err(classify)?;
            if let Some(off) = offset {
                let mut insert_sql = String::from(
                    "INSERT INTO alarms (object_id, recurrence_id, position, fires_at, action)
                         SELECT object_id, recurrence_id, 0, starts_at - ?, 'DISPLAY'
                           FROM occurrences WHERE object_id = ? AND all_day = 0",
                );
                let mut insert_params: Vec<i64> = vec![off, id];
                append_recurrence_exclusion(&mut insert_sql, &mut insert_params, &exclude);
                transaction
                    .prepare_cached(&insert_sql)
                    .and_then(|mut s| s.execute(rusqlite::params_from_iter(insert_params.iter())))
                    .map_err(classify)?;
            }
            count += 1;
        }

        // Si la re-derivación pasaría el tope de alarmas de la cuenta, no se
        // escribe: se descarta todo (rollback al soltar la transacción) y la marca
        // se deja al día aparte, para no reintentar en cada vuelta. Mismo corte que
        // haría un full-sync (`AccountTooLarge`), que es el único otro camino que
        // escribe alarmas. Las ocurrencias no se tocan, así que `max_account_occurrences`
        // no entra en juego.
        if count > 0 {
            let total: i64 = transaction
                .query_row("SELECT count(*) FROM alarms", [], |r| r.get(0))
                .map_err(classify)?;
            if total as u64 > max_account_alarms {
                drop(transaction);
                write_default_reminder(&self.connection, &desired)?;
                return Ok(0);
            }
        }

        write_default_reminder(&transaction, &desired)?;
        // Sólo se avisa —y se despierta al planificador de recordatorios— si
        // hubo algo que reescribir; un calendario sin eventos sólo mueve la marca.
        let generation = (count > 0)
            .then(|| bump_generation(&transaction, CALENDAR_AREA))
            .transpose()?;
        transaction.commit().map_err(classify)?;
        if let Some(generation) = generation {
            self.note_change(CALENDAR_AREA, generation);
        }
        Ok(count)
    }

    /// Escribe un lote en **una** transacción, y con el último, dónde quedó el
    /// calendario. Como `apply_contacts`: el calendario tiene que estar en esta
    /// base con el mismo `id` y dirección (si no, `Err(Missing)`), un objeto
    /// que ya estaba se reescribe en su lugar —mismo `id`—, y el lote se mide
    /// contra lo que le queda a la cuenta (`room`: iCalendar crudo,
    /// ocurrencias y recordatorios), por el cambio neto.
    ///
    /// **La ventana**: si la base no tiene, queda `window`, la del lote; si
    /// tiene otra, no se escribe nada ([`CalendarApplied::WindowMoved`]).
    pub fn apply_calendar_objects(
        &mut self,
        calendar: &StoredCalendar,
        ops: &[ObjectOp],
        window: Window,
        finish: Option<&CalendarProgress>,
        room: CalendarRoom,
    ) -> Result<CalendarApplied, StoreError> {
        if ops.len() > WRITE_BATCH_ROWS {
            return Err(StoreError::Sqlite(format!(
                "un lote de {} objetos pasa el tope de {WRITE_BATCH_ROWS}",
                ops.len()
            )));
        }
        let transaction = self.connection.transaction().map_err(classify)?;
        let exists: bool = transaction
            .query_row(
                "SELECT EXISTS (SELECT 1 FROM calendars WHERE id = ?1 AND href = ?2)",
                rusqlite::params![calendar.id, calendar.href],
                |row| row.get(0),
            )
            .map_err(classify)?;
        if !exists {
            return Err(StoreError::Missing);
        }
        match read_window(&transaction)? {
            Some(stored) if stored != window => return Ok(CalendarApplied::WindowMoved),
            Some(_) => {}
            None => write_window(&transaction, window)?,
        }

        let at = now_text();
        let mut net_bytes: i64 = 0;
        let mut net_occurrences: i64 = 0;
        let mut net_alarms: i64 = 0;
        let mut changed = false;
        for op in ops {
            match op {
                ObjectOp::Delete(href) => {
                    // La bajada no borra un objeto creado local que todavía no
                    // subió (`pending_op = 'put'`): el servidor dice que no está
                    // porque nunca lo tuvo. Un `'delete'` local coincide con el
                    // borrado del servidor, así que ése sí se aplica.
                    let mark = super::queue::pending_mark(
                        &transaction,
                        "calendar_objects",
                        "calendar_id",
                        calendar.id,
                        href,
                    )?;
                    if mark.as_deref() == Some("put") {
                        continue;
                    }
                    let gone: Option<(i64, i64)> = transaction
                        .prepare_cached(
                            "SELECT id, octet_length(raw_ical) FROM calendar_objects
                              WHERE calendar_id = ?1 AND href = ?2",
                        )
                        .and_then(|mut s| {
                            s.query_row(rusqlite::params![calendar.id, href], |r| {
                                Ok((r.get(0)?, r.get(1)?))
                            })
                            .optional()
                        })
                        .map_err(classify)?;
                    if let Some((id, bytes)) = gone {
                        net_occurrences -= occurrences_of(&transaction, id)?;
                        net_alarms -= alarms_of(&transaction, id)?;
                        transaction
                            .prepare_cached("DELETE FROM calendar_objects WHERE id = ?1")
                            .and_then(|mut s| s.execute([id]))
                            .map_err(classify)?;
                        net_bytes -= bytes;
                        changed = true;
                    }
                }
                ObjectOp::Upsert(row) => {
                    // La bajada no pisa un cambio local sin confirmar: si la
                    // fila está marcada (`pending_op`), se deja como está hasta
                    // que el empuje la resuelva.
                    let mark = super::queue::pending_mark(
                        &transaction,
                        "calendar_objects",
                        "calendar_id",
                        calendar.id,
                        &row.href,
                    )?;
                    if mark.is_some() {
                        continue;
                    }
                    let before: Option<(i64, i64)> = transaction
                        .prepare_cached(
                            "SELECT id, octet_length(raw_ical) FROM calendar_objects
                              WHERE calendar_id = ?1 AND href = ?2",
                        )
                        .and_then(|mut s| {
                            s.query_row(rusqlite::params![calendar.id, row.href], |r| {
                                Ok((r.get(0)?, r.get(1)?))
                            })
                            .optional()
                        })
                        .map_err(classify)?;
                    if let Some((id, bytes)) = before {
                        net_bytes -= bytes;
                        net_occurrences -= occurrences_of(&transaction, id)?;
                        net_alarms -= alarms_of(&transaction, id)?;
                    }
                    net_bytes += row.raw_ical.len() as i64;
                    net_occurrences += row.occurrences.len() as i64;
                    net_alarms += alarm_rows(&row.occurrences) as i64;
                    upsert_object(&transaction, calendar.id, row, &at)?;
                    changed = true;
                }
            }
        }
        if room.exceeded_by(net_bytes, net_occurrences, net_alarms) {
            // Sin `commit`: al soltarse, la transacción se deshace entera.
            return Ok(CalendarApplied::OverCap);
        }

        if let Some(finish) = finish {
            match &finish.token {
                Some(token) => transaction.execute(
                    "INSERT INTO sync_state (area, collection, token, updated_at)
                     VALUES ('calendar', ?1, ?2, ?3)
                     ON CONFLICT (area, collection) DO UPDATE SET
                       token = excluded.token, updated_at = excluded.updated_at",
                    rusqlite::params![calendar.href, token, at],
                ),
                None => transaction.execute(
                    "DELETE FROM sync_state WHERE area = 'calendar' AND collection = ?1",
                    [&calendar.href],
                ),
            }
            .map_err(classify)?;
            transaction
                .execute(
                    "UPDATE calendars SET ctag = ?1, updated_at = ?2 WHERE id = ?3",
                    rusqlite::params![finish.ctag, at, calendar.id],
                )
                .map_err(classify)?;
        }

        let generation = if changed {
            Some(bump_generation(&transaction, CALENDAR_AREA)?)
        } else {
            None
        };
        transaction.commit().map_err(classify)?;
        if let Some(generation) = generation {
            self.note_change(CALENDAR_AREA, generation);
        }
        Ok(CalendarApplied::Written {
            net_bytes,
            net_occurrences,
            net_alarms,
        })
    }

    /// Encola un `put` de un evento o una tarea: escribe el crudo **ya mismo**
    /// en la base, marcado con `pending_op = 'put'`, y suma la op con el cuerpo
    /// y el `base_etag`. La fila queda con `etag = base_etag` (nulo al crear):
    /// no es el del servidor todavía, y así la bajada no cree que cambió hasta
    /// que el empuje lo confirme. La ventana con la que se derivó tiene que ser
    /// la de la base; si la base no tiene ventana, queda `window`.
    ///
    /// El calendario tiene que estar en esta base (mismo `id` y dirección), como
    /// en [`Self::apply_calendar_objects`]; si no, `Err(Missing)`.
    // Lo encola la superficie D-Bus de escritura (`PutEvent` en `store_api.rs`),
    // y lo ejercitan también las pruebas.
    pub fn enqueue_calendar_put(
        &mut self,
        calendar: &StoredCalendar,
        row: &ObjectRow,
        window: Window,
    ) -> Result<(), StoreError> {
        let transaction = self.connection.transaction().map_err(classify)?;
        let exists: bool = transaction
            .query_row(
                "SELECT EXISTS (SELECT 1 FROM calendars WHERE id = ?1 AND href = ?2)",
                rusqlite::params![calendar.id, calendar.href],
                |row| row.get(0),
            )
            .map_err(classify)?;
        if !exists {
            return Err(StoreError::Missing);
        }
        match read_window(&transaction)? {
            Some(_) => {}
            None => write_window(&transaction, window)?,
        }
        let at = now_text();
        upsert_object(&transaction, calendar.id, row, &at)?;
        transaction
            .execute(
                "UPDATE calendar_objects SET pending_op = 'put'
                  WHERE calendar_id = ?1 AND href = ?2",
                rusqlite::params![calendar.id, row.href],
            )
            .map_err(classify)?;
        super::queue::enqueue_put_op(
            &transaction,
            CALENDAR_AREA,
            &calendar.href,
            &row.href,
            row.etag.as_deref(),
            row.raw_ical.as_bytes(),
        )?;
        let generation = bump_generation(&transaction, CALENDAR_AREA)?;
        transaction.commit().map_err(classify)?;
        self.note_change(CALENDAR_AREA, generation);
        Ok(())
    }

    /// Un calendario por su `id`, para encolar una escritura en él. `None` si no
    /// está en esta base. Lo usa la superficie D-Bus de escritura
    /// (`store_api.rs`): la ventana nombra el calendario por el número de su `id`
    /// global, y de acá sale su `href`, que es con lo que la cola habla con el
    /// servidor.
    pub fn calendar_by_id(&self, id: i64) -> Result<Option<StoredCalendar>, StoreError> {
        self.connection
            .query_row(
                "SELECT id, href, ctag FROM calendars WHERE id = ?1",
                [id],
                |row| {
                    Ok(StoredCalendar {
                        id: row.get(0)?,
                        href: row.get(1)?,
                        ctag: row.get(2)?,
                    })
                },
            )
            .optional()
            .map_err(classify)
    }

    /// El calendario, el `href` y el iCalendar crudo de un objeto por su `id`,
    /// para editarlo o borrarlo. `None` si no está. El crudo es la fuente sobre
    /// la que la escritura conservadora aplica el parche (decisión 3); el `href`
    /// y el del calendario son el alcance con el que la cola lo identifica en el
    /// servidor.
    pub fn event_target(
        &self,
        id: i64,
    ) -> Result<Option<(StoredCalendar, String, String)>, StoreError> {
        self.connection
            .query_row(
                "SELECT c.id, c.href, c.ctag, o.href, o.raw_ical
                   FROM calendar_objects o JOIN calendars c ON c.id = o.calendar_id
                  WHERE o.id = ?1",
                [id],
                |row| {
                    let calendar = StoredCalendar {
                        id: row.get(0)?,
                        href: row.get(1)?,
                        ctag: row.get(2)?,
                    };
                    Ok((calendar, row.get(3)?, row.get(4)?))
                },
            )
            .optional()
            .map_err(classify)
    }

    /// El `id` de un objeto por su calendario y su `href`, recién encolado un
    /// `put` que lo creó: es lo que la respuesta de D-Bus le devuelve a la
    /// ventana para que lo vuelva a pedir.
    pub fn object_id_by_href(
        &self,
        calendar_id: i64,
        href: &str,
    ) -> Result<Option<i64>, StoreError> {
        self.connection
            .query_row(
                "SELECT id FROM calendar_objects WHERE calendar_id = ?1 AND href = ?2",
                rusqlite::params![calendar_id, href],
                |row| row.get(0),
            )
            .optional()
            .map_err(classify)
    }

    /// Las series cuyas ocurrencias guardadas no cubren `target`: las que hay
    /// que volver a expandir al correr la ventana. De a `limit`, por `id`,
    /// después de `after`.
    pub fn stale_series(
        &self,
        target: Window,
        after: i64,
        limit: usize,
    ) -> Result<Vec<StaleSeries>, StoreError> {
        let mut statement = self
            .connection
            .prepare(
                "SELECT id, calendar_id, raw_ical, expanded_from, expanded_to, expansion
                   FROM calendar_objects
                  WHERE recurring = 1 AND component = 'VEVENT' AND id > ?1
                    AND (expanded_from IS NOT ?2 OR expanded_to IS NOT ?3)
                  ORDER BY id LIMIT ?4",
            )
            .map_err(classify)?;
        let rows = statement
            .query_map(
                rusqlite::params![after, target.start, target.end, limit as i64],
                |row| {
                    let from: Option<i64> = row.get(3)?;
                    let to: Option<i64> = row.get(4)?;
                    Ok(StaleSeries {
                        id: row.get(0)?,
                        calendar_id: row.get(1)?,
                        raw_ical: row.get(2)?,
                        expanded: from.zip(to).map(|(start, end)| Window { start, end }),
                        truncated: row.get::<_, String>(5)? == "truncated",
                    })
                },
            )
            .map_err(classify)?;
        rows.collect::<Result<_, _>>().map_err(classify)
    }

    /// Escribe un lote de series con la ventana `target` y, con `last`, deja
    /// esa ventana en la base. Devuelve cuántas ocurrencias y recordatorios
    /// sumó (o restó) a la cuenta, u `OverCap` sin escribir nada si no entran
    /// en `room`.
    ///
    /// Una serie que no está como se la leyó —la reescribió la sincronización,
    /// o se borró— no se toca. Sube la generación sólo si cambió alguna fila.
    pub fn apply_window_shift(
        &mut self,
        target: Window,
        shifts: &[SeriesShift],
        last: bool,
        room: CalendarRoom,
        limits: &ExpansionLimits,
    ) -> Result<CalendarApplied, StoreError> {
        let transaction = self.connection.transaction().map_err(classify)?;
        let mut net: i64 = 0;
        let mut net_alarms: i64 = 0;
        let mut changed = false;
        for shift in shifts {
            let current: Option<(Option<i64>, Option<i64>)> = transaction
                .prepare_cached(
                    "SELECT expanded_from, expanded_to FROM calendar_objects
                      WHERE id = ?1 AND recurring = 1",
                )
                .and_then(|mut s| {
                    s.query_row([shift.id], |r| Ok((r.get(0)?, r.get(1)?)))
                        .optional()
                })
                .map_err(classify)?;
            let expected = shift.expected.map(|w| (Some(w.start), Some(w.end)));
            if current.is_none() || current != Some(expected.unwrap_or((None, None))) {
                continue;
            }
            // Los recordatorios se van con sus ocurrencias, por la cascada:
            // se cuentan antes y después.
            net_alarms -= alarms_of(&transaction, shift.id)?;
            // En un reemplazo total (una serie recortada) hay que preservar los
            // pospuestos de las ocurrencias que sobreviven, como en
            // `upsert_object`: la cascada se los lleva al borrar (`#11`). El otro
            // caso sólo borra las ocurrencias fuera de la ventana, que se van de
            // verdad con sus pospuestos.
            let snoozes = if shift.replace_all {
                super::reminder_snooze::saved_for(&transaction, shift.id)?
            } else {
                Vec::new()
            };
            let removed = if shift.replace_all {
                transaction
                    .prepare_cached("DELETE FROM occurrences WHERE object_id = ?1")
                    .and_then(|mut s| s.execute([shift.id]))
            } else {
                transaction
                    .prepare_cached(
                        "DELETE FROM occurrences WHERE object_id = ?1
                            AND (starts_at < ?2 OR starts_at >= ?3)",
                    )
                    .and_then(|mut s| {
                        s.execute(rusqlite::params![shift.id, target.start, target.end])
                    })
            }
            .map_err(classify)?;
            net -= removed as i64;
            changed |= removed > 0;
            // Lo que quedó de antes más lo nuevo no pasa el tope por objeto:
            // lo que sobra no entra, y la serie queda recortada.
            let kept = occurrences_of(&transaction, shift.id)? as usize;
            let room_here = limits.max_occurrences.saturating_sub(kept);
            let expansion = if shift.added.len() > room_here {
                ExpansionState::Truncated
            } else {
                shift.expansion
            };
            for occurrence in shift.added.iter().take(room_here) {
                insert_occurrence(&transaction, shift.id, shift.calendar_id, occurrence)?;
                net += 1;
                changed = true;
            }
            if !snoozes.is_empty() {
                let surviving: std::collections::HashSet<i64> = shift
                    .added
                    .iter()
                    .take(room_here)
                    .map(|o| o.recurrence_id)
                    .collect();
                for (recurrence_id, position, fires_at, created_at) in snoozes {
                    if surviving.contains(&recurrence_id) {
                        super::reminder_snooze::upsert(
                            &transaction,
                            shift.id,
                            recurrence_id,
                            position,
                            fires_at,
                            created_at,
                        )?;
                    }
                }
            }
            net_alarms += alarms_of(&transaction, shift.id)?;
            transaction
                .prepare_cached(
                    "UPDATE calendar_objects SET expanded_from = ?2, expanded_to = ?3,
                            expansion = ?4, span = max(span, ?5)
                      WHERE id = ?1",
                )
                .and_then(|mut s| {
                    s.execute(rusqlite::params![
                        shift.id,
                        target.start,
                        target.end,
                        expansion.as_str(),
                        shift.span
                    ])
                })
                .map_err(classify)?;
        }
        if room.exceeded_by(0, net, net_alarms) {
            return Ok(CalendarApplied::OverCap);
        }
        if last {
            write_window(&transaction, target)?;
        }
        let generation = if changed {
            Some(bump_generation(&transaction, CALENDAR_AREA)?)
        } else {
            None
        };
        transaction.commit().map_err(classify)?;
        if let Some(generation) = generation {
            self.note_change(CALENDAR_AREA, generation);
        }
        Ok(CalendarApplied::Written {
            net_bytes: 0,
            net_occurrences: net,
            net_alarms,
        })
    }
}

fn read_window(connection: &rusqlite::Connection) -> Result<Option<Window>, StoreError> {
    let value: Option<String> = connection
        .query_row(
            "SELECT value FROM store_meta WHERE key = ?1",
            [WINDOW_KEY],
            |row| row.get(0),
        )
        .optional()
        .map_err(classify)?;
    Ok(value.as_deref().and_then(Window::decode))
}

fn write_window(connection: &rusqlite::Connection, window: Window) -> Result<(), StoreError> {
    connection
        .execute(
            "INSERT INTO store_meta (key, value) VALUES (?1, ?2)
             ON CONFLICT (key) DO UPDATE SET value = excluded.value",
            rusqlite::params![WINDOW_KEY, window.encode()],
        )
        .map(|_| ())
        .map_err(classify)
}

/// Cómo están repartidos los `VALARM` de un recurso, para reconciliar el aviso
/// por defecto por instancia. Se mira con el **mismo criterio que la expansión**
/// que pobló `occurrences` ([`crate::ical::recurrence`]'s `from_document`): un
/// recurso de CalDAV es UN objeto de un solo `UID`, así que se consideran sólo
/// los `VEVENT` de ese `UID` —el del primero—, y las excepciones se acotan a
/// `max_overrides`. Si no se filtrara por `UID`, un servidor hostil podría colar
/// en el recurso un `VEVENT` de otro `UID` con un `RECURRENCE-ID` que choque con
/// una ocurrencia real y, con su `VALARM`, sacarla de la reconciliación (dejando
/// un aviso viejo, o sin borrar un default apagado). Sólo parsea; no expande.
struct ValarmLayout {
    /// El maestro (el `VEVENT` del recurso sin `RECURRENCE-ID`) trae `VALARM`:
    /// ninguna ocurrencia recibe el default, se salta el evento entero.
    master_has_valarm: bool,
    /// Las identidades (`recurrence_id`, en segundos UTC) de las excepciones con
    /// `VALARM` propio: en una serie mixta son las ocurrencias que NO reciben el
    /// default y que la reconciliación excluye del borrado y la reinserción. El
    /// `recurrence_id` se resuelve igual que en la expansión, así que coincide
    /// con el guardado en `occurrences`.
    override_valarm_rids: Vec<i64>,
}

fn valarm_layout(raw: &str, max_overrides: usize) -> ValarmLayout {
    let document = ical::parse_document(raw);
    let events: Vec<&Component> = document
        .components
        .iter()
        .filter(|c| c.name == "VEVENT")
        .collect();
    let uid = events.first().and_then(|c| c.value("UID")).unwrap_or("");
    let master_has_valarm = events
        .iter()
        .filter(|c| c.value("UID").unwrap_or("") == uid)
        .filter(|c| c.first("RECURRENCE-ID").is_none())
        .any(|c| c.children.iter().any(|child| child.name == "VALARM"));
    let override_valarm_rids = events
        .iter()
        .filter(|c| c.value("UID").unwrap_or("") == uid)
        .filter(|c| c.first("RECURRENCE-ID").is_some())
        .take(max_overrides)
        .filter(|c| c.children.iter().any(|child| child.name == "VALARM"))
        .filter_map(|c| {
            let property = c.first("RECURRENCE-ID")?;
            DateValue::parse(&property.value, &property.params)?
                .resolve(&document.zones)
                .map(|(moment, _)| moment.timestamp())
        })
        .collect();
    ValarmLayout {
        master_has_valarm,
        override_valarm_rids,
    }
}

/// Agrega `AND recurrence_id NOT IN (?, ?, …)` a `sql` y empuja los `rid` a
/// `params`, en orden. Vacío no agrega nada (el caso común: sin excepciones con
/// `VALARM`). Los placeholders son anónimos, así que `params` tiene que armarse
/// en el mismo orden en que aparecen en la consulta.
fn append_recurrence_exclusion(sql: &mut String, params: &mut Vec<i64>, exclude: &[i64]) {
    if exclude.is_empty() {
        return;
    }
    sql.push_str(" AND recurrence_id NOT IN (");
    for (i, rid) in exclude.iter().enumerate() {
        if i > 0 {
            sql.push(',');
        }
        sql.push('?');
        params.push(*rid);
    }
    sql.push(')');
}

/// Cómo se guarda el aviso por defecto ya aplicado: los segundos antes del
/// comienzo, o la cadena vacía si estaba apagado. Es lo que se compara contra la
/// preferencia de ahora para decidir si hay que re-derivar.
fn encode_default_reminder(offset: Option<i64>) -> String {
    offset.map(|o| o.to_string()).unwrap_or_default()
}

fn read_default_reminder(connection: &rusqlite::Connection) -> Result<Option<String>, StoreError> {
    connection
        .query_row(
            "SELECT value FROM store_meta WHERE key = ?1",
            [DEFAULT_REMINDER_KEY],
            |row| row.get(0),
        )
        .optional()
        .map_err(classify)
}

fn write_default_reminder(
    connection: &rusqlite::Connection,
    value: &str,
) -> Result<(), StoreError> {
    connection
        .execute(
            "INSERT INTO store_meta (key, value) VALUES (?1, ?2)
             ON CONFLICT (key) DO UPDATE SET value = excluded.value",
            rusqlite::params![DEFAULT_REMINDER_KEY, value],
        )
        .map(|_| ())
        .map_err(classify)
}

fn occurrences_of(transaction: &rusqlite::Transaction<'_>, id: i64) -> Result<i64, StoreError> {
    transaction
        .prepare_cached("SELECT count(*) FROM occurrences WHERE object_id = ?1")
        .and_then(|mut s| s.query_row([id], |r| r.get(0)))
        .map_err(classify)
}

/// Los recordatorios de un objeto: por la clave primaria, que empieza por él.
fn alarms_of(transaction: &rusqlite::Transaction<'_>, id: i64) -> Result<i64, StoreError> {
    transaction
        .prepare_cached("SELECT count(*) FROM alarms WHERE object_id = ?1")
        .and_then(|mut s| s.query_row([id], |r| r.get(0)))
        .map_err(classify)
}

fn insert_occurrence(
    transaction: &rusqlite::Transaction<'_>,
    object_id: i64,
    calendar_id: i64,
    occurrence: &Occurrence,
) -> Result<(), StoreError> {
    transaction
        .prepare_cached(
            "INSERT INTO occurrences
               (object_id, recurrence_id, calendar_id, starts_at, ends_at, all_day, title)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT (object_id, recurrence_id) DO NOTHING",
        )
        .and_then(|mut s| {
            s.execute(rusqlite::params![
                object_id,
                occurrence.recurrence_id,
                calendar_id,
                occurrence.start,
                occurrence.end,
                occurrence.all_day,
                occurrence.title
            ])
        })
        .map_err(classify)?;
    for alarm in &occurrence.alarms {
        transaction
            .prepare_cached(
                "INSERT INTO alarms (object_id, recurrence_id, position, fires_at, action)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT (object_id, recurrence_id, position) DO NOTHING",
            )
            .and_then(|mut s| {
                s.execute(rusqlite::params![
                    object_id,
                    occurrence.recurrence_id,
                    alarm.position,
                    alarm.at,
                    alarm.action
                ])
            })
            .map_err(classify)?;
    }
    Ok(())
}

fn upsert_object(
    transaction: &rusqlite::Transaction<'_>,
    calendar_id: i64,
    row: &ObjectRow,
    at: &str,
) -> Result<(), StoreError> {
    let index = &row.index;
    let id: i64 = transaction
        .prepare_cached(
            "INSERT INTO calendar_objects
               (calendar_id, href, etag, uid, component, summary, starts_at, ends_at, all_day,
                recurring, zone, status, priority, completed_at, done, sort_key, span,
                expansion, expanded_from, expanded_to, categories, color, raw_ical, updated_at,
                goal, goal_done)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16,
                     ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26)
             ON CONFLICT (calendar_id, href) DO UPDATE SET
               etag = excluded.etag, uid = excluded.uid, component = excluded.component,
               summary = excluded.summary, starts_at = excluded.starts_at,
               ends_at = excluded.ends_at, all_day = excluded.all_day,
               recurring = excluded.recurring, zone = excluded.zone, status = excluded.status,
               priority = excluded.priority, completed_at = excluded.completed_at,
               done = excluded.done, sort_key = excluded.sort_key, span = excluded.span,
               expansion = excluded.expansion, expanded_from = excluded.expanded_from,
               expanded_to = excluded.expanded_to, categories = excluded.categories,
               color = excluded.color, raw_ical = excluded.raw_ical,
               updated_at = excluded.updated_at, goal = excluded.goal,
               goal_done = excluded.goal_done
             RETURNING id",
        )
        .and_then(|mut s| {
            s.query_row(
                rusqlite::params![
                    calendar_id,
                    row.href,
                    row.etag,
                    index.uid,
                    index.component,
                    index.summary,
                    index.starts_at,
                    index.ends_at,
                    index.all_day,
                    index.recurring,
                    index.zone.as_str(),
                    index.status,
                    index.priority,
                    index.completed_at,
                    index.done,
                    index.sort_key,
                    index.span,
                    index.expansion.as_str(),
                    index.expanded.map(|w| w.start),
                    index.expanded.map(|w| w.end),
                    categories_json(&index.categories),
                    index.color,
                    row.raw_ical,
                    at,
                    index.goal,
                    index.goal_done
                ],
                |r| r.get(0),
            )
        })
        .map_err(classify)?;
    // Las ocurrencias de antes se van —con sus recordatorios, por la cascada—
    // y se escriben las de ahora. Antes de borrarlas guardo los pospuestos: la
    // cascada se los lleva, pero los de una ocurrencia que sobrevive a la
    // reescritura (un cambio de título entre posponer y disparar, p. ej.) tienen
    // que volver, o el recordatorio pospuesto no vuelve a avisar (`#11`).
    let snoozes = super::reminder_snooze::saved_for(transaction, id)?;
    transaction
        .prepare_cached("DELETE FROM occurrences WHERE object_id = ?1")
        .and_then(|mut s| s.execute([id]))
        .map_err(classify)?;
    for occurrence in &row.occurrences {
        insert_occurrence(transaction, id, calendar_id, occurrence)?;
    }
    if !snoozes.is_empty() {
        let surviving: std::collections::HashSet<i64> =
            row.occurrences.iter().map(|o| o.recurrence_id).collect();
        for (recurrence_id, position, fires_at, created_at) in snoozes {
            if surviving.contains(&recurrence_id) {
                super::reminder_snooze::upsert(
                    transaction,
                    id,
                    recurrence_id,
                    position,
                    fires_at,
                    created_at,
                )?;
            }
        }
    }
    // Los títulos de las excepciones, una vez por objeto y no por ocurrencia.
    transaction
        .prepare_cached("DELETE FROM object_titles WHERE object_id = ?1")
        .and_then(|mut s| s.execute([id]))
        .map_err(classify)?;
    for (position, summary) in &index.titles {
        transaction
            .prepare_cached(
                "INSERT INTO object_titles (object_id, position, summary) VALUES (?1, ?2, ?3)",
            )
            .and_then(|mut s| s.execute(rusqlite::params![id, position, summary]))
            .map_err(classify)?;
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::super::contacts::tests::open_store;
    use super::super::paths::tests::TempDir;
    use super::*;

    pub(crate) fn at(text: &str) -> i64 {
        chrono::DateTime::parse_from_rfc3339(text)
            .unwrap()
            .timestamp()
    }

    /// La ventana del 26 de septiembre de 2026.
    pub(crate) fn window() -> Window {
        Window::around(Utc.with_ymd_and_hms(2026, 9, 26, 15, 0, 0).unwrap())
    }

    pub(crate) fn object(href: &str, raw: &str, window: Window) -> Box<ObjectRow> {
        let (index, occurrences) = derive_with_occurrences(raw, window, &ExpansionLimits::DEFAULT);
        Box::new(ObjectRow {
            href: href.into(),
            etag: Some("\"1\"".into()),
            raw_ical: raw.into(),
            index,
            occurrences,
        })
    }

    pub(crate) fn weekly(uid: &str, start: &str) -> String {
        format!(
            "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:{uid}\r\nSUMMARY:Semanal {uid}\r\n\
             DTSTART:{start}\r\nDURATION:PT1H\r\nRRULE:FREQ=WEEKLY\r\n\
             BEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT10M\r\nEND:VALARM\r\n\
             END:VEVENT\r\nEND:VCALENDAR\r\n"
        )
    }

    pub(crate) fn calendar(store: &mut Store, href: &str) -> StoredCalendar {
        store
            .upsert_calendars(&[CalendarListing {
                href: href.into(),
                display_name: "Personal".into(),
                color: Some("#FF0000".into()),
                components: vec!["VEVENT".into(), "VTODO".into()],
            }])
            .unwrap()
            .into_iter()
            .find(|c| c.href == href)
            .unwrap()
    }

    fn count(store: &Store, sql: &str) -> i64 {
        store
            .connection()
            .query_row(sql, [], |row| row.get(0))
            .unwrap()
    }

    /// Las categorías van a la columna como un arreglo JSON y vuelven iguales,
    /// con la coma y las comillas de adentro; lo que no es un arreglo de textos
    /// (una base vieja, un valor roto) da una lista vacía y no un error.
    #[test]
    fn las_categorias_van_y_vuelven_de_la_columna_y_lo_roto_es_vacio() {
        let categories = vec!["a".to_string(), "b,c".to_string(), "d\"e".to_string()];
        let stored = categories_json(&categories);
        assert_eq!(categories_from_json(&stored), categories);
        assert_eq!(categories_json(&[]), "[]");
        assert!(categories_from_json("[]").is_empty());
        for broken in ["", "null", "a,b", "{\"a\":1}", "[1,2]", "[\"a\""] {
            assert!(categories_from_json(broken).is_empty(), "{broken:?}");
        }
    }

    /// Lo derivado del `VEVENT` de cabecera lleva categorías y color, y una
    /// tarea también.
    #[test]
    fn lo_derivado_de_un_evento_y_de_una_tarea_lleva_categorias_y_color() {
        let event = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:e\r\nDTSTART:20260926T120000Z\r\n\
                     CATEGORIES:a,b\\,c\r\nCOLOR:tomato\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        let index = derive_object(event, window(), &ExpansionLimits::DEFAULT);
        assert_eq!(index.categories, vec!["a".to_string(), "b,c".to_string()]);
        assert_eq!(index.color.as_deref(), Some("tomato"));

        let task = "BEGIN:VCALENDAR\r\nBEGIN:VTODO\r\nUID:t\r\nDUE:20260926T120000Z\r\n\
                    CATEGORIES:casa\r\nEND:VTODO\r\nEND:VCALENDAR\r\n";
        let index = derive_object(task, window(), &ExpansionLimits::DEFAULT);
        assert_eq!(index.categories, vec!["casa".to_string()]);
        assert_eq!(index.color, None);
    }

    #[test]
    fn la_ventana_va_de_doce_meses_atras_a_veinticuatro_adelante() {
        let w = window();
        assert_eq!(crate::ical::rfc3339(w.start), "2025-09-26T00:00:00+00:00");
        assert_eq!(crate::ical::rfc3339(w.end), "2028-09-26T00:00:00+00:00");
        // Todo el día de hoy da la misma.
        assert_eq!(
            Window::around(Utc.with_ymd_and_hms(2026, 9, 26, 0, 0, 1).unwrap()),
            w
        );
        assert_eq!(Window::decode(&w.encode()), Some(w));
        assert_eq!(Window::decode("9,1"), None);
        assert_eq!(Window::decode("basura"), None);
    }

    /// Una serie se guarda con sus ocurrencias **en la ventana**, cada una con
    /// su recordatorio; un evento suelto de hace diez años, entero.
    #[test]
    fn una_serie_se_guarda_expandida_en_la_ventana() {
        let temp = TempDir::new("cal-serie");
        let mut store = open_store(&temp);
        let cal = calendar(&mut store, "https://x/c/");
        let w = window();
        let old = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:viejo\r\nSUMMARY:Viejo\r\n\
                   DTSTART:20160101T100000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        let applied = store
            .apply_calendar_objects(
                &cal,
                &[
                    ObjectOp::Upsert(object(
                        "https://x/c/s.ics",
                        &weekly("s", "20200106T090000Z"),
                        w,
                    )),
                    ObjectOp::Upsert(object("https://x/c/v.ics", old, w)),
                ],
                w,
                None,
                CalendarRoom::UNLIMITED,
            )
            .unwrap();
        let weeks = count(
            &store,
            "SELECT count(*) FROM occurrences WHERE object_id = 1",
        );
        assert!((156..=158).contains(&weeks), "{weeks} semanas en tres años");
        assert_eq!(
            applied,
            CalendarApplied::Written {
                net_bytes: (weekly("s", "20200106T090000Z").len() + old.len()) as i64,
                net_occurrences: weeks + 1,
                // Las de la serie (trae su VALARM) más la del aviso por defecto
                // del suelto, que no trae ninguno.
                net_alarms: weeks + 1
            }
        );
        let (from, to): (i64, i64) = store
            .connection()
            .query_row(
                "SELECT min(starts_at), max(starts_at) FROM occurrences WHERE object_id = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert!(from >= w.start && to < w.end);
        assert_eq!(count(&store, "SELECT count(*) FROM alarms"), weeks + 1);
        assert_eq!(
            count(
                &store,
                "SELECT count(*) FROM occurrences WHERE object_id = 2"
            ),
            1,
            "el suelto se guarda aunque esté fuera de la ventana"
        );
        assert_eq!(store.calendar_window().unwrap(), Some(w));
    }

    /// Una serie semanal con `VALARM` de `count` repeticiones.
    fn counted(summary: &str, count: u32) -> String {
        format!(
            "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:c\r\nSUMMARY:{summary}\r\n\
             DTSTART:20260105T090000Z\r\nDURATION:PT1H\r\nRRULE:FREQ=WEEKLY;COUNT={count}\r\n\
             BEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT10M\r\nEND:VALARM\r\n\
             END:VEVENT\r\nEND:VCALENDAR\r\n"
        )
    }

    fn rewrite(store: &mut Store, cal: &StoredCalendar, raw: &str) {
        let w = window();
        store
            .apply_calendar_objects(
                cal,
                &[ObjectOp::Upsert(object("https://x/c/c.ics", raw, w))],
                w,
                None,
                CalendarRoom::UNLIMITED,
            )
            .unwrap();
    }

    fn snoozed_recurrences(store: &Store) -> Vec<i64> {
        let mut statement = store
            .connection()
            .prepare("SELECT recurrence_id FROM reminder_snoozes ORDER BY recurrence_id")
            .unwrap();
        statement
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    }

    /// `vasak-calendar#11`: un recordatorio pospuesto sobrevive a que el evento se
    /// reescriba (un resync con otro `ctag`) entre posponer y la hora pospuesta;
    /// la cascada de borrar las ocurrencias se lo llevaba y no volvía a avisar.
    #[test]
    fn un_recordatorio_pospuesto_sobrevive_a_reescribir_el_evento() {
        let temp = TempDir::new("cal-pospuesto");
        let mut store = open_store(&temp);
        let cal = calendar(&mut store, "https://x/c/");
        rewrite(&mut store, &cal, &counted("Antes", 3));
        let recurrence_id: i64 = store
            .connection()
            .query_row(
                "SELECT recurrence_id FROM occurrences ORDER BY starts_at LIMIT 1",
                [],
                |row| row.get(0),
            )
            .unwrap();
        store
            .snooze_reminder(1, recurrence_id, 0, at("2026-01-05T09:30:00Z"), 1)
            .unwrap();

        rewrite(&mut store, &cal, &counted("Después", 3));

        let kept: (i64, i64, i64) = store
            .connection()
            .query_row(
                "SELECT recurrence_id, fires_at, created_at FROM reminder_snoozes",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(kept, (recurrence_id, at("2026-01-05T09:30:00Z"), 1));
    }

    /// Lo contrario: el pospuesto de una ocurrencia que desapareció de verdad no
    /// vuelve, y el de la que sigue sí.
    #[test]
    fn el_pospuesto_de_una_ocurrencia_que_desaparece_no_se_repone() {
        let temp = TempDir::new("cal-pospuesto-baja");
        let mut store = open_store(&temp);
        let cal = calendar(&mut store, "https://x/c/");
        rewrite(&mut store, &cal, &counted("Serie", 3));
        let ids: Vec<i64> = {
            let mut statement = store
                .connection()
                .prepare("SELECT recurrence_id FROM occurrences ORDER BY starts_at")
                .unwrap();
            statement
                .query_map([], |row| row.get(0))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap()
        };
        assert_eq!(ids.len(), 3);
        for id in [ids[0], ids[2]] {
            store
                .snooze_reminder(1, id, 0, at("2026-02-01T09:30:00Z"), 1)
                .unwrap();
        }

        rewrite(&mut store, &cal, &counted("Serie", 2));

        assert_eq!(snoozed_recurrences(&store), vec![ids[0]]);
    }

    /// Reescribir un objeto lo reemplaza en su lugar —mismo `id`— y sus
    /// ocurrencias de antes se van con sus recordatorios.
    #[test]
    fn reescribir_un_objeto_reemplaza_sus_ocurrencias() {
        let temp = TempDir::new("cal-reescribir");
        let mut store = open_store(&temp);
        let cal = calendar(&mut store, "https://x/c/");
        let w = window();
        let href = "https://x/c/s.ics";
        store
            .apply_calendar_objects(
                &cal,
                &[ObjectOp::Upsert(object(
                    href,
                    &weekly("s", "20260105T090000Z"),
                    w,
                ))],
                w,
                None,
                CalendarRoom::UNLIMITED,
            )
            .unwrap();
        let single = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:s\r\nSUMMARY:Una vez\r\n\
                      DTSTART:20261001T100000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        store
            .apply_calendar_objects(
                &cal,
                &[ObjectOp::Upsert(object(href, single, w))],
                w,
                None,
                CalendarRoom::UNLIMITED,
            )
            .unwrap();
        assert_eq!(count(&store, "SELECT count(*) FROM calendar_objects"), 1);
        assert_eq!(count(&store, "SELECT max(id) FROM calendar_objects"), 1);
        assert_eq!(count(&store, "SELECT count(*) FROM occurrences"), 1);
        // Sin VALARM propio, el suelto recibe el aviso por defecto: una alarma,
        // y ninguna de las de la serie de antes.
        assert_eq!(count(&store, "SELECT count(*) FROM alarms"), 1);

        store
            .apply_calendar_objects(
                &cal,
                &[ObjectOp::Delete(href.into())],
                w,
                None,
                CalendarRoom::UNLIMITED,
            )
            .unwrap();
        assert_eq!(count(&store, "SELECT count(*) FROM occurrences"), 0);
    }

    /// Un lote que se expandió con otra ventana no escribe nada; uno que pasa
    /// el tope de ocurrencias de la cuenta, tampoco.
    #[test]
    fn un_lote_con_otra_ventana_o_sin_lugar_no_escribe_nada() {
        let temp = TempDir::new("cal-ventana-lote");
        let mut store = open_store(&temp);
        let cal = calendar(&mut store, "https://x/c/");
        let w = window();
        let other = Window {
            start: w.start + 86_400,
            end: w.end + 86_400,
        };
        store
            .apply_calendar_objects(&cal, &[], w, None, CalendarRoom::UNLIMITED)
            .unwrap();
        let row = ObjectOp::Upsert(object(
            "https://x/c/s.ics",
            &weekly("s", "20260105T090000Z"),
            other,
        ));
        assert_eq!(
            store
                .apply_calendar_objects(
                    &cal,
                    std::slice::from_ref(&row),
                    other,
                    None,
                    CalendarRoom::UNLIMITED
                )
                .unwrap(),
            CalendarApplied::WindowMoved
        );
        assert_eq!(
            store
                .apply_calendar_objects(
                    &cal,
                    &[row],
                    w,
                    None,
                    CalendarRoom {
                        occurrences: 10,
                        ..CalendarRoom::UNLIMITED
                    }
                )
                .unwrap(),
            CalendarApplied::OverCap
        );
        assert_eq!(count(&store, "SELECT count(*) FROM calendar_objects"), 0);
    }

    /// Una tarea: el vencimiento, el estado, la prioridad y si está hecha.
    #[test]
    fn una_tarea_se_deriva_con_su_vencimiento_y_su_estado() {
        let raw = "BEGIN:VCALENDAR\r\nBEGIN:VTODO\r\nUID:t\r\nSUMMARY:Comprar pan\r\n\
                   DUE;VALUE=DATE:20261001\r\nSTATUS:COMPLETED\r\nPRIORITY:1\r\n\
                   COMPLETED:20260925T100000Z\r\nEND:VTODO\r\nEND:VCALENDAR\r\n";
        let index = derive_object(raw, window(), &ExpansionLimits::DEFAULT);
        assert_eq!(index.component, "VTODO");
        assert_eq!(index.summary, "Comprar pan");
        assert_eq!(index.ends_at, Some(at("2026-10-01T00:00:00Z")));
        assert!(index.all_day);
        assert_eq!(index.status, "completed");
        assert!(index.done);
        assert_eq!(index.priority, Some(1));
        assert_eq!(index.completed_at, Some(at("2026-09-25T10:00:00Z")));

        let open = "BEGIN:VCALENDAR\r\nBEGIN:VTODO\r\nUID:t\r\nSUMMARY:Algún día\r\n\
                    PRIORITY:0\r\nEND:VTODO\r\nEND:VCALENDAR\r\n";
        let index = derive_object(open, window(), &ExpansionLimits::DEFAULT);
        assert_eq!(index.ends_at, None);
        assert_eq!(index.sort_key, i64::MAX, "sin vencimiento, al final");
        assert_eq!(index.priority, None);
        assert!(!index.done);
    }

    /// Un evento cancelado entero no ocupa ningún día, y un recurso que no es
    /// ni evento ni tarea se guarda vacío.
    #[test]
    fn un_evento_cancelado_no_tiene_ocurrencias() {
        let raw =
            "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:c\r\nSUMMARY:No va\r\nSTATUS:CANCELLED\r\n\
                   DTSTART:20261001T100000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        let (index, occurrences) =
            derive_with_occurrences(raw, window(), &ExpansionLimits::DEFAULT);
        assert_eq!(index.status, "cancelled");
        assert!(occurrences.is_empty());

        let journal =
            "BEGIN:VCALENDAR\r\nBEGIN:VJOURNAL\r\nUID:j\r\nEND:VJOURNAL\r\nEND:VCALENDAR\r\n";
        assert_eq!(
            derive_object(journal, window(), &ExpansionLimits::DEFAULT).component,
            ""
        );
    }

    /// **La ventana que se corre**, en la base: diez días después, las
    /// ocurrencias de antes del nuevo comienzo se van, las nuevas del final
    /// entran, y la ventana de la base es la nueva. Sin volver a la red: sale
    /// de `raw_ical`.
    #[test]
    fn correr_la_ventana_saca_lo_viejo_y_suma_lo_nuevo() {
        let temp = TempDir::new("cal-correr");
        let mut store = open_store(&temp);
        let cal = calendar(&mut store, "https://x/c/");
        let w = window();
        let daily = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:d\r\nSUMMARY:Diario\r\n\
                     DTSTART:20200101T120000Z\r\nRRULE:FREQ=DAILY\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        store
            .apply_calendar_objects(
                &cal,
                &[ObjectOp::Upsert(object("https://x/c/d.ics", daily, w))],
                w,
                None,
                CalendarRoom::UNLIMITED,
            )
            .unwrap();
        let before = count(&store, "SELECT count(*) FROM occurrences");
        store.take_changes();

        let later = Window::around(Utc.with_ymd_and_hms(2026, 10, 6, 15, 0, 0).unwrap());
        let stale = store.stale_series(later, 0, SHIFT_BATCH_ROWS).unwrap();
        assert_eq!(stale.len(), 1);
        let shifts: Vec<SeriesShift> = stale
            .iter()
            .map(|s| shift_series(s, later, &ExpansionLimits::DEFAULT))
            .collect();
        assert!(!shifts[0].replace_all);
        assert_eq!(shifts[0].added.len(), 10);
        store
            .apply_window_shift(
                later,
                &shifts,
                true,
                CalendarRoom::UNLIMITED,
                &ExpansionLimits::DEFAULT,
            )
            .unwrap();

        assert_eq!(count(&store, "SELECT count(*) FROM occurrences"), before);
        let (first, last): (i64, i64) = store
            .connection()
            .query_row(
                "SELECT min(starts_at), max(starts_at) FROM occurrences",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(first, at("2025-10-06T12:00:00Z"));
        assert_eq!(last, at("2028-10-05T12:00:00Z"));
        assert_eq!(store.calendar_window().unwrap(), Some(later));
        assert_eq!(store.take_changes().len(), 1, "cambió lo que se ve");
        assert!(store.stale_series(later, 0, 10).unwrap().is_empty());

        // Correrla otra vez a la misma no cambia nada.
        store
            .apply_window_shift(
                later,
                &[],
                true,
                CalendarRoom::UNLIMITED,
                &ExpansionLimits::DEFAULT,
            )
            .unwrap();
        assert!(store.take_changes().is_empty());
    }

    /// Un diario con tres recordatorios, desde 2020: tres filas de `alarms`
    /// por cada una de sus unas mil cien veces en la ventana.
    fn daily_with_alarms() -> &'static str {
        "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:d\r\nSUMMARY:Diario\r\n\
         DTSTART:20200101T120000Z\r\nRRULE:FREQ=DAILY\r\n\
         BEGIN:VALARM\r\nTRIGGER:-PT5M\r\nEND:VALARM\r\n\
         BEGIN:VALARM\r\nTRIGGER:-PT10M\r\nEND:VALARM\r\n\
         BEGIN:VALARM\r\nTRIGGER:-PT15M\r\nEND:VALARM\r\n\
         END:VEVENT\r\nEND:VCALENDAR\r\n"
    }

    /// **Una cuenta que pasa el tope de recordatorios no sigue escribiendo.**
    /// Diez recordatorios por ocurrencia dejaban diez millones de filas por
    /// cuenta con el tope de ocurrencias solo: los recordatorios tienen el
    /// suyo, medido por el cambio neto en la misma transacción. Y reescribir el
    /// objeto no cuenta dos veces los que reemplaza.
    #[test]
    fn una_cuenta_que_pasa_el_tope_de_recordatorios_no_sigue_escribiendo() {
        let temp = TempDir::new("cal-tope-recordatorios");
        let mut store = open_store(&temp);
        let cal = calendar(&mut store, "https://x/c/");
        let w = window();
        let row = || ObjectOp::Upsert(object("https://x/c/d.ics", daily_with_alarms(), w));
        let alarms = row().alarms();
        assert_eq!(alarms, 3 * row().occurrences());
        let room = |alarms: u64| CalendarRoom {
            alarms,
            ..CalendarRoom::UNLIMITED
        };
        assert_eq!(
            store
                .apply_calendar_objects(&cal, &[row()], w, None, room(alarms as u64 - 1))
                .unwrap(),
            CalendarApplied::OverCap
        );
        assert_eq!(count(&store, "SELECT count(*) FROM calendar_objects"), 0);
        assert_eq!(count(&store, "SELECT count(*) FROM alarms"), 0);
        assert!(matches!(
            store
                .apply_calendar_objects(&cal, &[row()], w, None, room(alarms as u64))
                .unwrap(),
            CalendarApplied::Written { net_alarms, .. } if net_alarms == alarms as i64
        ));
        assert_eq!(store.alarm_count().unwrap(), alarms as u64);
        // Reescrito, el cambio neto es cero: entra aunque no quede lugar.
        assert!(matches!(
            store
                .apply_calendar_objects(&cal, &[row()], w, None, room(0))
                .unwrap(),
            CalendarApplied::Written { net_alarms: 0, .. }
        ));
    }

    /// Correr la ventana también mide los recordatorios que suma.
    #[test]
    fn correr_la_ventana_mide_los_recordatorios() {
        let temp = TempDir::new("cal-correr-recordatorios");
        let mut store = open_store(&temp);
        let cal = calendar(&mut store, "https://x/c/");
        let w = window();
        store
            .apply_calendar_objects(
                &cal,
                &[ObjectOp::Upsert(object(
                    "https://x/c/d.ics",
                    daily_with_alarms(),
                    w,
                ))],
                w,
                None,
                CalendarRoom::UNLIMITED,
            )
            .unwrap();
        let before = store.alarm_count().unwrap();
        let later = Window::around(Utc.with_ymd_and_hms(2026, 10, 6, 15, 0, 0).unwrap());
        let shifts: Vec<SeriesShift> = store
            .stale_series(later, 0, SHIFT_BATCH_ROWS)
            .unwrap()
            .iter()
            .map(|s| shift_series(s, later, &ExpansionLimits::DEFAULT))
            .collect();
        // Diez días que salen y diez que entran: el neto es cero, pero hay
        // que tener lugar para los que entran antes de que salgan los otros.
        let tight = CalendarRoom {
            alarms: 0,
            ..CalendarRoom::UNLIMITED
        };
        assert!(matches!(
            store
                .apply_window_shift(later, &shifts, true, tight, &ExpansionLimits::DEFAULT)
                .unwrap(),
            CalendarApplied::Written { net_alarms: 0, .. }
        ));
        assert_eq!(store.alarm_count().unwrap(), before);

        // Una serie que quedó recortada se vuelve a expandir entera: suma
        // todos sus recordatorios menos los que tenía, y con el lugar de uno
        // menos no entra ni escribe nada.
        let small = ExpansionLimits {
            max_occurrences: 10,
            ..ExpansionLimits::DEFAULT
        };
        let (index, occurrences) = derive_with_occurrences(daily_with_alarms(), later, &small);
        assert_eq!(index.expansion, ExpansionState::Truncated);
        store
            .apply_calendar_objects(
                &cal,
                &[ObjectOp::Upsert(Box::new(ObjectRow {
                    href: "https://x/c/d.ics".into(),
                    etag: None,
                    raw_ical: daily_with_alarms().into(),
                    index,
                    occurrences,
                }))],
                later,
                None,
                CalendarRoom::UNLIMITED,
            )
            .unwrap();
        let before = store.alarm_count().unwrap();
        assert_eq!(before, 30);
        let next = Window::around(Utc.with_ymd_and_hms(2026, 10, 7, 15, 0, 0).unwrap());
        let shifts: Vec<SeriesShift> = store
            .stale_series(next, 0, SHIFT_BATCH_ROWS)
            .unwrap()
            .iter()
            .map(|s| shift_series(s, next, &ExpansionLimits::DEFAULT))
            .collect();
        assert!(shifts[0].replace_all);
        let added: u64 = shifts[0].added.iter().map(|o| o.alarms.len() as u64).sum();
        let room = |alarms: u64| CalendarRoom {
            alarms,
            ..CalendarRoom::UNLIMITED
        };
        assert_eq!(
            store
                .apply_window_shift(
                    next,
                    &shifts,
                    true,
                    room(added - before - 1),
                    &ExpansionLimits::DEFAULT
                )
                .unwrap(),
            CalendarApplied::OverCap
        );
        assert_eq!(store.alarm_count().unwrap(), before);
        assert!(matches!(
            store
                .apply_window_shift(
                    next,
                    &shifts,
                    true,
                    room(added - before),
                    &ExpansionLimits::DEFAULT
                )
                .unwrap(),
            CalendarApplied::Written { net_alarms, .. } if net_alarms == (added - before) as i64
        ));
        assert_eq!(store.alarm_count().unwrap(), added);
    }

    /// `vasak-calendar#11`: el corrimiento de una serie recortada (`replace_all`)
    /// borra y reinserta todas las ocurrencias; el pospuesto de una que sigue en
    /// la nueva ventana tiene que sobrevivir a la cascada.
    #[test]
    fn un_pospuesto_sobrevive_al_corrimiento_de_una_serie_recortada() {
        let temp = TempDir::new("cal-pospuesto-corrimiento");
        let mut store = open_store(&temp);
        let cal = calendar(&mut store, "https://x/c/");
        let later = Window::around(Utc.with_ymd_and_hms(2026, 10, 6, 15, 0, 0).unwrap());
        let small = ExpansionLimits {
            max_occurrences: 10,
            ..ExpansionLimits::DEFAULT
        };
        let (index, occurrences) = derive_with_occurrences(daily_with_alarms(), later, &small);
        assert_eq!(index.expansion, ExpansionState::Truncated);
        store
            .apply_calendar_objects(
                &cal,
                &[ObjectOp::Upsert(Box::new(ObjectRow {
                    href: "https://x/c/d.ics".into(),
                    etag: None,
                    raw_ical: daily_with_alarms().into(),
                    index,
                    occurrences,
                }))],
                later,
                None,
                CalendarRoom::UNLIMITED,
            )
            .unwrap();
        let next = Window::around(Utc.with_ymd_and_hms(2026, 10, 7, 15, 0, 0).unwrap());
        let shifts: Vec<SeriesShift> = store
            .stale_series(next, 0, SHIFT_BATCH_ROWS)
            .unwrap()
            .iter()
            .map(|s| shift_series(s, next, &ExpansionLimits::DEFAULT))
            .collect();
        assert!(shifts[0].replace_all);
        // Una ocurrencia que está hoy y también en lo que se reinserta.
        let (object_id, recurrence_id): (i64, i64) = store
            .connection()
            .query_row(
                "SELECT object_id, recurrence_id FROM occurrences ORDER BY starts_at DESC LIMIT 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert!(
            shifts[0]
                .added
                .iter()
                .any(|o| o.recurrence_id == recurrence_id),
            "la ocurrencia elegida tiene que sobrevivir al corrimiento"
        );
        store
            .snooze_reminder(object_id, recurrence_id, 0, at("2026-10-06T16:00:00Z"), 1)
            .unwrap();

        store
            .apply_window_shift(
                next,
                &shifts,
                true,
                CalendarRoom::UNLIMITED,
                &ExpansionLimits::DEFAULT,
            )
            .unwrap();

        assert_eq!(snoozed_recurrences(&store), vec![recurrence_id]);
    }

    /// **Los títulos no se copian a cada ocurrencia.** Una `THISANDFUTURE`
    /// con otro título de 1000 bytes en la primera vez de una serie por hora:
    /// las cinco mil veces lo muestran, y la base guarda el título una vez —en
    /// `object_titles`—, no cinco mil (5 MB por un objeto de 1 KB).
    #[test]
    fn los_titulos_no_se_copian_a_cada_ocurrencia() {
        let temp = TempDir::new("cal-titulos");
        let mut store = open_store(&temp);
        let cal = calendar(&mut store, "https://x/c/");
        let w = window();
        let title = "x".repeat(1000);
        let raw = format!(
            "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:h\r\nSUMMARY:Cada hora\r\n\
             DTSTART:20250927T000000Z\r\nDURATION:PT10M\r\nRRULE:FREQ=HOURLY\r\nEND:VEVENT\r\n\
             BEGIN:VEVENT\r\nUID:h\r\nSUMMARY:{title}\r\n\
             RECURRENCE-ID;RANGE=THISANDFUTURE:20250927T000000Z\r\n\
             DTSTART:20250927T000000Z\r\nDURATION:PT10M\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
        );
        let size = |store: &Store| -> i64 {
            store
                .connection()
                .query_row(
                    "SELECT page_count * page_size FROM pragma_page_count(), pragma_page_size()",
                    [],
                    |r| r.get(0),
                )
                .unwrap()
        };
        let empty = size(&store);
        store
            .apply_calendar_objects(
                &cal,
                &[ObjectOp::Upsert(object("https://x/c/h.ics", &raw, w))],
                w,
                None,
                CalendarRoom::UNLIMITED,
            )
            .unwrap();
        let stored = count(&store, "SELECT count(*) FROM occurrences");
        assert_eq!(stored, 5000);
        assert_eq!(count(&store, "SELECT count(*) FROM object_titles"), 1);
        assert_eq!(
            count(
                &store,
                "SELECT count(*) FROM occurrences o JOIN object_titles t \
                  ON t.object_id = o.object_id AND t.position = o.title"
            ),
            stored
        );
        // Cinco mil ocurrencias con su índice son unos 300 KB; con el título
        // en cada una, más de 5 MB.
        let grown = size(&store) - empty;
        assert!(grown < 1024 * 1024, "la base creció {grown} bytes");
    }

    /// Una serie que se reescribió mientras se expandía no se toca: la
    /// sincronización ya la dejó con la ventana nueva, y lo expandido desde lo
    /// de antes —otra regla— no se le suma.
    #[test]
    fn correr_la_ventana_no_pisa_una_serie_que_cambio() {
        let temp = TempDir::new("cal-correr-cambio");
        let mut store = open_store(&temp);
        let cal = calendar(&mut store, "https://x/c/");
        let w = window();
        let href = "https://x/c/s.ics";
        store
            .apply_calendar_objects(
                &cal,
                &[ObjectOp::Upsert(object(
                    href,
                    &weekly("s", "20260105T090000Z"),
                    w,
                ))],
                w,
                None,
                CalendarRoom::UNLIMITED,
            )
            .unwrap();
        let later = Window {
            start: w.start + 7 * 86_400,
            end: w.end + 7 * 86_400,
        };
        let stale = store.stale_series(later, 0, 10).unwrap();
        let shifts: Vec<SeriesShift> = stale
            .iter()
            .map(|s| shift_series(s, later, &ExpansionLimits::DEFAULT))
            .collect();
        assert!(!shifts[0].added.is_empty());
        // En el medio, la sincronización la reescribe —ahora es diaria, a otra
        // hora— con la ventana nueva.
        store
            .connection
            .execute(
                "UPDATE store_meta SET value = ?1 WHERE key = ?2",
                rusqlite::params![later.encode(), WINDOW_KEY],
            )
            .unwrap();
        let daily = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:s\r\nSUMMARY:Diaria\r\n\
                     DTSTART:20260105T100000Z\r\nRRULE:FREQ=DAILY\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        store
            .apply_calendar_objects(
                &cal,
                &[ObjectOp::Upsert(object(href, daily, later))],
                later,
                None,
                CalendarRoom::UNLIMITED,
            )
            .unwrap();
        let before = count(&store, "SELECT count(*) FROM occurrences");
        store
            .apply_window_shift(
                later,
                &shifts,
                true,
                CalendarRoom::UNLIMITED,
                &ExpansionLimits::DEFAULT,
            )
            .unwrap();
        assert_eq!(count(&store, "SELECT count(*) FROM occurrences"), before);
    }

    /// El borrado masivo de un calendario que se fue del servidor no se lleva un
    /// cambio local sin confirmar: las filas sin marca se borran, la marcada
    /// (`pending_op`) queda con sus ocurrencias, y el calendario no se borra
    /// mientras le quede una —la cascada se la llevaría—.
    #[test]
    fn el_borrado_masivo_respeta_un_objeto_con_pending_op() {
        let temp = TempDir::new("cal-remove-pending");
        let mut store = open_store(&temp);
        let cal = calendar(&mut store, "https://x/c/");
        let w = window();
        store
            .apply_calendar_objects(
                &cal,
                &[
                    ObjectOp::Upsert(object(
                        "https://x/c/a.ics",
                        &weekly("a", "20260901T090000Z"),
                        w,
                    )),
                    ObjectOp::Upsert(object(
                        "https://x/c/b.ics",
                        &weekly("b", "20260902T090000Z"),
                        w,
                    )),
                ],
                w,
                None,
                CalendarRoom::UNLIMITED,
            )
            .unwrap();
        // «b» tiene un borrado local todavía sin subir.
        store
            .enqueue_delete(CALENDAR_AREA, &cal.href, "https://x/c/b.ics", Some("\"1\""))
            .unwrap();

        // Se vacía el calendario de a tandas, como un re-sync que lo encuentra
        // ido del servidor.
        while store.remove_calendar_chunk(cal.id).unwrap() > 0 {}

        // «a» (sin marca) se fue; «b» (marcada) quedó, con sus ocurrencias.
        assert_eq!(count(&store, "SELECT count(*) FROM calendar_objects"), 1);
        assert_eq!(
            count(
                &store,
                "SELECT count(*) FROM calendar_objects WHERE href = 'https://x/c/b.ics'"
            ),
            1
        );
        assert!(count(&store, "SELECT count(*) FROM occurrences") > 0);
        // El calendario no se borró: borrarlo se habría llevado «b» por la
        // cascada.
        assert_eq!(count(&store, "SELECT count(*) FROM calendars"), 1);
    }

    // --- `reconcile_default_reminders` (vasak-accounts#175) ---

    fn limits_with(default_reminder: Option<i64>) -> ExpansionLimits {
        ExpansionLimits {
            default_reminder,
            ..ExpansionLimits::DEFAULT
        }
    }

    fn timed(uid: &str, start: &str) -> String {
        format!(
            "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:{uid}\r\nSUMMARY:{uid}\r\n\
             DTSTART:{start}\r\nDURATION:PT1H\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
        )
    }

    fn all_day(uid: &str) -> String {
        format!(
            "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:{uid}\r\nSUMMARY:{uid}\r\n\
             DTSTART;VALUE=DATE:20260926\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
        )
    }

    /// Guarda `events` (href, iCal) expandidos con `limits`, como lo haría un
    /// sync, y deja la marca del aviso por defecto en ese valor.
    fn seeded(
        temp: &TempDir,
        events: &[(&str, String)],
        limits: &ExpansionLimits,
    ) -> (Store, StoredCalendar) {
        let mut store = open_store(temp);
        let cal = calendar(&mut store, "https://x/c/");
        let w = window();
        let ops: Vec<ObjectOp> = events
            .iter()
            .map(|(href, raw)| {
                let (index, occurrences) = derive_with_occurrences(raw, w, limits);
                ObjectOp::Upsert(Box::new(ObjectRow {
                    href: (*href).into(),
                    etag: Some("\"1\"".into()),
                    raw_ical: raw.clone(),
                    index,
                    occurrences,
                }))
            })
            .collect();
        store
            .apply_calendar_objects(&cal, &ops, w, None, CalendarRoom::UNLIMITED)
            .unwrap();
        write_default_reminder(
            store.connection(),
            &encode_default_reminder(limits.default_reminder),
        )
        .unwrap();
        (store, cal)
    }

    /// Cuántos segundos antes del comienzo suena cada alarma, ordenadas.
    fn lead_times(store: &Store) -> Vec<i64> {
        let mut statement = store
            .connection()
            .prepare(
                "SELECT o.starts_at - a.fires_at FROM alarms a
                   JOIN occurrences o USING (object_id, recurrence_id)
                  ORDER BY o.starts_at, a.position",
            )
            .unwrap();
        statement
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    }

    fn calendar_generation(store: &Store) -> u64 {
        super::super::read_generation(store.connection(), CALENDAR_AREA).unwrap()
    }

    #[test]
    fn cambiar_los_minutos_del_aviso_por_defecto_mueve_la_alarma_de_cada_ocurrencia() {
        let temp = TempDir::new("cal-recon-minutos");
        let events = [("https://x/c/a.ics", weekly_no_alarm("a"))];
        let (mut store, _) = seeded(&temp, &events, &limits_with(Some(900)));
        let before = lead_times(&store);
        assert!(before.len() > 1 && before.iter().all(|&s| s == 900));

        let rederived = store
            .reconcile_default_reminders(&limits_with(Some(1800)), u64::MAX)
            .unwrap();

        assert!(rederived > 0);
        let after = lead_times(&store);
        assert_eq!(after.len(), before.len());
        assert!(after.iter().all(|&s| s == 1800), "{after:?}");
    }

    /// Una serie semanal con hora y sin `VALARM`.
    fn weekly_no_alarm(uid: &str) -> String {
        format!(
            "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:{uid}\r\nSUMMARY:{uid}\r\n\
             DTSTART:20260105T090000Z\r\nDURATION:PT1H\r\nRRULE:FREQ=WEEKLY\r\n\
             END:VEVENT\r\nEND:VCALENDAR\r\n"
        )
    }

    /// Una serie semanal sin `VALARM` en el maestro, con una excepción (el
    /// lunes 12) que trae su propio `VALARM` de 5 minutos.
    fn mixed_series(uid: &str) -> String {
        format!(
            "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:{uid}\r\nSUMMARY:{uid}\r\n\
             DTSTART:20260105T090000Z\r\nDURATION:PT1H\r\nRRULE:FREQ=WEEKLY\r\n\
             END:VEVENT\r\n\
             BEGIN:VEVENT\r\nUID:{uid}\r\nSUMMARY:{uid} movida\r\n\
             RECURRENCE-ID:20260112T090000Z\r\n\
             DTSTART:20260112T090000Z\r\nDURATION:PT1H\r\n\
             BEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT5M\r\nEND:VALARM\r\n\
             END:VEVENT\r\nEND:VCALENDAR\r\n"
        )
    }

    /// vasak-accounts#177: en una serie mixta (maestro sin `VALARM`, una
    /// excepción con el suyo) el cambio de preferencia llega a las ocurrencias
    /// del maestro y la excepción conserva su aviso propio.
    #[test]
    fn en_una_serie_mixta_el_default_nuevo_llega_al_maestro_y_la_excepcion_conserva_el_suyo() {
        let temp = TempDir::new("cal-recon-mixta");
        let events = [("https://x/c/a.ics", mixed_series("a"))];
        let (mut store, _) = seeded(&temp, &events, &limits_with(Some(900)));
        let before = lead_times(&store);
        assert!(before.len() > 2, "{before:?}");
        // Orden por comienzo: [lunes 5, lunes 12 (excepción), lunes 19, ...].
        assert_eq!(before[1], 300, "la excepción trae su VALARM de 5 minutos");
        assert!(
            before
                .iter()
                .enumerate()
                .all(|(i, &s)| s == if i == 1 { 300 } else { 900 }),
            "{before:?}"
        );

        let rederived = store
            .reconcile_default_reminders(&limits_with(Some(1800)), u64::MAX)
            .unwrap();

        assert!(rederived > 0);
        let after = lead_times(&store);
        assert_eq!(after.len(), before.len());
        assert_eq!(after[1], 300, "la excepción conserva su aviso propio");
        assert!(
            after
                .iter()
                .enumerate()
                .all(|(i, &s)| s == if i == 1 { 300 } else { 1800 }),
            "las del maestro quedan en 1800: {after:?}"
        );
    }

    /// Un `VEVENT` de otro `UID` dentro del mismo recurso, con un
    /// `RECURRENCE-ID` que cae justo en una ocurrencia del evento y su propio
    /// `VALARM`, no es una excepción de esta serie (la expansión lo ignora):
    /// esa ocurrencia recibe el default nuevo igual que las demás.
    #[test]
    fn un_vevent_de_otro_uid_no_excluye_ocurrencias_del_default_nuevo() {
        let temp = TempDir::new("cal-recon-intruso");
        let raw = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:x\r\nSUMMARY:x\r\n\
             DTSTART:20260105T090000Z\r\nDURATION:PT1H\r\nRRULE:FREQ=WEEKLY\r\n\
             END:VEVENT\r\n\
             BEGIN:VEVENT\r\nUID:intruso\r\nSUMMARY:intruso\r\n\
             RECURRENCE-ID:20260112T090000Z\r\n\
             DTSTART:20260112T090000Z\r\nDURATION:PT1H\r\n\
             BEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT5M\r\nEND:VALARM\r\n\
             END:VEVENT\r\nEND:VCALENDAR\r\n"
            .to_string();
        let events = [("https://x/c/a.ics", raw)];
        let (mut store, _) = seeded(&temp, &events, &limits_with(Some(900)));
        let before = lead_times(&store);
        assert!(
            before.len() > 2 && before.iter().all(|&s| s == 900),
            "{before:?}"
        );

        store
            .reconcile_default_reminders(&limits_with(Some(1800)), u64::MAX)
            .unwrap();

        let after = lead_times(&store);
        assert_eq!(after.len(), before.len());
        assert!(
            after.iter().all(|&s| s == 1800),
            "una ocurrencia quedó excluida por el VEVENT ajeno: {after:?}"
        );
    }

    /// Apagar el default en una serie mixta borra el sintético de las
    /// ocurrencias del maestro y deja el `VALARM` de la excepción.
    #[test]
    fn apagar_el_default_en_una_serie_mixta_deja_solo_el_aviso_de_la_excepcion() {
        let temp = TempDir::new("cal-recon-mixta-apagar");
        let events = [("https://x/c/a.ics", mixed_series("a"))];
        let (mut store, _) = seeded(&temp, &events, &limits_with(Some(900)));

        store
            .reconcile_default_reminders(&limits_with(None), u64::MAX)
            .unwrap();

        assert_eq!(lead_times(&store), vec![300]);
    }

    #[test]
    fn apagar_el_aviso_por_defecto_borra_las_alarmas_de_los_eventos_sin_valarm() {
        let temp = TempDir::new("cal-recon-apagar");
        let events = [("https://x/c/a.ics", timed("a", "20260926T100000Z"))];
        let (mut store, _) = seeded(&temp, &events, &limits_with(Some(900)));
        assert_eq!(lead_times(&store), vec![900]);

        store
            .reconcile_default_reminders(&limits_with(None), u64::MAX)
            .unwrap();

        assert!(lead_times(&store).is_empty());
        assert_eq!(count(&store, "SELECT count(*) FROM occurrences"), 1);
    }

    #[test]
    fn encender_el_aviso_por_defecto_agrega_la_alarma_a_los_eventos_con_hora_sin_valarm() {
        let temp = TempDir::new("cal-recon-encender");
        let events = [("https://x/c/a.ics", timed("a", "20260926T100000Z"))];
        let (mut store, _) = seeded(&temp, &events, &limits_with(None));
        assert!(lead_times(&store).is_empty());

        store
            .reconcile_default_reminders(&limits_with(Some(600)), u64::MAX)
            .unwrap();

        assert_eq!(lead_times(&store), vec![600]);
    }

    #[test]
    fn un_evento_con_su_propio_valarm_no_cambia_al_reconciliar() {
        let temp = TempDir::new("cal-recon-propio");
        let events = [("https://x/c/a.ics", weekly("a", "20260105T090000Z"))];
        let (mut store, _) = seeded(&temp, &events, &limits_with(Some(900)));
        let before = lead_times(&store);
        assert!(before.iter().all(|&s| s == 600), "trae TRIGGER:-PT10M");

        store
            .reconcile_default_reminders(&limits_with(Some(1800)), u64::MAX)
            .unwrap();
        assert_eq!(lead_times(&store), before);

        store
            .reconcile_default_reminders(&limits_with(None), u64::MAX)
            .unwrap();
        assert_eq!(lead_times(&store), before);
    }

    #[test]
    fn un_evento_de_todo_el_dia_nunca_recibe_el_aviso_por_defecto() {
        let temp = TempDir::new("cal-recon-todo-el-dia");
        let events = [("https://x/c/a.ics", all_day("a"))];
        let (mut store, _) = seeded(&temp, &events, &limits_with(None));

        store
            .reconcile_default_reminders(&limits_with(Some(900)), u64::MAX)
            .unwrap();

        assert_eq!(count(&store, "SELECT count(*) FROM occurrences"), 1);
        assert_eq!(count(&store, "SELECT count(*) FROM alarms"), 0);
    }

    #[test]
    fn reconciliar_con_la_misma_preferencia_no_reescribe_nada() {
        let temp = TempDir::new("cal-recon-noop");
        let events = [("https://x/c/a.ics", timed("a", "20260926T100000Z"))];
        let (mut store, _) = seeded(&temp, &events, &limits_with(Some(900)));
        let generation = calendar_generation(&store);

        // La marca ya dice 900: nada que hacer.
        assert_eq!(
            store
                .reconcile_default_reminders(&limits_with(Some(900)), u64::MAX)
                .unwrap(),
            0
        );
        assert_eq!(calendar_generation(&store), generation);

        // Cambia una vez, y la segunda llamada seguida con lo mismo es no-op.
        assert!(
            store
                .reconcile_default_reminders(&limits_with(Some(1800)), u64::MAX)
                .unwrap()
                > 0
        );
        let after_change = calendar_generation(&store);
        assert!(after_change > generation);
        assert_eq!(
            store
                .reconcile_default_reminders(&limits_with(Some(1800)), u64::MAX)
                .unwrap(),
            0
        );
        assert_eq!(calendar_generation(&store), after_change);
    }

    #[test]
    fn el_pospuesto_activo_sobrevive_a_reconciliar_el_aviso_por_defecto() {
        let temp = TempDir::new("cal-recon-pospuesto");
        let events = [("https://x/c/a.ics", weekly_no_alarm("a"))];
        let (mut store, _) = seeded(&temp, &events, &limits_with(Some(900)));
        let recurrence_id: i64 = store
            .connection()
            .query_row(
                "SELECT recurrence_id FROM occurrences ORDER BY starts_at LIMIT 1",
                [],
                |row| row.get(0),
            )
            .unwrap();
        store
            .snooze_reminder(1, recurrence_id, 0, at("2026-01-05T09:30:00Z"), 1)
            .unwrap();

        store
            .reconcile_default_reminders(&limits_with(Some(1800)), u64::MAX)
            .unwrap();

        let kept: (i64, i64, i64) = store
            .connection()
            .query_row(
                "SELECT recurrence_id, fires_at, created_at FROM reminder_snoozes",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(kept, (recurrence_id, at("2026-01-05T09:30:00Z"), 1));
    }

    #[test]
    fn sin_ventana_guardada_solo_deja_la_marca_y_despues_es_no_op() {
        let temp = TempDir::new("cal-recon-sin-ventana");
        let mut store = open_store(&temp);
        assert_eq!(store.calendar_window().unwrap(), None);

        assert_eq!(
            store
                .reconcile_default_reminders(&limits_with(Some(900)), u64::MAX)
                .unwrap(),
            0
        );
        assert_eq!(
            read_default_reminder(store.connection())
                .unwrap()
                .as_deref(),
            Some("900")
        );
        assert_eq!(calendar_generation(&store), 0);

        // Con la marca ya puesta, aunque ahora haya eventos, el mismo valor no
        // dispara nada.
        let w = window();
        let cal = calendar(&mut store, "https://x/c/");
        let (index, occurrences) =
            derive_with_occurrences(&timed("a", "20260926T100000Z"), w, &limits_with(Some(900)));
        store
            .apply_calendar_objects(
                &cal,
                &[ObjectOp::Upsert(Box::new(ObjectRow {
                    href: "https://x/c/a.ics".into(),
                    etag: None,
                    raw_ical: timed("a", "20260926T100000Z"),
                    index,
                    occurrences,
                }))],
                w,
                None,
                CalendarRoom::UNLIMITED,
            )
            .unwrap();
        assert_eq!(
            store
                .reconcile_default_reminders(&limits_with(Some(900)), u64::MAX)
                .unwrap(),
            0
        );
    }

    #[test]
    fn si_reconciliar_pasa_el_tope_de_alarmas_se_descarta_y_no_se_reintenta() {
        let temp = TempDir::new("cal-recon-tope");
        let events = [
            // Con VALARM propio: ya aporta alarmas.
            ("https://x/c/a.ics", weekly("a", "20260105T090000Z")),
            // Con hora y sin VALARM: encender el default le sumaría una.
            ("https://x/c/b.ics", timed("b", "20260926T100000Z")),
        ];
        let (mut store, _) = seeded(&temp, &events, &limits_with(None));
        let before = count(&store, "SELECT count(*) FROM alarms");
        assert!(before > 1);
        let generation = calendar_generation(&store);
        // Con el default encendido el total sería `before + 1`: pasa el tope.
        let cap = before as u64;

        let rederived = store
            .reconcile_default_reminders(&limits_with(Some(900)), cap)
            .unwrap();

        assert_eq!(rederived, 0, "se rechaza la re-derivación");
        assert_eq!(count(&store, "SELECT count(*) FROM alarms"), before);
        assert_eq!(calendar_generation(&store), generation);
        // La marca quedó al día: no se reintenta en la próxima vuelta, ni
        // siquiera con un tope que ahora alcanzaría.
        assert_eq!(
            read_default_reminder(store.connection())
                .unwrap()
                .as_deref(),
            Some("900")
        );
        assert_eq!(
            store
                .reconcile_default_reminders(&limits_with(Some(900)), u64::MAX)
                .unwrap(),
            0
        );
        assert_eq!(count(&store, "SELECT count(*) FROM alarms"), before);
    }

    #[test]
    fn reconciliar_no_toca_las_ocurrencias_solo_las_alarmas() {
        let temp = TempDir::new("cal-recon-ocurrencias");
        let events = [("https://x/c/a.ics", weekly_no_alarm("a"))];
        let (mut store, _) = seeded(&temp, &events, &limits_with(Some(900)));
        let occurrences = |store: &Store| -> Vec<(i64, i64, i64)> {
            let mut statement = store
                .connection()
                .prepare(
                    "SELECT object_id, recurrence_id, starts_at FROM occurrences
                      ORDER BY object_id, recurrence_id",
                )
                .unwrap();
            statement
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap()
        };
        let before = occurrences(&store);
        assert!(before.len() > 1);
        assert!(lead_times(&store).iter().all(|&s| s == 900));

        let rederived = store
            .reconcile_default_reminders(&limits_with(Some(1800)), u64::MAX)
            .unwrap();

        assert!(rederived > 0);
        assert_eq!(
            occurrences(&store),
            before,
            "las ocurrencias quedan idénticas"
        );
        let after = lead_times(&store);
        assert_eq!(after.len(), before.len());
        assert!(after.iter().all(|&s| s == 1800), "{after:?}");
    }

    /// Una re-expansión acotada (por tope o por deadline) devuelve sólo un
    /// prefijo de las ocurrencias; la reconciliación opera sobre todas las
    /// guardadas, así que ninguna —ni la cola— queda con el aviso viejo.
    #[test]
    fn reconciliar_cubre_toda_la_cola_aunque_una_re_expansion_la_recortaria() {
        let temp = TempDir::new("cal-recon-cola");
        let daily = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:d\r\nSUMMARY:d\r\n\
                     DTSTART:20260105T090000Z\r\nDURATION:PT1H\r\nRRULE:FREQ=DAILY\r\n\
                     END:VEVENT\r\nEND:VCALENDAR\r\n"
            .to_string();
        let events = [("https://x/c/d.ics", daily)];
        let (mut store, _) = seeded(&temp, &events, &limits_with(Some(900)));
        let stored = count(&store, "SELECT count(*) FROM occurrences");
        assert!(stored > 100, "{stored} ocurrencias guardadas");
        assert_eq!(lead_times(&store).len() as i64, stored);

        // Límites que re-expandirían sólo 5 ocurrencias.
        let tight = ExpansionLimits {
            max_occurrences: 5,
            ..limits_with(Some(1800))
        };
        store.reconcile_default_reminders(&tight, u64::MAX).unwrap();

        let after = lead_times(&store);
        assert_eq!(after.len() as i64, stored);
        assert!(
            after.iter().all(|&s| s == 1800),
            "alguna ocurrencia quedó con el aviso viejo"
        );
        assert_eq!(count(&store, "SELECT count(*) FROM occurrences"), stored);
    }
}
