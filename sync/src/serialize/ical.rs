//! Escribir iCalendar, conservador: se parte del crudo y se toca sólo lo que
//! cambió.
//!
//! [`apply_changes`] edita un `VEVENT` que ya existe —cambia las propiedades que
//! el parche nombra, deja el resto byte por byte y sube el `SEQUENCE`—, y
//! [`new_event`] arma uno desde cero con lo mínimo que exige el estándar (`UID`,
//! `DTSTAMP`) más lo que el parche traiga. [`apply_todo_changes`] y [`new_todo`]
//! hacen lo mismo con un `VTODO` —una tarea—, que vive en la misma colección de
//! calendario y se escribe por el mismo camino conservador.
//!
//! ── Qué no se toca ──────────────────────────────────────────────────────────
//!
//! Un `VTIMEZONE` no se reescribe: puede venir de Outlook con reglas que el
//! programa no modela, y rehacerlo correría las horas de todos los eventos que
//! lo usan. Un `VALARM` adentro del componente tampoco: es del recordatorio.
//! Sólo se editan las propiedades que cuelgan directo del componente que se
//! edita.
//!
//! ── Cuál componente se edita ────────────────────────────────────────────────
//!
//! Un recurso de CalDAV puede traer varios componentes con el mismo `UID`: el
//! maestro de una serie y sus excepciones, cada una con un `RECURRENCE-ID`. Se
//! edita el **maestro** —el primero sin `RECURRENCE-ID`—, porque editar «el
//! evento» (o «la tarea») es editar la serie, no una de sus apariciones. Si
//! todos tienen `RECURRENCE-ID`, se edita el primero; si no hay ninguno del tipo
//! que se busca, el crudo vuelve igual.
//!
//! ── Por qué un parche por tipo y un solo recorrido ──────────────────────────
//!
//! El recorrido del crudo —abrir componentes, saber cuál es el objetivo,
//! preservar lo ajeno, subir el `SEQUENCE`— es idéntico para un evento y para
//! una tarea: lo único que cambia es **qué propiedades** entiende cada parche.
//! Por eso el recorrido es genérico sobre [`ComponentPatch`] y cada tipo de
//! parche ([`EventPatch`], [`TaskPatch`]) sólo dice su nombre de componente,
//! cómo validarse contra inyección, y cómo reescribir sus propias líneas. Así
//! una sola pieza —la que preserva lo desconocido y la que valida— se audita una
//! vez y vale para los dos.

use super::{detect_eol, escape_text, fold, logical_lines, render, Change, Logical};
use crate::ical::{same_calendar_address, split_line, DateValue};
use std::collections::HashSet;

/// Lo que puede salir mal al serializar.
///
/// Un valor o un parámetro vienen de afuera —en el PR de la cola, de la ventana
/// por D-Bus—, y lo que se escribe se sube al servidor con la credencial de la
/// persona. Un `\r` o un `\n` incrustado en una fecha o en un parámetro partiría
/// la línea e inyectaría una propiedad o un componente entero en el cuerpo
/// CalDAV. Por eso no se filtra en silencio —fabricaría una fecha distinta de la
/// que se pidió—: se **rechaza**. Los mensajes son fijos y no repiten el valor,
/// que podría terminar en un registro.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SerializeError {
    /// La fecha no cumple el formato de iCalendar, o trae caracteres de control.
    MalformedDate,
    /// Un parámetro trae un carácter que partiría la línea (`:`, CR o LF).
    InjectableParam,
    /// Un identificador (`UID`, `DTSTAMP`) trae un carácter de control.
    ControlInField,
    /// El `PERCENT-COMPLETE` de una tarea está fuera de 0..=100.
    PercentOutOfRange,
    /// La `PRIORITY` de una tarea está fuera de 0..=9.
    PriorityOutOfRange,
    /// Una propiedad `X-` tiene un nombre que no es un `x-name` válido —no abre
    /// con `X-`, o trae algo fuera de letras, dígitos y `-`— o un valor con un
    /// carácter de control. Cualquiera de las dos cosas partiría la línea.
    InvalidXProp,
}

impl std::fmt::Display for SerializeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            SerializeError::MalformedDate => "la fecha no tiene el formato de iCalendar",
            SerializeError::InjectableParam => "un parámetro tiene un carácter que no se permite",
            SerializeError::ControlInField => "un identificador tiene un carácter de control",
            SerializeError::PercentOutOfRange => "el porcentaje de una tarea va de 0 a 100",
            SerializeError::PriorityOutOfRange => "la prioridad de una tarea va de 0 a 9",
            SerializeError::InvalidXProp => {
                "una propiedad X- tiene un nombre o un valor que no se permite"
            }
        })
    }
}

impl std::error::Error for SerializeError {}

/// Si un texto trae algún carácter de control —`\r` y `\n` entre ellos—, que
/// partiría la línea al escribirla.
fn has_control(text: &str) -> bool {
    text.chars().any(char::is_control)
}

/// Comprueba una fecha antes de escribirla: los parámetros sin control ni dos
/// puntos, y el valor con un formato de fecha de iCalendar de verdad.
///
/// Validar el valor con el **mismo** lector que usa la lectura
/// ([`DateValue::parse`]) cierra la inyección por el valor: un `20260101T000000Z`
/// con un `\r\n` y una propiedad pegada detrás no es una fecha, así que no pasa.
///
/// **Pero `DateValue::parse` recorta antes de validar**, así que un CR o un LF
/// al principio o al final del valor —`20260101T000000Z\r\n`— pasaría el parseo
/// y después la escritura, que usa `spec.value` **sin recortar**, metería el
/// salto crudo en la línea. Por eso el valor se rechaza por `has_control`
/// primero, igual que el `UID` y los parámetros: el control no es parte de una
/// fecha, venga en el medio o en el borde.
fn validate_date(spec: &DateSpec) -> Result<(), SerializeError> {
    for param in &spec.params {
        if has_control(param) || param.contains(':') {
            return Err(SerializeError::InjectableParam);
        }
    }
    if has_control(&spec.value) {
        return Err(SerializeError::MalformedDate);
    }
    if DateValue::parse(&spec.value, &spec.params).is_none() {
        return Err(SerializeError::MalformedDate);
    }
    Ok(())
}

/// Una fecha para escribir: el valor tal como va y sus parámetros.
///
/// El valor —`20260915T140000`, `20260915`, `20260915T140000Z`— y los
/// parámetros —`TZID=Europe/Madrid`, `VALUE=DATE`— los arma quien llama, que es
/// quien sabe la zona. Acá no se interpretan: se escriben. Así la escritura no
/// vuelve a resolver una zona que la lectura ya resolvió.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DateSpec {
    pub value: String,
    pub params: Vec<String>,
}

/// El `STATUS` de una tarea, acotado a los cuatro valores del RFC 5545 §3.8.1.11
/// para un `VTODO`.
///
/// **Es un dominio cerrado a propósito:** el `STATUS` no sale de un texto libre
/// que termine en la línea, sino de uno de estos cuatro, así que no hay forma de
/// que un valor adversario escriba una propiedad nueva por acá. El parser JSON
/// de `store_api.rs` lo arma con [`TodoStatus::parse`], que rechaza cualquier
/// otra cosa.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TodoStatus {
    NeedsAction,
    Completed,
    InProcess,
    Cancelled,
}

impl TodoStatus {
    /// El texto fijo que va a la línea `STATUS:`.
    pub fn as_ical(self) -> &'static str {
        match self {
            TodoStatus::NeedsAction => "NEEDS-ACTION",
            TodoStatus::Completed => "COMPLETED",
            TodoStatus::InProcess => "IN-PROCESS",
            TodoStatus::Cancelled => "CANCELLED",
        }
    }

    /// Un `STATUS` desde el texto que mandó quien llama; `None` si no es uno de
    /// los cuatro. No distingue mayúsculas: iCalendar los escribe en mayúsculas,
    /// pero una ventana podría mandar `completed`.
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_uppercase().as_str() {
            "NEEDS-ACTION" => Some(Self::NeedsAction),
            "COMPLETED" => Some(Self::Completed),
            "IN-PROCESS" => Some(Self::InProcess),
            "CANCELLED" => Some(Self::Cancelled),
            _ => None,
        }
    }
}

/// Mi respuesta a una invitación: el `PARTSTAT` que una persona fija al contestar
/// (RFC 5545 §3.2.12), acotado a los tres valores que tienen sentido como
/// respuesta.
///
/// **Es un dominio cerrado a propósito**, como [`TodoStatus`]: el `PARTSTAT` no
/// sale de un texto libre que termine en el parámetro de un `ATTENDEE`, sino de
/// uno de estos tres, así que un valor adversario no puede inyectar nada por acá.
/// El parser JSON de `store_api.rs` lo arma con [`Partstat::parse`], que rechaza
/// cualquier otra cosa (incluidos `NEEDS-ACTION` o `DELEGATED`, que no son una
/// respuesta que la persona elija).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Partstat {
    Accepted,
    Declined,
    Tentative,
}

impl Partstat {
    /// El texto fijo que va al parámetro `PARTSTAT=`.
    pub fn as_ical(self) -> &'static str {
        match self {
            Partstat::Accepted => "ACCEPTED",
            Partstat::Declined => "DECLINED",
            Partstat::Tentative => "TENTATIVE",
        }
    }

    /// Un `PARTSTAT` desde el texto que mandó quien llama; `None` si no es una de
    /// las tres respuestas. No distingue mayúsculas: iCalendar las escribe en
    /// mayúsculas, pero la ventana podría mandar `accepted`.
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_uppercase().as_str() {
            "ACCEPTED" => Some(Self::Accepted),
            "DECLINED" => Some(Self::Declined),
            "TENTATIVE" => Some(Self::Tentative),
            _ => None,
        }
    }
}

/// Lo que cambia de un `VEVENT`.
///
/// Cada campo es un [`Change`]: por omisión no se toca, así que un parche sólo
/// nombra lo que cambia. Las propiedades de texto —`SUMMARY`, `DESCRIPTION`,
/// `LOCATION`— se escapan; las fechas van tal como las arma quien llama.
///
/// `partstat` es aparte: no edita una propiedad del evento sino **mi** respuesta
/// como asistente. Fija el parámetro `PARTSTAT` del `ATTENDEE` cuyo `CAL-ADDRESS`
/// es `my_address` (ver [`same_calendar_address`]), dejando el resto de ese
/// asistente —y todos los demás— intacto. `my_address` **no** viene del payload
/// del cliente: lo resuelve `store_api` desde la cuenta del evento. Si está vacía
/// o no hay un `ATTENDEE` que coincida, el `partstat` es un no-op (ver
/// [`put_partstat`]): no me agrego ni invento una línea.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EventPatch {
    pub summary: Change<String>,
    pub description: Change<String>,
    pub location: Change<String>,
    pub start: Change<DateSpec>,
    pub end: Change<DateSpec>,
    /// Las `CATEGORIES` del evento, como una lista entera (RFC 5545 §3.8.1.2):
    /// `Set` las fija todas, `Clear` las saca, `Leave` no las toca. Una lista con
    /// varias líneas `CATEGORIES` en el crudo se colapsa en una (ver
    /// [`put_categories`]).
    pub categories: Change<Vec<String>>,
    pub partstat: Change<Partstat>,
    pub my_address: String,
    /// Propiedades `X-` (nombre, valor) que se escriben **sólo al crear** el
    /// evento: VasakOS marca con ellas sus bloques de objetivo (`X-VASAK-GOAL`)
    /// sin ensuciar ningún campo estándar. Al editar un evento que ya existe no
    /// se tocan: el recorrido conservador preserva byte a byte toda `X-` que no
    /// conoce, así que mover un bloque mantiene su marca sola. El nombre y el
    /// valor vienen del payload del cliente, así que se validan como `x-name` y
    /// contra caracteres de control antes de escribirlos (ver [`valid_x_name`]).
    pub x_props: Vec<(String, String)>,
}

impl EventPatch {
    /// Si no cambia nada: todos los campos en `Leave`. `my_address` sola no es un
    /// cambio —es sólo a quién emparejar—, así que no cuenta.
    pub fn is_empty(&self) -> bool {
        self.summary == Change::Leave
            && self.description == Change::Leave
            && self.location == Change::Leave
            && self.start == Change::Leave
            && self.end == Change::Leave
            && self.categories == Change::Leave
            && self.partstat == Change::Leave
            && self.x_props.is_empty()
    }

    /// Si el parche toca algo que **el organizador posee** —lo que de verdad
    /// cambia la versión del evento—, y por eso sube el `SEQUENCE`. Contestar una
    /// invitación (`partstat`) **no** lo hace: en iTIP una respuesta de un
    /// asistente conserva el `SEQUENCE`, que es el número de revisión del
    /// organizador. Así un RSVP deja el `SEQUENCE` byte por byte.
    fn changes_revision(&self) -> bool {
        self.summary != Change::Leave
            || self.description != Change::Leave
            || self.location != Change::Leave
            || self.start != Change::Leave
            || self.end != Change::Leave
            || self.categories != Change::Leave
    }
}

/// Lo que cambia de un `VTODO` —una tarea—.
///
/// Espejo conservador de [`EventPatch`]: cada campo es un [`Change`], así que un
/// parche sólo nombra lo que cambia. El texto se escapa; `due` es la fecha de
/// vencimiento, con valor y parámetros como las fechas de un evento; `status`,
/// `percent_complete` y `priority` van acotados a su dominio (ver
/// [`TodoStatus`], y la validación de rango en [`ComponentPatch::validate`]), no
/// como texto libre a la línea.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TaskPatch {
    pub summary: Change<String>,
    pub description: Change<String>,
    pub due: Change<DateSpec>,
    pub status: Change<TodoStatus>,
    pub percent_complete: Change<u8>,
    pub priority: Change<u8>,
}

impl TaskPatch {
    /// Si no cambia nada: todos los campos en `Leave`.
    pub fn is_empty(&self) -> bool {
        self.summary == Change::Leave
            && self.description == Change::Leave
            && self.due == Change::Leave
            && self.status == Change::Leave
            && self.percent_complete == Change::Leave
            && self.priority == Change::Leave
    }
}

/// Un parche de un componente de calendario que se edita conservador.
///
/// Sabe su nombre (`VEVENT` o `VTODO`), si está vacío, cómo validarse contra
/// inyección y rango, y cómo reescribir cada una de **sus propias**
/// propiedades. El recorrido del crudo —preservar lo ajeno, encontrar el
/// objetivo, subir el `SEQUENCE`— es común y vive en [`apply_component_changes`]
/// y [`new_component`], que son genéricos sobre este rasgo.
trait ComponentPatch {
    /// Qué propiedades propias ya se reescribieron, para no duplicarlas al
    /// cerrar el componente.
    type Done: Default;

    /// El nombre del componente: `VEVENT` o `VTODO`.
    const COMPONENT: &'static str;

    /// Si no cambia nada.
    fn is_empty(&self) -> bool;

    /// Si editar este parche sube el `SEQUENCE` del componente. Por omisión sí:
    /// una edición es una revisión nueva. Lo sobreescribe el evento para que
    /// contestar una invitación —que no cambia nada que el organizador posea— no
    /// lo toque (ver [`EventPatch::changes_revision`]).
    fn bumps_sequence(&self) -> bool {
        true
    }

    /// Comprueba lo que el parche fija antes de escribir nada: fechas que no
    /// inyecten una línea, rangos dentro de su dominio.
    fn validate(&self) -> Result<(), SerializeError>;

    /// Reescribe —o saca, o deja— una propiedad que cuelga del objetivo, si es
    /// una de las que este parche conoce. Devuelve `true` si la manejó (ya
    /// escribió lo que correspondía), `false` si no la conoce y hay que dejarla
    /// intacta. El `SEQUENCE` **no** pasa por acá: lo sube el recorrido genérico.
    fn edit_field(&self, ctx: &mut EditContext, done: &mut Self::Done) -> bool;

    /// Al cerrar el objetivo: agrega lo que el parche fija y no estaba. En un
    /// orden fijo, para que dos corridas den lo mismo. El `SEQUENCE` lo agrega el
    /// recorrido genérico.
    fn flush_missing(&self, out: &mut Vec<String>, done: &Self::Done);

    /// Al crear: escribe lo que el parche fija. Es [`Self::flush_missing`] con
    /// nada hecho todavía —un objeto nuevo no trae ninguna propiedad, así que
    /// todas las que el parche fija se escriben—, así que las dos salen del mismo
    /// código y en el mismo orden.
    fn push_set(&self, out: &mut Vec<String>) {
        self.flush_missing(out, &Self::Done::default());
    }
}

/// El nombre y el valor de una línea lógica, en mayúsculas el nombre. El valor
/// vacío cuando la línea no tiene dos puntos.
fn name_and_value(logical: &Logical) -> (String, String) {
    match split_line(&logical.unfolded()) {
        Some((name, _, value)) => (name, value),
        None => (String::new(), String::new()),
    }
}

/// Si una pila de componentes abiertos deja al componente que se abre como de
/// primer nivel: suelto, o colgando directo del `VCALENDAR`.
fn is_top_level(stack: &[String]) -> bool {
    stack.is_empty() || stack == ["VCALENDAR"]
}

/// Qué componente de primer nivel del tipo buscado se edita: el primero sin
/// `RECURRENCE-ID`, o el primero a secas, o ninguno si no hay ninguno del tipo.
fn target_ordinal(logicals: &[Logical], component: &str) -> Option<usize> {
    let mut stack: Vec<String> = Vec::new();
    // Por cada componente de primer nivel del tipo, si trae un `RECURRENCE-ID`.
    let mut has_recurrence_id: Vec<bool> = Vec::new();
    // El índice y la profundidad del componente que se está mirando.
    let mut recording: Option<(usize, usize)> = None;

    for logical in logicals {
        let (name, value) = name_and_value(logical);
        match name.as_str() {
            "BEGIN" => {
                let begun = value.trim().to_ascii_uppercase();
                let top_level = is_top_level(&stack);
                stack.push(begun.clone());
                if begun == component && top_level {
                    recording = Some((has_recurrence_id.len(), stack.len()));
                    has_recurrence_id.push(false);
                }
            }
            "END" => {
                if let Some((_, depth)) = recording {
                    if stack.len() == depth {
                        recording = None;
                    }
                }
                stack.pop();
            }
            "RECURRENCE-ID" => {
                if let Some((index, depth)) = recording {
                    if stack.len() == depth {
                        has_recurrence_id[index] = true;
                    }
                }
            }
            _ => {}
        }
    }

    has_recurrence_id
        .iter()
        .position(|has| !has)
        .or((!has_recurrence_id.is_empty()).then_some(0))
}

/// Edita un `VEVENT` que ya existe: cambia lo que el parche nombra, deja el
/// resto intacto y sube el `SEQUENCE`.
///
/// Un parche vacío devuelve el crudo tal cual —no hay edición, no hay que subir
/// el `SEQUENCE`—, y un crudo sin `VEVENT` también: no hay qué editar. Una fecha
/// o un parámetro que inyectaría una línea devuelve `Err` (ver [`SerializeError`]).
pub fn apply_changes(raw_ical: &str, patch: &EventPatch) -> Result<String, SerializeError> {
    apply_component_changes(raw_ical, patch)
}

/// Edita un `VTODO` que ya existe. Espejo de [`apply_changes`] para una tarea:
/// mismo recorrido conservador, mismos resguardos contra inyección, otro juego
/// de propiedades (ver [`TaskPatch`]). Un crudo sin `VTODO` vuelve igual.
pub fn apply_todo_changes(raw_ical: &str, patch: &TaskPatch) -> Result<String, SerializeError> {
    apply_component_changes(raw_ical, patch)
}

/// El recorrido conservador, común al evento y a la tarea: encuentra el
/// componente objetivo, reescribe lo que el parche nombra, preserva lo ajeno
/// byte por byte y sube el `SEQUENCE`.
fn apply_component_changes<P: ComponentPatch>(
    raw: &str,
    patch: &P,
) -> Result<String, SerializeError> {
    if patch.is_empty() {
        return Ok(raw.to_string());
    }
    patch.validate()?;
    let eol = detect_eol(raw);
    let logicals = logical_lines(raw);
    let Some(target) = target_ordinal(&logicals, P::COMPONENT) else {
        return Ok(raw.to_string());
    };

    let mut out: Vec<String> = Vec::new();
    let mut stack: Vec<String> = Vec::new();
    let mut components_begun = 0usize;
    // En qué profundidad quedó el componente que se edita, mientras está abierto.
    let mut target_depth: Option<usize> = None;

    let mut done = P::Done::default();
    let mut sequence_seen = false;

    for logical in &logicals {
        let (name, value) = name_and_value(logical);
        match name.as_str() {
            "BEGIN" => {
                let begun = value.trim().to_ascii_uppercase();
                let top_level = is_top_level(&stack);
                stack.push(begun.clone());
                if begun == P::COMPONENT && top_level {
                    if components_begun == target {
                        target_depth = Some(stack.len());
                    }
                    components_begun += 1;
                }
                out.extend_from_slice(&logical.physical);
            }
            "END" => {
                if component_closes_target(&stack, &target_depth, &value, P::COMPONENT) {
                    patch.flush_missing(&mut out, &done);
                    // Editar es subir el `SEQUENCE`; si no estaba, va en 1. Un
                    // parche que no cambia la revisión (un RSVP) no lo agrega.
                    if patch.bumps_sequence() && !sequence_seen {
                        out.extend(fold(&render("SEQUENCE", &[], "1")));
                    }
                    target_depth = None;
                }
                stack.pop();
                out.extend_from_slice(&logical.physical);
            }
            _ => {
                if direct_in_target(&stack, &target_depth) {
                    edit_direct(
                        &mut out,
                        logical,
                        &name,
                        &value,
                        patch,
                        &mut done,
                        &mut sequence_seen,
                    );
                } else {
                    out.extend_from_slice(&logical.physical);
                }
            }
        }
    }

    let mut text = out.join(eol);
    text.push_str(eol);
    Ok(text)
}

/// Decide qué hacer con una propiedad que cuelga del objetivo: subir el
/// `SEQUENCE` (común a los dos tipos), reescribirla si el parche la conoce, o
/// dejarla como estaba.
fn edit_direct<P: ComponentPatch>(
    out: &mut Vec<String>,
    logical: &Logical,
    name: &str,
    value: &str,
    patch: &P,
    done: &mut P::Done,
    sequence_seen: &mut bool,
) {
    if name == "SEQUENCE" {
        *sequence_seen = true;
        // Un parche que no cambia la revisión (un RSVP) deja el `SEQUENCE` como
        // estaba, byte por byte; sólo una edición de verdad lo sube.
        if !patch.bumps_sequence() {
            out.extend_from_slice(&logical.physical);
            return;
        }
        let current = value.trim().parse::<u64>().unwrap_or(0);
        let next = current.saturating_add(1);
        out.extend(fold(&render("SEQUENCE", &[], &next.to_string())));
        return;
    }
    let params = split_line(&logical.unfolded())
        .map(|(_, params, _)| params)
        .unwrap_or_default();
    let handled = {
        let mut ctx = EditContext {
            out: &mut *out,
            logical,
            name,
            params: &params,
            value,
        };
        patch.edit_field(&mut ctx, done)
    };
    if !handled {
        out.extend_from_slice(&logical.physical);
    }
}

/// Arma un `VEVENT` desde cero, con lo mínimo que exige el estándar más lo que
/// traiga el parche.
///
/// El `UID` y el `DTSTAMP` los da quien llama: el `UID` identifica el evento en
/// el servidor para siempre, y el `DTSTAMP` es cuándo se armó este objeto. No
/// lleva `SEQUENCE`: uno nuevo es la versión cero, y el estándar la supone
/// cuando no está. Un `UID` o un `DTSTAMP` con caracteres de control, o una
/// fecha del parche que inyectaría una línea, devuelven `Err`.
pub fn new_event(uid: &str, dtstamp: &str, patch: &EventPatch) -> Result<String, SerializeError> {
    new_component(uid, dtstamp, patch)
}

/// Arma un `VTODO` desde cero. Espejo de [`new_event`] para una tarea: mismo
/// mínimo del estándar (`UID`, `DTSTAMP`), mismos resguardos, las propiedades de
/// [`TaskPatch`].
pub fn new_todo(uid: &str, dtstamp: &str, patch: &TaskPatch) -> Result<String, SerializeError> {
    new_component(uid, dtstamp, patch)
}

/// El armado desde cero, común al evento y a la tarea.
fn new_component<P: ComponentPatch>(
    uid: &str,
    dtstamp: &str,
    patch: &P,
) -> Result<String, SerializeError> {
    if has_control(uid) {
        return Err(SerializeError::ControlInField);
    }
    // El `DTSTAMP` es un instante en UTC: se valida como una fecha de verdad, que
    // de paso rechaza un `\r\n` incrustado.
    if DateValue::parse(dtstamp, &[]).is_none() {
        return Err(SerializeError::ControlInField);
    }
    patch.validate()?;
    let eol = "\r\n";
    let mut out: Vec<String> = vec![
        "BEGIN:VCALENDAR".into(),
        "VERSION:2.0".into(),
        "PRODID:-//Vasak Group//VasakOS//ES".into(),
        format!("BEGIN:{}", P::COMPONENT),
    ];
    out.extend(fold(&render("UID", &[], uid)));
    out.extend(fold(&render("DTSTAMP", &[], dtstamp)));
    patch.push_set(&mut out);
    out.push(format!("END:{}", P::COMPONENT));
    out.push("END:VCALENDAR".into());

    let mut text = out.join(eol);
    text.push_str(eol);
    Ok(text)
}

/// Si lo que se está cerrando es el componente que se edita: un `END` a la
/// profundidad en la que quedó el objetivo, del tipo buscado.
fn component_closes_target(
    stack: &[String],
    target_depth: &Option<usize>,
    value: &str,
    component: &str,
) -> bool {
    matches!(target_depth, Some(depth) if *depth == stack.len())
        && value.trim().eq_ignore_ascii_case(component)
}

/// Si la propiedad actual cuelga directo del componente que se edita (y no de un
/// `VALARM` de adentro).
fn direct_in_target(stack: &[String], target_depth: &Option<usize>) -> bool {
    matches!(target_depth, Some(depth) if *depth == stack.len())
}

/// El contexto de una edición en el lugar: adónde escribir (`out`) y la línea
/// cruda que se está mirando (`logical`), con su nombre y sus parámetros ya
/// partidos. Lo comparten los `put_*` para no arrastrar cinco argumentos cada uno
/// —y para que el `edit_field` de cada componente sea una línea por propiedad—.
struct EditContext<'a> {
    out: &'a mut Vec<String>,
    logical: &'a Logical,
    name: &'a str,
    params: &'a [String],
    /// El valor de la línea (lo que va después del primer `:`): el `CAL-ADDRESS`
    /// de un `ATTENDEE`, para saber si esa línea soy yo.
    value: &'a str,
}

impl EditContext<'_> {
    /// Deja la línea como estaba, byte por byte.
    fn keep(&mut self) {
        self.out.extend_from_slice(&self.logical.physical);
    }

    /// Escribe la propiedad con los parámetros que traía el crudo: al editar el
    /// valor no se tira el `LANGUAGE` ni el `ALTREP` que tenía.
    fn rewrite(&mut self, value: &str) {
        self.out
            .extend(fold(&render(self.name, self.params, value)));
    }

    /// Escribe la propiedad con parámetros nuevos: una fecha trae su zona, que es
    /// parte de lo que cambió.
    fn rewrite_with(&mut self, params: &[String], value: &str) {
        self.out.extend(fold(&render(self.name, params, value)));
    }
}

/// Reescribe —o saca, o deja— una propiedad de texto, conservando sus
/// parámetros. Una segunda aparición de la misma propiedad ya fijada se descarta.
fn put_text(ctx: &mut EditContext, change: &Change<String>, done: &mut bool) {
    match change {
        Change::Leave => ctx.keep(),
        Change::Clear => {}
        Change::Set(text) => {
            if !*done {
                *done = true;
                ctx.rewrite(&escape_text(text));
            }
        }
    }
}

/// Reescribe —o saca, o deja— una fecha. A diferencia del texto, los parámetros
/// vienen con el valor nuevo ([`DateSpec`]): la zona es parte de lo que cambió.
fn put_date(ctx: &mut EditContext, change: &Change<DateSpec>, done: &mut bool) {
    match change {
        Change::Leave => ctx.keep(),
        Change::Clear => {}
        Change::Set(spec) => {
            if !*done {
                *done = true;
                ctx.rewrite_with(&spec.params, &spec.value);
            }
        }
    }
}

/// Reescribe —o saca, o deja— el `STATUS` de una tarea. El valor es uno de los
/// cuatro fijos de [`TodoStatus`]: no hay texto libre que pueda inyectar una
/// línea.
fn put_status(ctx: &mut EditContext, change: &Change<TodoStatus>, done: &mut bool) {
    match change {
        Change::Leave => ctx.keep(),
        Change::Clear => {}
        Change::Set(status) => {
            if !*done {
                *done = true;
                ctx.rewrite(status.as_ical());
            }
        }
    }
}

/// Reescribe —o saca, o deja— un entero (`PERCENT-COMPLETE`, `PRIORITY`). El
/// valor es un número en decimal: no puede inyectar una línea, y el rango ya lo
/// comprobó [`TaskPatch::validate`].
fn put_number(ctx: &mut EditContext, change: &Change<u8>, done: &mut bool) {
    match change {
        Change::Leave => ctx.keep(),
        Change::Clear => {}
        Change::Set(number) => {
            if !*done {
                *done = true;
                ctx.rewrite(&number.to_string());
            }
        }
    }
}

/// Fija —o deja— el `PARTSTAT` de **mi** `ATTENDEE`, contestando una invitación.
///
/// Conservador por diseño: sobre una línea `ATTENDEE`, si su `CAL-ADDRESS` es mi
/// dirección (ver [`same_calendar_address`]) y todavía no contesté en este
/// recorrido (`done`), reescribe la línea con el `PARTSTAT` nuevo **conservando el
/// `CAL-ADDRESS` y todos los demás parámetros** (`CN`, `ROLE`, `RSVP`…) y sin
/// duplicar el `PARTSTAT` si ya había uno. Cualquier otra línea `ATTENDEE` —otro
/// asistente, o yo ya contestado— se deja byte por byte. El valor nuevo es uno de
/// los tres fijos de [`Partstat`]: no hay texto libre que pueda inyectar nada.
///
/// `Change::Leave` y `Change::Clear` dejan la línea como estaba: no hay
/// contestación, así que no se toca a nadie (el `store_api` sólo manda `Set` o
/// nada). El organizador no pasa por acá —sólo se mira `ATTENDEE`—.
fn put_partstat(
    ctx: &mut EditContext,
    change: &Change<Partstat>,
    my_address: &str,
    done: &mut bool,
) {
    if let Change::Set(partstat) = change {
        if !*done && same_calendar_address(ctx.value, my_address) {
            *done = true;
            // El `CAL-ADDRESS` va intacto; se preserva todo parámetro salvo el
            // `PARTSTAT`, que se reemplaza por el nuevo.
            let value = ctx.value.to_string();
            let params = params_with_partstat(ctx.params, partstat.as_ical());
            ctx.rewrite_with(&params, &value);
            return;
        }
    }
    ctx.keep();
}

/// Reescribe —o saca, o deja— las `CATEGORIES` de un evento, como una línea
/// única. `Leave` deja la línea; `Clear` la saca; `Set` la reescribe con la lista
/// entera y descarta cualquier `CATEGORIES` posterior (un evento puede traer
/// varias líneas y acá se colapsan en una). Una lista vacía —o toda en blanco— no
/// escribe una `CATEGORIES:` vacía: equivale a sacarla.
fn put_categories(ctx: &mut EditContext, change: &Change<Vec<String>>, done: &mut bool) {
    match change {
        Change::Leave => ctx.keep(),
        Change::Clear => {}
        Change::Set(names) => {
            if !*done {
                *done = true;
                let joined = joined_categories(names);
                if !joined.is_empty() {
                    ctx.rewrite(&joined);
                }
            }
        }
    }
}

/// Agrega la línea `CATEGORIES` si el parche la fija y no se escribió ya. Una
/// lista vacía no agrega nada.
fn append_categories(out: &mut Vec<String>, change: &Change<Vec<String>>, done: bool, name: &str) {
    if let Change::Set(names) = change {
        if !done {
            let joined = joined_categories(names);
            if !joined.is_empty() {
                out.extend(fold(&render(name, &[], &joined)));
            }
        }
    }
}

/// Las categorías como el valor de una sola línea `CATEGORIES`: cada nombre
/// escapado (una coma adentro va como `\,`, así se lee como un solo valor) y
/// juntos por una coma **sin** escapar, que es el separador de la lista. Los
/// nombres en blanco se descartan.
fn joined_categories(names: &[String]) -> String {
    names
        .iter()
        .map(|name| name.trim())
        .filter(|name| !name.is_empty())
        .map(escape_text)
        .collect::<Vec<_>>()
        .join(",")
}

/// Los parámetros de una línea con el `PARTSTAT` fijado al valor nuevo: se saca
/// cualquier `PARTSTAT` anterior (no se duplica) y se agrega el nuevo al final,
/// conservando los demás parámetros en su orden. El valor es uno de los tres
/// fijos de [`Partstat`], así que no inyecta nada.
fn params_with_partstat(params: &[String], value: &str) -> Vec<String> {
    let mut kept: Vec<String> = params
        .iter()
        .filter(|param| !param_named(param, "PARTSTAT"))
        .cloned()
        .collect();
    kept.push(format!("PARTSTAT={value}"));
    kept
}

/// Si un parámetro crudo (`CLAVE=VALOR`) tiene ese nombre, sin distinguir
/// mayúsculas.
fn param_named(param: &str, name: &str) -> bool {
    param
        .split_once('=')
        .is_some_and(|(key, _)| key.trim().eq_ignore_ascii_case(name))
}

// ── Agregar lo que falta al cerrar (o al crear) ──────────────────────────────
//
// Las de arriba (`put_*`) editan una propiedad **en el lugar** mientras se
// recorre el objetivo: dejan lo que no cambia, sacan lo que se limpia. Las de
// abajo (`append_*`) son lo contrario: al cerrar el componente agregan lo que el
// parche fija y todavía **no** se escribió (`done` en `false`), y al crear uno
// nuevo —con `done` en `false` para todo— escriben lo que el parche fija. Son
// comunes al evento y a la tarea, así que `flush_missing` de cada uno es una
// lista de llamadas y no dos bloques casi iguales. Un valor nuevo nunca lleva
// los parámetros del crudo: no hay crudo.

/// Agrega una propiedad de texto si el parche la fija y no se escribió ya.
fn append_text(out: &mut Vec<String>, change: &Change<String>, done: bool, name: &str) {
    if let Change::Set(text) = change {
        if !done {
            out.extend(fold(&render(name, &[], &escape_text(text))));
        }
    }
}

/// Agrega una fecha si el parche la fija y no se escribió ya. Lleva sus
/// parámetros, que son parte del valor nuevo ([`DateSpec`]).
fn append_date(out: &mut Vec<String>, change: &Change<DateSpec>, done: bool, name: &str) {
    if let Change::Set(spec) = change {
        if !done {
            out.extend(fold(&render(name, &spec.params, &spec.value)));
        }
    }
}

/// Agrega el `STATUS` de una tarea si el parche lo fija y no se escribió ya.
fn append_status(out: &mut Vec<String>, change: &Change<TodoStatus>, done: bool, name: &str) {
    if let Change::Set(status) = change {
        if !done {
            out.extend(fold(&render(name, &[], status.as_ical())));
        }
    }
}

/// Agrega un entero (`PERCENT-COMPLETE`, `PRIORITY`) si el parche lo fija y no se
/// escribió ya.
fn append_number(out: &mut Vec<String>, change: &Change<u8>, done: bool, name: &str) {
    if let Change::Set(number) = change {
        if !done {
            out.extend(fold(&render(name, &[], &number.to_string())));
        }
    }
}

/// Si un nombre de propiedad es un `x-name` de iCalendar (RFC 5545 §3.1): abre
/// con `X-` y sigue sólo con letras, dígitos y `-`. Rechaza el nombre vacío, y de
/// paso todo lo que partiría la línea en [`render`] —`:`, `;`, un control—, que
/// es la razón por la que el nombre no se puede tomar del cliente sin filtrar.
fn valid_x_name(name: &str) -> bool {
    let rest = match name.get(..2) {
        Some(prefix) if prefix.eq_ignore_ascii_case("X-") => &name[2..],
        _ => return false,
    };
    !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// Agrega las propiedades `X-` del parche que todavía **no** se escribieron en el
/// recorrido (las que `done` no registró). Al crear, `done` viene vacío y se
/// agregan todas; al editar, agrega sólo las `X-` nuevas —una marca como
/// `X-VASAK-GOAL-DONE` que el evento todavía no tenía—. El nombre ya se validó
/// como `x-name` (ver [`EventPatch::validate`]); el valor se escapa y ya se
/// rechazó el control, así que la línea no se puede partir.
fn append_missing_x_props(
    out: &mut Vec<String>,
    x_props: &[(String, String)],
    done: &HashSet<String>,
) {
    for (name, value) in x_props {
        if !done.contains(&name.to_ascii_uppercase()) {
            out.extend(fold(&render(name, &[], &escape_text(value))));
        }
    }
}

/// Reescribe en el lugar una `X-` que el parche fija —marcar o togglear una marca
/// propia, como `X-VASAK-GOAL-DONE`—, sin duplicarla: una segunda línea con el
/// mismo nombre en el crudo se descarta. Una línea `X-` (u otra propiedad) que el
/// parche **no** nombra se deja byte por byte, igual que antes; por eso mover un
/// bloque de objetivo conserva su `X-VASAK-GOAL` solo. Devuelve si tomó la línea.
fn put_x_prop(
    ctx: &mut EditContext,
    x_props: &[(String, String)],
    done: &mut HashSet<String>,
) -> bool {
    for (name, value) in x_props {
        if name.eq_ignore_ascii_case(ctx.name) {
            if done.insert(name.to_ascii_uppercase()) {
                ctx.rewrite(&escape_text(value));
            }
            return true;
        }
    }
    false
}

/// Qué propiedades de un evento ya se reescribieron, para no duplicarlas ni
/// volver a agregarlas al cerrar.
#[derive(Default)]
struct EventDone {
    summary: bool,
    description: bool,
    location: bool,
    start: bool,
    end: bool,
    categories: bool,
    /// Si ya contesté: fijado mi `PARTSTAT` en mi `ATTENDEE`. Evita tocar un
    /// segundo asistente que coincidiera.
    partstat: bool,
    /// Las `X-` ya reescritas en el recorrido, en mayúscula: para no duplicarlas
    /// al cerrar el componente ni dejar pasar una segunda línea del mismo nombre.
    x_props: HashSet<String>,
}

impl ComponentPatch for EventPatch {
    type Done = EventDone;
    const COMPONENT: &'static str = "VEVENT";

    fn is_empty(&self) -> bool {
        EventPatch::is_empty(self)
    }

    fn bumps_sequence(&self) -> bool {
        self.changes_revision()
    }

    fn validate(&self) -> Result<(), SerializeError> {
        if let Change::Set(spec) = &self.start {
            validate_date(spec)?;
        }
        if let Change::Set(spec) = &self.end {
            validate_date(spec)?;
        }
        for (name, value) in &self.x_props {
            if !valid_x_name(name) || has_control(value) {
                return Err(SerializeError::InvalidXProp);
            }
        }
        Ok(())
    }

    /// Al crear: todo lo que fija el parche, las `X-` incluidas. Con `done` vacío,
    /// `flush_missing` → `append_missing_x_props` las agrega todas, así que crear y
    /// editar comparten el mismo camino de cierre.
    fn push_set(&self, out: &mut Vec<String>) {
        self.flush_missing(out, &Self::Done::default());
    }

    fn edit_field(&self, ctx: &mut EditContext, done: &mut Self::Done) -> bool {
        match ctx.name {
            "SUMMARY" => put_text(ctx, &self.summary, &mut done.summary),
            "DESCRIPTION" => put_text(ctx, &self.description, &mut done.description),
            "LOCATION" => put_text(ctx, &self.location, &mut done.location),
            "DTSTART" => put_date(ctx, &self.start, &mut done.start),
            "DTEND" => put_date(ctx, &self.end, &mut done.end),
            "CATEGORIES" => put_categories(ctx, &self.categories, &mut done.categories),
            "ATTENDEE" => put_partstat(ctx, &self.partstat, &self.my_address, &mut done.partstat),
            // Cualquier otra línea: si el parche fija una `X-` con ese nombre, se
            // reescribe en el lugar; si no, se preserva byte por byte (`false`).
            _ => return put_x_prop(ctx, &self.x_props, &mut done.x_props),
        }
        true
    }

    fn flush_missing(&self, out: &mut Vec<String>, done: &Self::Done) {
        append_text(out, &self.summary, done.summary, "SUMMARY");
        append_text(out, &self.description, done.description, "DESCRIPTION");
        append_text(out, &self.location, done.location, "LOCATION");
        append_date(out, &self.start, done.start, "DTSTART");
        append_date(out, &self.end, done.end, "DTEND");
        append_categories(out, &self.categories, done.categories, "CATEGORIES");
        // `partstat` **no** se agrega si faltaba: si no hay un `ATTENDEE` que sea
        // yo, contestar es un no-op seguro —no me agrego ni invento la línea—.
        append_missing_x_props(out, &self.x_props, &done.x_props);
    }
}

/// Qué propiedades de una tarea ya se reescribieron.
#[derive(Default)]
struct TaskDone {
    summary: bool,
    description: bool,
    due: bool,
    status: bool,
    percent: bool,
    priority: bool,
}

impl ComponentPatch for TaskPatch {
    type Done = TaskDone;
    const COMPONENT: &'static str = "VTODO";

    fn is_empty(&self) -> bool {
        TaskPatch::is_empty(self)
    }

    fn validate(&self) -> Result<(), SerializeError> {
        if let Change::Set(spec) = &self.due {
            validate_date(spec)?;
        }
        if let Change::Set(percent) = &self.percent_complete {
            if *percent > 100 {
                return Err(SerializeError::PercentOutOfRange);
            }
        }
        if let Change::Set(priority) = &self.priority {
            if *priority > 9 {
                return Err(SerializeError::PriorityOutOfRange);
            }
        }
        Ok(())
    }

    fn edit_field(&self, ctx: &mut EditContext, done: &mut Self::Done) -> bool {
        match ctx.name {
            "SUMMARY" => put_text(ctx, &self.summary, &mut done.summary),
            "DESCRIPTION" => put_text(ctx, &self.description, &mut done.description),
            "DUE" => put_date(ctx, &self.due, &mut done.due),
            "STATUS" => put_status(ctx, &self.status, &mut done.status),
            "PERCENT-COMPLETE" => put_number(ctx, &self.percent_complete, &mut done.percent),
            "PRIORITY" => put_number(ctx, &self.priority, &mut done.priority),
            _ => return false,
        }
        true
    }

    fn flush_missing(&self, out: &mut Vec<String>, done: &Self::Done) {
        append_text(out, &self.summary, done.summary, "SUMMARY");
        append_text(out, &self.description, done.description, "DESCRIPTION");
        append_date(out, &self.due, done.due, "DUE");
        append_status(out, &self.status, done.status, "STATUS");
        append_number(
            out,
            &self.percent_complete,
            done.percent,
            "PERCENT-COMPLETE",
        );
        append_number(out, &self.priority, done.priority, "PRIORITY");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ical::{events_from, parse_document, Component};

    /// El primer `VTODO` de un crudo, leído con el parser de verdad, para
    /// comprobar lo escrito.
    fn todo_of(raw: &str) -> Component {
        parse_document(raw)
            .components
            .into_iter()
            .find(|c| c.name == "VTODO")
            .expect("hay un VTODO")
    }

    /// Edita y desenvuelve: las pruebas de camino feliz no esperan error.
    fn edited(raw: &str, patch: &EventPatch) -> String {
        apply_changes(raw, patch).unwrap()
    }

    /// Crea y desenvuelve.
    fn created(uid: &str, dtstamp: &str, patch: &EventPatch) -> String {
        new_event(uid, dtstamp, patch).unwrap()
    }

    fn set(text: &str) -> Change<String> {
        Change::Set(text.to_string())
    }

    fn utc(value: &str) -> Change<DateSpec> {
        Change::Set(DateSpec {
            value: value.to_string(),
            params: Vec::new(),
        })
    }

    const EVENT: &str = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:abc\r\n\
        SUMMARY:Reunión\r\nDTSTART:20260915T140000Z\r\nDTEND:20260915T150000Z\r\n\
        SEQUENCE:3\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";

    fn xp(name: &str, value: &str) -> Vec<(String, String)> {
        vec![(name.to_string(), value.to_string())]
    }

    /// **`X-VASAK-GOAL` al crear** (`vasak-calendar#10`): el evento nuevo lleva la
    /// línea con el valor escapado y el documento sigue siendo válido: ninguna
    /// línea física pasa de 75 octetos y el parser la lee de vuelta.
    #[test]
    fn crear_un_evento_escribe_las_x_props_y_el_documento_es_valido() {
        let goal = "3f2b8c1e-0000-4000-8000-000000000001";
        let spec = format!("{{\"veces\":3,\"nota\":\"{}\"}}", "a, b; ".repeat(30));
        let patch = EventPatch {
            summary: set("Correr"),
            start: utc("20260915T140000Z"),
            x_props: vec![
                ("X-VASAK-GOAL".to_string(), goal.to_string()),
                ("X-VASAK-GOAL-SPEC".to_string(), spec.clone()),
            ],
            ..Default::default()
        };
        let out = created("uid-1", "20260901T000000Z", &patch);
        assert!(out.contains(&format!("X-VASAK-GOAL:{goal}\r\n")), "{out}");
        assert!(out.contains("X-VASAK-GOAL-SPEC:"), "{out}");
        assert!(
            out.lines().all(|l| l.len() <= 75),
            "línea sin plegar: {out}"
        );
        let doc = parse_document(&out);
        let event = doc.components.iter().find(|c| c.name == "VEVENT").unwrap();
        assert_eq!(event.first("X-VASAK-GOAL").unwrap().value, goal);
        // La coma y el punto y coma viajan escapados y se deshacen al leer.
        assert_eq!(
            crate::ical::goal_spec_of(event).as_deref(),
            Some(spec.as_str())
        );
    }

    /// **Inyección**: un nombre que no es `x-name` o un valor con control se
    /// rechaza, no se filtra en silencio ni parte la línea.
    #[test]
    fn una_x_prop_con_nombre_o_valor_invalidos_se_rechaza() {
        for name in [
            "X-VASAK-GOAL\r\nSUMMARY",
            "X-VASAK-GOAL\nSUMMARY",
            "FOO",
            "X-",
            "",
            "X-A=B",
            "X-A:B",
            "X-A;B",
            "X-Ñ",
        ] {
            let patch = EventPatch {
                x_props: xp(name, "v"),
                ..Default::default()
            };
            assert_eq!(
                new_event("u", "20260901T000000Z", &patch),
                Err(SerializeError::InvalidXProp),
                "{name:?} tenía que rechazarse"
            );
        }
        for value in ["a\rb", "a\nb", "a\r\nSUMMARY:pwn", "a\u{7}b"] {
            let patch = EventPatch {
                x_props: xp("X-VASAK-GOAL", value),
                ..Default::default()
            };
            assert_eq!(
                new_event("u", "20260901T000000Z", &patch),
                Err(SerializeError::InvalidXProp),
                "{value:?} tenía que rechazarse"
            );
        }
    }

    /// **Editar con la misma `X-` que ya tiene**: el recorrido la reescribe en el
    /// lugar, una sola vez, y sin `x_props` en el parche la conserva igual.
    #[test]
    fn editar_conserva_la_x_vasak_goal_sin_duplicarla() {
        let raw = "BEGIN:VEVENT\r\nUID:a\r\nSUMMARY:Bloque\r\n\
            X-VASAK-GOAL:abc-123\r\nDTSTART:20260915T140000Z\r\nEND:VEVENT\r\n";
        let patch = EventPatch {
            start: utc("20260916T150000Z"),
            x_props: xp("X-VASAK-GOAL", "abc-123"),
            ..Default::default()
        };
        let out = edited(raw, &patch);
        assert_eq!(out.matches("X-VASAK-GOAL:abc-123").count(), 1, "{out}");
        assert!(out.contains("DTSTART:20260916T150000Z"), "{out}");
        // Sin `x_props` en el parche, igual se conserva.
        let out = edited(
            raw,
            &EventPatch {
                start: utc("20260916T150000Z"),
                ..Default::default()
            },
        );
        assert_eq!(out.matches("X-VASAK-GOAL:abc-123").count(), 1, "{out}");
    }

    const BLOCK: &str = "BEGIN:VEVENT\r\nUID:a\r\nSUMMARY:Bloque\r\n\
        X-VASAK-GOAL:abc-123\r\nDTSTART:20260915T140000Z\r\nEND:VEVENT\r\n";

    /// **Marcar hecho un bloque que no tenía la marca**: la línea se agrega al
    /// cerrar y `X-VASAK-GOAL` sigue una sola vez.
    #[test]
    fn editar_agrega_la_x_vasak_goal_done_que_faltaba() {
        let patch = EventPatch {
            x_props: xp("X-VASAK-GOAL-DONE", "true"),
            ..Default::default()
        };
        let out = edited(BLOCK, &patch);
        assert_eq!(out.matches("X-VASAK-GOAL-DONE:true").count(), 1, "{out}");
        assert_eq!(out.matches("X-VASAK-GOAL:abc-123").count(), 1, "{out}");
    }

    /// **Desmarcar y marcar (toggle)**: la línea existente se reescribe en el
    /// lugar, sin una segunda del mismo nombre.
    #[test]
    fn editar_reescribe_la_x_vasak_goal_done_sin_duplicarla() {
        let raw = "BEGIN:VEVENT\r\nUID:a\r\nX-VASAK-GOAL:g\r\n\
            X-VASAK-GOAL-DONE:false\r\nDTSTART:20260915T140000Z\r\nEND:VEVENT\r\n";
        let patch = EventPatch {
            x_props: xp("X-VASAK-GOAL-DONE", "true"),
            ..Default::default()
        };
        let out = edited(raw, &patch);
        assert_eq!(out.matches("X-VASAK-GOAL-DONE").count(), 1, "{out}");
        assert!(out.contains("X-VASAK-GOAL-DONE:true"), "{out}");
        assert!(!out.contains("X-VASAK-GOAL-DONE:false"), "{out}");
        assert_eq!(out.matches("X-VASAK-GOAL:g").count(), 1, "{out}");
    }

    /// **Mover un bloque** (parche sólo con `start`) deja las dos marcas intactas.
    #[test]
    fn mover_un_bloque_conserva_la_goal_y_la_done() {
        let raw = "BEGIN:VEVENT\r\nUID:a\r\nX-VASAK-GOAL:g\r\n\
            X-VASAK-GOAL-DONE:true\r\nDTSTART:20260915T140000Z\r\nEND:VEVENT\r\n";
        let patch = EventPatch {
            start: utc("20260916T150000Z"),
            ..Default::default()
        };
        let out = edited(raw, &patch);
        assert!(out.contains("X-VASAK-GOAL:g\r\n"), "{out}");
        assert!(out.contains("X-VASAK-GOAL-DONE:true\r\n"), "{out}");
        assert!(out.contains("DTSTART:20260916T150000Z"), "{out}");
    }

    /// **Inyección al editar**: un nombre o valor inválido se rechaza también
    /// en el camino de edición.
    #[test]
    fn editar_rechaza_x_props_invalidas() {
        for (name, value) in [
            ("X-A\r\nSUMMARY", "v"),
            ("FOO", "v"),
            ("X-VASAK-GOAL-DONE", "t\r\nX:y"),
        ] {
            let patch = EventPatch {
                x_props: xp(name, value),
                ..Default::default()
            };
            assert_eq!(
                apply_changes(BLOCK, &patch),
                Err(SerializeError::InvalidXProp),
                "{name:?}/{value:?}"
            );
        }
    }

    /// **Crear** sigue escribiendo todas las `x_props` del parche.
    #[test]
    fn crear_escribe_la_goal_y_la_done() {
        let patch = EventPatch {
            x_props: vec![
                ("X-VASAK-GOAL".to_string(), "g".to_string()),
                ("X-VASAK-GOAL-DONE".to_string(), "false".to_string()),
            ],
            ..Default::default()
        };
        let out = created("u", "20260901T000000Z", &patch);
        assert!(out.contains("X-VASAK-GOAL:g"), "{out}");
        assert!(out.contains("X-VASAK-GOAL-DONE:false"), "{out}");
    }

    /// **El corazón de la escritura conservadora: lo que no se toca sale igual.**
    /// Se edita sólo el `SUMMARY` y el resto del objeto —`UID`, las fechas, la
    /// versión— vuelve a leerse idéntico. Sin partir del crudo, reconstruir
    /// desde el modelo perdería todo lo que el modelo no guarda.
    #[test]
    fn editar_una_propiedad_deja_el_resto_intacto() {
        let patch = EventPatch {
            summary: set("Reunión movida"),
            ..Default::default()
        };
        let out = edited(EVENT, &patch);

        let before = &events_from(EVENT)[0];
        let after = &events_from(&out)[0];
        assert_eq!(after.title, "Reunión movida");
        // Todo lo demás, igual que antes de editar.
        assert_eq!(after.uid, before.uid);
        assert_eq!(after.start, before.start);
        assert_eq!(after.end, before.end);
        // Y la versión del calendario sigue ahí, byte por byte.
        assert!(out.contains("VERSION:2.0"));
    }

    /// Editar sube el `SEQUENCE`: 3 → 4. Es como un servidor CalDAV sabe que la
    /// copia de la persona es más nueva que la suya.
    #[test]
    fn editar_sube_el_sequence() {
        let patch = EventPatch {
            summary: set("Otra cosa"),
            ..Default::default()
        };
        let out = edited(EVENT, &patch);
        assert!(out.contains("SEQUENCE:4"), "{out}");
        assert!(!out.contains("SEQUENCE:3"));
    }

    /// Un evento sin `SEQUENCE` empieza en 1 a la primera edición (el estándar
    /// supone 0 cuando no está).
    #[test]
    fn sin_sequence_la_primera_edicion_lo_pone_en_uno() {
        let raw =
            "BEGIN:VEVENT\r\nUID:a\r\nSUMMARY:X\r\nDTSTART:20260915T140000Z\r\nEND:VEVENT\r\n";
        let out = edited(
            raw,
            &EventPatch {
                summary: set("Y"),
                ..Default::default()
            },
        );
        assert!(out.contains("SEQUENCE:1"), "{out}");
    }

    /// **Las propiedades desconocidas no se pierden.** Una `X-` que el programa
    /// no entiende, y un `VALARM` entero, salen tal como entraron.
    #[test]
    fn lo_desconocido_y_el_valarm_se_conservan() {
        let raw = "BEGIN:VEVENT\r\nUID:a\r\nSUMMARY:Vieja\r\n\
            X-MICROSOFT-CDO-BUSYSTATUS:BUSY\r\nDTSTART:20260915T140000Z\r\n\
            BEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT15M\r\nSUMMARY:Aviso\r\nEND:VALARM\r\n\
            END:VEVENT\r\n";
        let out = edited(
            raw,
            &EventPatch {
                summary: set("Nueva"),
                ..Default::default()
            },
        );
        assert!(out.contains("X-MICROSOFT-CDO-BUSYSTATUS:BUSY"), "{out}");
        assert!(out.contains("BEGIN:VALARM"));
        assert!(out.contains("TRIGGER:-PT15M"));
        // El `SUMMARY` del evento cambió, pero el del `VALARM` no.
        assert!(out.contains("SUMMARY:Nueva"));
        assert!(out.contains("SUMMARY:Aviso"));
    }

    /// Un `VTIMEZONE` no se reescribe: sus reglas pueden no estar modeladas y
    /// rehacerlo correría las horas de todo lo que lo usa.
    #[test]
    fn el_vtimezone_no_se_toca() {
        let raw = "BEGIN:VCALENDAR\r\nBEGIN:VTIMEZONE\r\nTZID:Romance Standard Time\r\n\
            BEGIN:STANDARD\r\nDTSTART:16010101T030000\r\nTZOFFSETFROM:+0200\r\nTZOFFSETTO:+0100\r\n\
            END:STANDARD\r\nEND:VTIMEZONE\r\n\
            BEGIN:VEVENT\r\nUID:a\r\nSUMMARY:Vieja\r\n\
            DTSTART;TZID=Romance Standard Time:20260715T090000\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        let out = edited(
            raw,
            &EventPatch {
                summary: set("Nueva"),
                ..Default::default()
            },
        );
        assert!(out.contains("BEGIN:VTIMEZONE"));
        assert!(out.contains("TZID:Romance Standard Time"));
        assert!(out.contains("TZOFFSETTO:+0100"));
        // El `DTSTART` con su zona sigue igual: no se editó.
        assert!(out.contains("DTSTART;TZID=Romance Standard Time:20260715T090000"));
    }

    /// Se edita el maestro de una serie, no una excepción con `RECURRENCE-ID`.
    #[test]
    fn se_edita_el_maestro_y_no_la_excepcion() {
        let raw = "BEGIN:VCALENDAR\r\n\
            BEGIN:VEVENT\r\nUID:s\r\nSUMMARY:Maestro\r\nDTSTART:20260915T140000Z\r\n\
            RRULE:FREQ=WEEKLY\r\nEND:VEVENT\r\n\
            BEGIN:VEVENT\r\nUID:s\r\nRECURRENCE-ID:20260922T140000Z\r\nSUMMARY:Excepción\r\n\
            DTSTART:20260922T150000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        let out = edited(
            raw,
            &EventPatch {
                summary: set("Maestro nuevo"),
                ..Default::default()
            },
        );
        assert!(out.contains("SUMMARY:Maestro nuevo"), "{out}");
        // La excepción no se tocó.
        assert!(out.contains("SUMMARY:Excepción"));
        assert!(!out.contains("SUMMARY:Maestro\r"));
    }

    /// Fijar una propiedad que no estaba la agrega; sacar una que estaba la
    /// quita.
    #[test]
    fn se_agrega_lo_que_falta_y_se_saca_lo_que_sobra() {
        let raw = "BEGIN:VEVENT\r\nUID:a\r\nSUMMARY:X\r\nLOCATION:Sala 1\r\n\
            DTSTART:20260915T140000Z\r\nEND:VEVENT\r\n";
        let out = edited(
            raw,
            &EventPatch {
                description: set("Agenda del día"),
                location: Change::Clear,
                ..Default::default()
            },
        );
        assert!(out.contains("DESCRIPTION:Agenda del día"), "{out}");
        assert!(!out.contains("LOCATION"));
    }

    /// El texto se escapa como lo deshace la lectura: una coma no parte el
    /// título, y al leerlo otra vez vuelve entero.
    #[test]
    fn el_texto_editado_se_escapa_y_vuelve_entero() {
        let out = edited(
            EVENT,
            &EventPatch {
                summary: set("Reunión, con Ana; y Marta"),
                ..Default::default()
            },
        );
        assert!(
            out.contains(r"SUMMARY:Reunión\, con Ana\; y Marta"),
            "{out}"
        );
        assert_eq!(events_from(&out)[0].title, "Reunión, con Ana; y Marta");
    }

    /// Al cambiar la fecha, los parámetros nuevos mandan: la zona es parte de lo
    /// que cambió.
    #[test]
    fn cambiar_la_fecha_reemplaza_valor_y_parametros() {
        let out = edited(
            EVENT,
            &EventPatch {
                start: Change::Set(DateSpec {
                    value: "20261001T100000".into(),
                    params: vec!["TZID=Europe/Madrid".into()],
                }),
                ..Default::default()
            },
        );
        assert!(
            out.contains("DTSTART;TZID=Europe/Madrid:20261001T100000"),
            "{out}"
        );
        assert!(!out.contains("DTSTART:20260915T140000Z"));
    }

    /// Un valor largo se pliega a 75 octetos, como las líneas que no se tocan, y
    /// al leerlo vuelve entero.
    #[test]
    fn un_valor_largo_editado_se_pliega() {
        let largo = "Reunión ".repeat(40);
        let out = edited(
            EVENT,
            &EventPatch {
                summary: set(&largo),
                ..Default::default()
            },
        );
        for line in out.split("\r\n") {
            assert!(line.len() <= 75, "línea sin plegar: {line:?}");
        }
        assert_eq!(events_from(&out)[0].title, largo.trim());
    }

    /// **H1 (seguridad): un `\r\n` en el valor de una fecha no inyecta líneas.**
    /// El valor viene de afuera —de la ventana por D-Bus en el PR de la cola— y
    /// lo que se escribe se sube al servidor con la credencial de la persona. Dos
    /// bordes del mismo ataque: **incrustado** en el medio
    /// (`...Z\r\nATTENDEE:mailto:x\r\nX-:`, que partiría la línea y metería un
    /// `ATTENDEE` y una propiedad) y **al final** (`" ...Z\r\n"`, que
    /// `DateValue::parse` recortaría y daría por válido, pero la escritura usa el
    /// valor sin recortar). Los dos se rechazan —no se filtran, que fabricaría una
    /// fecha distinta—, por `apply_changes` y por `new_event`.
    #[test]
    fn una_fecha_de_evento_con_control_se_rechaza() {
        for value in [
            "20260101T000000Z\r\nATTENDEE:mailto:x\r\nX-:",
            " 20260101T000000Z\r\n",
        ] {
            let patch = EventPatch {
                start: Change::Set(DateSpec {
                    value: value.into(),
                    params: Vec::new(),
                }),
                ..Default::default()
            };
            assert_eq!(
                apply_changes(EVENT, &patch),
                Err(SerializeError::MalformedDate),
                "{value:?}"
            );
            assert_eq!(
                new_event("a", "20260101T000000Z", &patch),
                Err(SerializeError::MalformedDate),
                "{value:?}"
            );
        }
    }

    /// Y un parámetro de fecha con `\r\n` o con dos puntos tampoco: partiría la
    /// línea o se haría pasar por el valor.
    #[test]
    fn un_parametro_de_fecha_que_inyecta_se_rechaza() {
        for param in ["TZID=Europe/Madrid\r\nATTENDEE:mailto:x", "TZID=x:mailto:y"] {
            let patch = EventPatch {
                start: Change::Set(DateSpec {
                    value: "20260101T000000".into(),
                    params: vec![param.into()],
                }),
                ..Default::default()
            };
            assert_eq!(
                apply_changes(EVENT, &patch),
                Err(SerializeError::InjectableParam),
                "{param:?}"
            );
        }
    }

    /// Un `UID` o un `DTSTAMP` con caracteres de control tampoco arma un evento:
    /// son la misma clase de inyección por otra puerta.
    #[test]
    fn un_uid_o_dtstamp_con_control_se_rechaza() {
        let patch = EventPatch {
            summary: set("X"),
            ..Default::default()
        };
        assert_eq!(
            new_event("a\r\nX-:1", "20260101T000000Z", &patch),
            Err(SerializeError::ControlInField)
        );
        assert_eq!(
            new_event("a", "20260101T000000Z\r\nX-:1", &patch),
            Err(SerializeError::ControlInField)
        );
    }

    /// Una fecha bien formada —con su zona— sí pasa: la validación no es un muro
    /// para el uso normal.
    #[test]
    fn una_fecha_valida_con_zona_pasa() {
        let patch = EventPatch {
            start: Change::Set(DateSpec {
                value: "20261001T100000".into(),
                params: vec!["TZID=Europe/Madrid".into()],
            }),
            ..Default::default()
        };
        assert!(apply_changes(EVENT, &patch).is_ok());
    }

    /// Un parche vacío no toca nada —ni el `SEQUENCE`— y un crudo sin `VEVENT`
    /// vuelve igual.
    #[test]
    fn un_parche_vacio_o_sin_vevent_no_cambia_nada() {
        assert_eq!(edited(EVENT, &EventPatch::default()), EVENT);
        let no_event = "BEGIN:VCALENDAR\r\nBEGIN:VTODO\r\nUID:t\r\nEND:VTODO\r\nEND:VCALENDAR\r\n";
        assert_eq!(
            edited(
                no_event,
                &EventPatch {
                    summary: set("X"),
                    ..Default::default()
                }
            ),
            no_event
        );
    }

    /// Un evento nuevo trae lo mínimo del estándar y lo que el parche fija, y se
    /// lee como un evento.
    #[test]
    fn un_evento_nuevo_es_valido_y_se_lee() {
        let out = created(
            "nuevo-123",
            "20261001T120000Z",
            &EventPatch {
                summary: set("Almuerzo"),
                start: utc("20261001T130000Z"),
                end: utc("20261001T140000Z"),
                ..Default::default()
            },
        );
        assert!(out.starts_with("BEGIN:VCALENDAR\r\n"));
        assert!(out.contains("UID:nuevo-123"));
        assert!(out.contains("DTSTAMP:20261001T120000Z"));
        // Uno nuevo es la versión cero: no lleva `SEQUENCE`.
        assert!(!out.contains("SEQUENCE"));

        let events = events_from(&out);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].uid, "nuevo-123");
        assert_eq!(events[0].title, "Almuerzo");
        assert_eq!(events[0].start, "2026-10-01T13:00:00+00:00");
    }

    /// Lo que se escribe es un calendario de verdad: el árbol de componentes se
    /// parsea sin truncarse.
    #[test]
    fn lo_escrito_es_un_arbol_valido() {
        let out = created(
            "x",
            "20261001T120000Z",
            &EventPatch {
                summary: set("Algo"),
                ..Default::default()
            },
        );
        let document = parse_document(&out);
        assert!(!document.truncated);
        assert_eq!(document.components.len(), 1);
        assert_eq!(document.components[0].name, "VEVENT");
    }

    // ── RSVP: fijar mi PARTSTAT (ATTENDEE) ──────────────────────────────────
    //
    // Contestar una invitación cambia **sólo** el `PARTSTAT` de mi `ATTENDEE`:
    // todo lo demás del VEVENT —los otros asistentes, el organizador, el
    // `SEQUENCE`, lo desconocido— queda byte por byte. Lo que no estoy invitada
    // es un no-op seguro: no me agrego.

    /// Un evento con organizador y dos asistentes, uno soy yo (`juan@`). Mi línea
    /// trae varios parámetros y un `PARTSTAT` previo, para probar que se preserva
    /// lo demás y no se duplica.
    const INVITE: &str = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:inv-1\r\n\
        SUMMARY:Reunión\r\nDTSTART:20260915T140000Z\r\nDTEND:20260915T150000Z\r\n\
        ORGANIZER;CN=Jefa:mailto:jefa@example.com\r\n\
        ATTENDEE;CN=Juan;ROLE=REQ-PARTICIPANT;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:juan@example.com\r\n\
        ATTENDEE;CN=Ana;PARTSTAT=ACCEPTED:mailto:ana@example.com\r\n\
        SEQUENCE:2\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";

    fn rsvp(address: &str, partstat: Partstat) -> EventPatch {
        EventPatch {
            partstat: Change::Set(partstat),
            my_address: address.to_string(),
            ..Default::default()
        }
    }

    /// El `ATTENDEE` cuyo `CAL-ADDRESS` (sin `mailto:`) es ese correo, leído con el
    /// parser de verdad —que desdobla el plegado—.
    fn attendee<'a>(event: &'a Component, email: &str) -> &'a crate::ical::Property {
        event
            .all("ATTENDEE")
            .find(|p| p.value.trim_start_matches("mailto:") == email)
            .expect("está el asistente")
    }

    /// **El corazón del RSVP conservador: sólo cambia mi PARTSTAT.** Se fija mi
    /// respuesta y: mi `ATTENDEE` queda en `ACCEPTED` conservando `CN`, `ROLE`,
    /// `RSVP` y el `CAL-ADDRESS`; el otro asistente y el organizador salen byte por
    /// byte; y el `SEQUENCE` **no** sube (una respuesta conserva la revisión).
    #[test]
    fn rsvp_fija_mi_partstat_y_no_toca_lo_demas() {
        let out = edited(INVITE, &rsvp("juan@example.com", Partstat::Accepted));

        let event = &parse_document(&out).components[0];
        let me = attendee(event, "juan@example.com");
        assert_eq!(me.param("PARTSTAT"), Some("ACCEPTED"));
        // Lo demás de mi línea, intacto.
        assert_eq!(me.param("CN"), Some("Juan"));
        assert_eq!(me.param("ROLE"), Some("REQ-PARTICIPANT"));
        assert_eq!(me.param("RSVP"), Some("TRUE"));
        // No se duplicó el PARTSTAT.
        assert_eq!(
            me.params
                .iter()
                .filter(|p| p.to_ascii_uppercase().starts_with("PARTSTAT="))
                .count(),
            1
        );

        // El otro asistente y el organizador, byte por byte (líneas cortas, no
        // plegadas: aparecen tal cual en la salida).
        assert!(
            out.contains("ATTENDEE;CN=Ana;PARTSTAT=ACCEPTED:mailto:ana@example.com"),
            "{out}"
        );
        assert!(out.contains("ORGANIZER;CN=Jefa:mailto:jefa@example.com"));
        // Contestar no sube el SEQUENCE.
        assert!(out.contains("SEQUENCE:2"));
        assert!(!out.contains("SEQUENCE:3"));
    }

    /// Un `ATTENDEE` sin `PARTSTAT` previo lo **agrega** (no es duplicar), sin
    /// tocar sus otros parámetros.
    #[test]
    fn rsvp_agrega_partstat_si_no_habia() {
        let raw = "BEGIN:VEVENT\r\nUID:a\r\nSUMMARY:X\r\nDTSTART:20260915T140000Z\r\n\
            ATTENDEE;CN=Juan:mailto:juan@example.com\r\nEND:VEVENT\r\n";
        let out = edited(raw, &rsvp("juan@example.com", Partstat::Tentative));
        let event = &parse_document(&out).components[0];
        let me = attendee(event, "juan@example.com");
        assert_eq!(me.param("PARTSTAT"), Some("TENTATIVE"));
        assert_eq!(me.param("CN"), Some("Juan"));
    }

    /// **No-op seguro si no estoy invitada:** mi dirección no está entre los
    /// asistentes, así que el crudo vuelve byte por byte —no me agrego, no subo el
    /// SEQUENCE, no invento una línea—.
    #[test]
    fn rsvp_no_op_si_no_estoy_invitada() {
        let out = edited(INVITE, &rsvp("nadie@example.com", Partstat::Declined));
        assert_eq!(out, INVITE);
        assert_eq!(out.matches("ATTENDEE").count(), 2);
    }

    /// Una dirección propia vacía —no se pudo resolver— tampoco toca a nadie: no
    /// coincide con ningún asistente, es otro no-op.
    #[test]
    fn rsvp_con_direccion_vacia_es_no_op() {
        let out = edited(INVITE, &rsvp("", Partstat::Accepted));
        assert_eq!(out, INVITE);
    }

    /// El dominio no distingue mayúsculas, la parte local **sí**: `JUAN@` no es
    /// `juan@`, así que no se toca esa línea (otro no-op); el mismo correo con el
    /// dominio en otra caja **sí** es mío.
    #[test]
    fn rsvp_coincidencia_de_direccion() {
        // Parte local distinta por mayúsculas: no soy yo.
        let otra_caja_local = edited(INVITE, &rsvp("JUAN@example.com", Partstat::Declined));
        assert_eq!(otra_caja_local, INVITE);

        // Dominio en otra caja: sí soy yo.
        let out = edited(INVITE, &rsvp("juan@EXAMPLE.COM", Partstat::Declined));
        let event = &parse_document(&out).components[0];
        assert_eq!(
            attendee(event, "juan@example.com").param("PARTSTAT"),
            Some("DECLINED")
        );
    }

    /// El `SEQUENCE` lo sube lo que el organizador posee, no mi respuesta: un RSVP
    /// solo lo deja; un RSVP junto con un cambio del evento sí lo sube, y mi
    /// respuesta se fija igual.
    #[test]
    fn rsvp_no_sube_el_sequence_pero_una_edicion_si() {
        let solo = edited(INVITE, &rsvp("juan@example.com", Partstat::Accepted));
        assert!(solo.contains("SEQUENCE:2") && !solo.contains("SEQUENCE:3"));

        let mut junto = rsvp("juan@example.com", Partstat::Accepted);
        junto.summary = set("Otro título");
        let out = edited(INVITE, &junto);
        assert!(out.contains("SEQUENCE:3"), "{out}");
        let event = &parse_document(&out).components[0];
        assert_eq!(
            attendee(event, "juan@example.com").param("PARTSTAT"),
            Some("ACCEPTED")
        );
    }

    /// Un `Leave`/`Clear` de partstat no contesta nada, aunque mi dirección esté.
    #[test]
    fn partstat_sin_set_no_toca_a_nadie() {
        for change in [Change::Leave, Change::Clear] {
            let patch = EventPatch {
                partstat: change,
                my_address: "juan@example.com".into(),
                summary: set("Otro"),
                ..Default::default()
            };
            let out = edited(INVITE, &patch);
            assert!(out.contains("PARTSTAT=NEEDS-ACTION"), "{out}");
        }
    }

    /// Si mi dirección aparece dos veces, se contesta sólo la primera línea.
    #[test]
    fn rsvp_con_mi_direccion_repetida_fija_solo_la_primera() {
        let raw = "BEGIN:VEVENT\r\nUID:a\r\nSUMMARY:X\r\nDTSTART:20260915T140000Z\r\n\
            ATTENDEE;CN=Uno:mailto:juan@example.com\r\n\
            ATTENDEE;CN=Dos:mailto:juan@example.com\r\nEND:VEVENT\r\n";
        let out = edited(raw, &rsvp("juan@example.com", Partstat::Declined));
        assert_eq!(out.matches("PARTSTAT=DECLINED").count(), 1, "{out}");
        assert!(out.contains("ATTENDEE;CN=Dos:mailto:juan@example.com"));
    }

    /// Un evento sin ningún `ATTENDEE` y un RSVP: no hay a quién contestar, no se
    /// agrega nada y el SEQUENCE no se mueve.
    #[test]
    fn rsvp_sin_asistentes_no_agrega_nada() {
        let raw = "BEGIN:VEVENT\r\nUID:a\r\nSUMMARY:X\r\nDTSTART:20260915T140000Z\r\n\
            SEQUENCE:5\r\nEND:VEVENT\r\n";
        let out = edited(raw, &rsvp("juan@example.com", Partstat::Accepted));
        assert_eq!(out, raw);
    }

    /// El `PARTSTAT` sale de un dominio cerrado: sólo las tres respuestas, sin
    /// distinguir mayúsculas, y vuelven a su texto fijo. Cualquier otra cosa —un
    /// estado que no es una respuesta (`NEEDS-ACTION`), o un texto con una
    /// inyección— no se interpreta, así que no hay forma de que llegue al
    /// parámetro.
    #[test]
    fn el_partstat_sale_de_un_dominio_cerrado() {
        assert_eq!(Partstat::parse("accepted"), Some(Partstat::Accepted));
        assert_eq!(Partstat::parse("DECLINED"), Some(Partstat::Declined));
        assert_eq!(Partstat::parse(" tentative "), Some(Partstat::Tentative));
        assert_eq!(Partstat::Accepted.as_ical(), "ACCEPTED");
        assert_eq!(Partstat::Declined.as_ical(), "DECLINED");
        assert_eq!(Partstat::Tentative.as_ical(), "TENTATIVE");
        // No son una respuesta que la persona elija, o traen una inyección.
        assert_eq!(Partstat::parse("NEEDS-ACTION"), None);
        assert_eq!(Partstat::parse("DELEGATED"), None);
        assert_eq!(Partstat::parse("ACCEPTED\r\nX-:1"), None);
        assert_eq!(Partstat::parse("cualquier cosa"), None);
    }

    /// Lo escrito tras un RSVP es un árbol válido: se parsea sin truncarse, con un
    /// solo VEVENT.
    #[test]
    fn rsvp_deja_un_arbol_valido() {
        let out = edited(INVITE, &rsvp("juan@example.com", Partstat::Accepted));
        let document = parse_document(&out);
        assert!(!document.truncated);
        assert_eq!(document.components.len(), 1);
        assert_eq!(document.components[0].name, "VEVENT");
    }

    // ── CATEGORIES (escritura conservadora) ─────────────────────────────────

    fn names(list: &[&str]) -> Change<Vec<String>> {
        Change::Set(list.iter().map(|s| s.to_string()).collect())
    }

    fn categories_patch(categories: Change<Vec<String>>) -> EventPatch {
        EventPatch {
            categories,
            ..Default::default()
        }
    }

    /// Las líneas lógicas de un crudo, sin las `CATEGORIES` ni el `SEQUENCE`: lo
    /// que un parche de categorías no tiene que tocar.
    fn lines_without_categories(raw: &str) -> Vec<String> {
        raw.split("\r\n")
            .filter(|l| !l.starts_with("CATEGORIES") && !l.starts_with("SEQUENCE"))
            .map(str::to_string)
            .collect()
    }

    fn category_lines(raw: &str) -> Vec<String> {
        raw.split("\r\n")
            .filter(|l| l.starts_with("CATEGORIES"))
            .map(str::to_string)
            .collect()
    }

    const WITH_CATEGORIES: &str = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:abc\r\n\
        SUMMARY:Reunión\r\nCATEGORIES:Viejo\r\nDTSTART:20260915T140000Z\r\n\
        CATEGORIES:Otro,Mas\r\nX-FOO;A=b:bar\r\nSEQUENCE:3\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";

    #[test]
    fn set_de_categorias_reescribe_una_sola_linea_y_deja_el_resto_intacto() {
        let out = edited(
            WITH_CATEGORIES,
            &categories_patch(names(&["Trabajo", "Casa"])),
        );
        assert_eq!(
            category_lines(&out),
            vec!["CATEGORIES:Trabajo,Casa"],
            "{out}"
        );
        assert_eq!(
            lines_without_categories(&out),
            lines_without_categories(WITH_CATEGORIES)
        );
    }

    #[test]
    fn un_parche_de_categorias_no_toca_summary_ni_fechas() {
        let raw = "BEGIN:VEVENT\r\nUID:a\r\nSUMMARY:X\r\nDTSTART:20260915T140000Z\r\n\
            DTEND:20260915T150000Z\r\nEND:VEVENT\r\n";
        let out = edited(raw, &categories_patch(names(&["A"])));
        assert_eq!(
            lines_without_categories(&out),
            lines_without_categories(raw)
        );
        assert_eq!(category_lines(&out), vec!["CATEGORIES:A"]);
    }

    #[test]
    fn varias_lineas_categories_se_colapsan_en_una_al_hacer_set() {
        let out = edited(WITH_CATEGORIES, &categories_patch(names(&["Uno", "Dos"])));
        assert_eq!(category_lines(&out).len(), 1, "{out}");
        assert!(!out.contains("Viejo") && !out.contains("Otro"), "{out}");
    }

    #[test]
    fn una_coma_dentro_del_nombre_sale_escapada_y_el_separador_no() {
        let out = edited(EVENT, &categories_patch(names(&["a,b"])));
        assert_eq!(category_lines(&out), vec![r"CATEGORIES:a\,b"], "{out}");
        let out = edited(EVENT, &categories_patch(names(&["x", "a,b"])));
        assert_eq!(category_lines(&out), vec![r"CATEGORIES:x,a\,b"], "{out}");
    }

    #[test]
    fn clear_saca_todas_las_lineas_categories() {
        let out = edited(WITH_CATEGORIES, &categories_patch(Change::Clear));
        assert!(category_lines(&out).is_empty(), "{out}");
        assert_eq!(
            lines_without_categories(&out),
            lines_without_categories(WITH_CATEGORIES)
        );
    }

    #[test]
    fn leave_deja_las_categorias_byte_por_byte() {
        let patch = EventPatch {
            summary: set("Otro"),
            ..Default::default()
        };
        let out = edited(WITH_CATEGORIES, &patch);
        assert_eq!(
            category_lines(&out),
            vec!["CATEGORIES:Viejo", "CATEGORIES:Otro,Mas"]
        );
    }

    #[test]
    fn una_lista_vacia_o_en_blanco_no_deja_una_categories_vacia() {
        for patch in [names(&[]), names(&["", "  "])] {
            let out = edited(WITH_CATEGORIES, &categories_patch(patch.clone()));
            assert!(category_lines(&out).is_empty(), "{out}");
            // Tampoco se agrega a un evento que no tenía.
            let out = edited(EVENT, &categories_patch(patch));
            assert!(category_lines(&out).is_empty(), "{out}");
        }
    }

    #[test]
    fn un_evento_nuevo_con_categorias_lleva_la_linea() {
        let out = created(
            "u1",
            "20260915T000000Z",
            &categories_patch(names(&["Trabajo", "Casa"])),
        );
        assert_eq!(
            category_lines(&out),
            vec!["CATEGORIES:Trabajo,Casa"],
            "{out}"
        );
        let sin = created("u1", "20260915T000000Z", &EventPatch::default());
        assert!(category_lines(&sin).is_empty());
    }

    /// Cambiar categorías cambia la versión del evento: sube el SEQUENCE (3 → 4,
    /// o lo pone en 1). Contestar una invitación no.
    #[test]
    fn cambiar_categorias_sube_el_sequence_y_contestar_no() {
        let out = edited(EVENT, &categories_patch(names(&["A"])));
        assert!(
            out.contains("SEQUENCE:4") && !out.contains("SEQUENCE:3"),
            "{out}"
        );

        let raw = "BEGIN:VEVENT\r\nUID:a\r\nSUMMARY:X\r\nEND:VEVENT\r\n";
        let out = edited(raw, &categories_patch(Change::Clear));
        assert!(out.contains("SEQUENCE:1"), "{out}");

        let solo = edited(INVITE, &rsvp("juan@example.com", Partstat::Accepted));
        assert!(
            solo.contains("SEQUENCE:2") && !solo.contains("SEQUENCE:3"),
            "{solo}"
        );
    }

    // ── Tareas (VTODO) ──────────────────────────────────────────────────────
    //
    // El mismo recorrido conservador, con las propiedades de una tarea. Lo que
    // se comprueba del lado del evento —preservar lo ajeno, subir el `SEQUENCE`,
    // rechazar la inyección— vale igual acá, porque es la misma pieza; estas
    // pruebas ejercen lo propio de la tarea: `due`, `status`, `percent` y
    // `priority`, y que sus dominios se respetan.

    /// Edita una tarea y desenvuelve.
    fn task_edited(raw: &str, patch: &TaskPatch) -> String {
        apply_todo_changes(raw, patch).unwrap()
    }

    /// Crea una tarea y desenvuelve.
    fn task_created(uid: &str, dtstamp: &str, patch: &TaskPatch) -> String {
        new_todo(uid, dtstamp, patch).unwrap()
    }

    const TASK: &str = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VTODO\r\nUID:t1\r\n\
        SUMMARY:Comprar pan\r\nDUE:20261001T100000Z\r\nSTATUS:NEEDS-ACTION\r\n\
        PERCENT-COMPLETE:0\r\nPRIORITY:5\r\nSEQUENCE:2\r\nEND:VTODO\r\nEND:VCALENDAR\r\n";

    /// **Lo conservador también en la tarea: lo que no se toca sale igual.** Se
    /// edita sólo el `SUMMARY` y el resto —`UID`, el vencimiento, la versión—
    /// vuelve a leerse idéntico.
    #[test]
    fn editar_una_tarea_deja_el_resto_intacto() {
        let out = task_edited(
            TASK,
            &TaskPatch {
                summary: set("Comprar pan y leche"),
                ..Default::default()
            },
        );
        let after = todo_of(&out);
        assert_eq!(after.text("SUMMARY", 256).unwrap(), "Comprar pan y leche");
        // Todo lo demás, igual que antes de editar.
        assert_eq!(after.value("UID"), Some("t1"));
        assert_eq!(after.value("DUE"), Some("20261001T100000Z"));
        assert!(out.contains("VERSION:2.0"));
    }

    /// Editar una tarea sube el `SEQUENCE`: 2 → 3, por la misma pieza común que
    /// el evento.
    #[test]
    fn editar_una_tarea_sube_el_sequence() {
        let out = task_edited(
            TASK,
            &TaskPatch {
                status: Change::Set(TodoStatus::InProcess),
                ..Default::default()
            },
        );
        assert!(out.contains("SEQUENCE:3"), "{out}");
        assert!(!out.contains("SEQUENCE:2"));
    }

    /// Fijar el estado, el porcentaje y la prioridad de una tarea los reescribe
    /// en el lugar; sacar uno con `Clear` lo quita.
    #[test]
    fn cambiar_estado_porcentaje_y_prioridad() {
        let out = task_edited(
            TASK,
            &TaskPatch {
                status: Change::Set(TodoStatus::Completed),
                percent_complete: Change::Set(100),
                priority: Change::Clear,
                ..Default::default()
            },
        );
        assert!(out.contains("STATUS:COMPLETED"), "{out}");
        assert!(out.contains("PERCENT-COMPLETE:100"));
        assert!(!out.contains("PRIORITY"));
    }

    /// Fijar lo que no estaba lo agrega al cerrar la tarea, en el orden fijo.
    #[test]
    fn se_agrega_lo_que_falta_en_una_tarea() {
        let raw = "BEGIN:VTODO\r\nUID:t\r\nSUMMARY:Algo\r\nEND:VTODO\r\n";
        let out = task_edited(
            raw,
            &TaskPatch {
                due: Change::Set(DateSpec {
                    value: "20261115T090000Z".into(),
                    params: Vec::new(),
                }),
                status: Change::Set(TodoStatus::InProcess),
                priority: Change::Set(1),
                ..Default::default()
            },
        );
        assert!(out.contains("DUE:20261115T090000Z"), "{out}");
        assert!(out.contains("STATUS:IN-PROCESS"));
        assert!(out.contains("PRIORITY:1"));
        assert!(out.contains("SEQUENCE:1"));
    }

    /// **Lo desconocido de una tarea no se pierde**, igual que en un evento: una
    /// `X-` y un `VALARM` entero salen tal como entraron.
    #[test]
    fn lo_desconocido_de_una_tarea_se_conserva() {
        let raw = "BEGIN:VTODO\r\nUID:t\r\nSUMMARY:Vieja\r\n\
            X-APPLE-SORT-ORDER:12\r\nSTATUS:NEEDS-ACTION\r\n\
            BEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT1H\r\nEND:VALARM\r\n\
            END:VTODO\r\n";
        let out = task_edited(
            raw,
            &TaskPatch {
                summary: set("Nueva"),
                ..Default::default()
            },
        );
        assert!(out.contains("X-APPLE-SORT-ORDER:12"), "{out}");
        assert!(out.contains("BEGIN:VALARM"));
        assert!(out.contains("TRIGGER:-PT1H"));
        assert!(out.contains("SUMMARY:Nueva"));
    }

    /// El texto de una tarea se escapa como lo deshace la lectura, y vuelve
    /// entero.
    #[test]
    fn el_texto_de_una_tarea_se_escapa() {
        let out = task_edited(
            TASK,
            &TaskPatch {
                description: set("Harina, sal; y agua"),
                ..Default::default()
            },
        );
        assert!(out.contains(r"DESCRIPTION:Harina\, sal\; y agua"), "{out}");
        assert_eq!(
            todo_of(&out).text("DESCRIPTION", 256).unwrap(),
            "Harina, sal; y agua"
        );
    }

    /// Una tarea nueva trae lo mínimo del estándar y lo que el parche fija, y se
    /// lee como una tarea.
    #[test]
    fn una_tarea_nueva_es_valida_y_se_lee() {
        let out = task_created(
            "tarea-9",
            "20261001T120000Z",
            &TaskPatch {
                summary: set("Pagar la luz"),
                due: Change::Set(DateSpec {
                    value: "20261010T235900Z".into(),
                    params: Vec::new(),
                }),
                status: Change::Set(TodoStatus::NeedsAction),
                priority: Change::Set(3),
                ..Default::default()
            },
        );
        assert!(out.starts_with("BEGIN:VCALENDAR\r\n"));
        assert!(out.contains("BEGIN:VTODO"));
        assert!(out.contains("UID:tarea-9"));
        assert!(out.contains("DTSTAMP:20261001T120000Z"));
        assert!(out.contains("STATUS:NEEDS-ACTION"));
        assert!(out.contains("PRIORITY:3"));
        assert!(!out.contains("SEQUENCE"));

        let document = parse_document(&out);
        assert!(!document.truncated);
        assert_eq!(document.components.len(), 1);
        assert_eq!(document.components[0].name, "VTODO");
        let todo = &document.components[0];
        assert_eq!(todo.value("UID"), Some("tarea-9"));
        assert_eq!(todo.text("SUMMARY", 256).unwrap(), "Pagar la luz");
    }

    /// **H1 en la tarea: un `\r\n` en el `due` no inyecta líneas.** Los mismos dos
    /// bordes que en el evento —incrustado en el medio y al final—, por la misma
    /// pieza de validación, rechazados por `apply_todo_changes` y por `new_todo`.
    #[test]
    fn un_due_con_control_se_rechaza() {
        for value in [
            "20260101T000000Z\r\nATTENDEE:mailto:x\r\nX-:",
            "20261001T100000Z\r\n",
        ] {
            let patch = TaskPatch {
                due: Change::Set(DateSpec {
                    value: value.into(),
                    params: Vec::new(),
                }),
                ..Default::default()
            };
            assert_eq!(
                apply_todo_changes(TASK, &patch),
                Err(SerializeError::MalformedDate),
                "{value:?}"
            );
            assert_eq!(
                new_todo("t", "20260101T000000Z", &patch),
                Err(SerializeError::MalformedDate),
                "{value:?}"
            );
        }
    }

    /// **El dominio del porcentaje y de la prioridad se respeta:** fuera de
    /// rango se rechaza, no se recorta ni se escribe un número cualquiera a la
    /// línea.
    #[test]
    fn el_porcentaje_y_la_prioridad_fuera_de_rango_se_rechazan() {
        let percent = TaskPatch {
            percent_complete: Change::Set(101),
            ..Default::default()
        };
        assert_eq!(
            apply_todo_changes(TASK, &percent),
            Err(SerializeError::PercentOutOfRange)
        );
        assert_eq!(
            new_todo("t", "20260101T000000Z", &percent),
            Err(SerializeError::PercentOutOfRange)
        );

        let priority = TaskPatch {
            priority: Change::Set(10),
            ..Default::default()
        };
        assert_eq!(
            apply_todo_changes(TASK, &priority),
            Err(SerializeError::PriorityOutOfRange)
        );
    }

    /// Los bordes del rango —100 y 9— sí pasan: la validación no es un muro para
    /// el uso normal.
    #[test]
    fn los_bordes_del_rango_pasan() {
        let patch = TaskPatch {
            percent_complete: Change::Set(100),
            priority: Change::Set(9),
            ..Default::default()
        };
        assert!(apply_todo_changes(TASK, &patch).is_ok());
    }

    /// El `STATUS` se arma de un dominio cerrado: cualquier texto que no sea uno
    /// de los cuatro no se interpreta como estado, y los cuatro vuelven a su
    /// texto fijo.
    #[test]
    fn el_status_sale_de_un_dominio_cerrado() {
        assert_eq!(TodoStatus::parse("completed"), Some(TodoStatus::Completed));
        assert_eq!(
            TodoStatus::parse("NEEDS-ACTION"),
            Some(TodoStatus::NeedsAction)
        );
        assert_eq!(TodoStatus::parse("IN-PROCESS"), Some(TodoStatus::InProcess));
        assert_eq!(TodoStatus::parse("CANCELLED"), Some(TodoStatus::Cancelled));
        // Un texto con una inyección no es un estado: no hay forma de que llegue
        // a la línea.
        assert_eq!(TodoStatus::parse("DONE\r\nX-:1"), None);
        assert_eq!(TodoStatus::parse("cualquier cosa"), None);
    }

    /// Un parche de tarea vacío no toca nada, y un crudo sin `VTODO` —sólo con
    /// un `VEVENT`— vuelve igual: `apply_todo_changes` no edita un evento.
    #[test]
    fn un_parche_de_tarea_vacio_o_sin_vtodo_no_cambia_nada() {
        assert_eq!(task_edited(TASK, &TaskPatch::default()), TASK);
        assert_eq!(
            apply_todo_changes(
                EVENT,
                &TaskPatch {
                    summary: set("X"),
                    ..Default::default()
                }
            )
            .unwrap(),
            EVENT
        );
    }
}
