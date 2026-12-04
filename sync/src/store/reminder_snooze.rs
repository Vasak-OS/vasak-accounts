//! Los recordatorios del calendario pospuestos (tabla de la migración V17).
//!
//! Sólo estado del almacén cifrado, **sin red**: el botón «Posponer» del cartel
//! de un recordatorio (`main.rs`/`reminders.rs`) anota acá una nueva hora de
//! disparo para esa ocurrencia-alarma, y el planificador de `reminders.rs` la
//! lee a su hora —junto con las alarmas de verdad— por
//! [`super::calendar_read::due_reminders`] / `next_reminder_at`.
//!
//! La escritura pasa por el [`Store`] (la única conexión de escritura, con la
//! cerradura del administrador, como el resto de las mutaciones). La lectura, en
//! cambio, la hace el planificador por el grupo de lectura, dentro de las
//! consultas de `calendar_read` que hacen `UNION` con esta tabla, así que no
//! necesita método de lectura acá.
//!
//! **Una fila por recordatorio** (`PRIMARY KEY (object_id, recurrence_id,
//! position)`): volver a posponer el mismo recordatorio **actualiza** su hora
//! (upsert), no duplica ni falla. Al revés que las colas del correo, la fila
//! **no se borra** al avisar: igual que `alarms`, el planificador no la borra y
//! se protege de repetir con el borde `since`.

use rusqlite::Connection;

use super::{classify, Store, StoreError};

/// Pospone (o repone) un recordatorio hasta `fires_at` (segundos epoch UTC).
/// Upsert por la terna que identifica la alarma: reponer actualiza la hora y el
/// `created_at`, no duplica.
pub fn upsert(
    connection: &Connection,
    object_id: i64,
    recurrence_id: i64,
    position: i64,
    fires_at: i64,
    created_at: i64,
) -> Result<(), StoreError> {
    connection
        .execute(
            "INSERT INTO reminder_snoozes
                 (object_id, recurrence_id, position, fires_at, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT (object_id, recurrence_id, position) DO UPDATE SET
                     fires_at = excluded.fires_at,
                     created_at = excluded.created_at",
            rusqlite::params![object_id, recurrence_id, position, fires_at, created_at],
        )
        .map_err(classify)?;
    Ok(())
}

impl Store {
    /// Pospone (o repone) un recordatorio. Delega en [`upsert`].
    pub fn snooze_reminder(
        &self,
        object_id: i64,
        recurrence_id: i64,
        position: i64,
        fires_at: i64,
        created_at: i64,
    ) -> Result<(), StoreError> {
        upsert(
            &self.connection,
            object_id,
            recurrence_id,
            position,
            fires_at,
            created_at,
        )
    }
}
