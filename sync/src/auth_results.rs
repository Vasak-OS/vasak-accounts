//! Leer la autenticación del remitente (SPF/DKIM/DMARC) que **el servidor de la
//! persona** estampó en el correo, de la cabecera `Authentication-Results`
//! (RFC 8601). vasak-mail#96.
//!
//! ── Por qué sólo la de arriba ───────────────────────────────────────────────
//!
//! El dato no lo pone quien manda el correo: lo pone el servidor de entrada de la
//! persona, al recibirlo, **arriba de todo** lo que venía. Quien escribe un
//! correo controla el cuerpo y las cabeceras que él mismo pone, así que puede
//! meter una `Authentication-Results: …; dkim=pass` falsa — pero queda **debajo**
//! de la que agrega el servidor, porque el servidor antepone la suya. Por eso se
//! lee **una sola**, la primera en orden ([`crate::message::Headers::get`], que
//! ya se queda con la primera por esta misma razón). Cualquier `Authentication-
//! Results` más abajo pudo haberla puesto el remitente y no se mira.
//!
//! El riesgo que queda: si el servidor de la persona **no** agrega esta cabecera,
//! la primera que haya es la que puso el remitente, y podría mentir. No hay forma
//! de distinguirlo sin saber el `authserv-id` de confianza de la cuenta. Por eso
//! la ventana enmarca el dato como «lo que informó tu servidor», nunca como una
//! verdad absoluta, y un `pass` no sube la confianza por nuestra cuenta: lo que
//! aporta valor es el **aviso** cuando la autenticación falla o falta
//! (decisión #2: lo que no se puede afirmar se ve «no disponible», nunca una
//! mentira).
//!
//! ── Qué se guarda ───────────────────────────────────────────────────────────
//!
//! Tres resultados —SPF, DKIM, DMARC— como un código chico por columna (migración
//! V20), espejo de cómo se guardan S/MIME (V10/V11) y PGP (V15). `None` en una
//! columna quiere decir que ese método no estaba en la cabecera de confianza; las
//! tres en `None` quieren decir que no había cabecera de confianza que leer, y la
//! ventana entonces no muestra nada.

use serde::Serialize;

/// El resultado de un método de autenticación, tal como lo ve quien lee el
/// correo. Los nombres son los de RFC 8601 §2.7.
///
/// Va como texto a la ventana (igual que el estado de firma de PGP): un valor que
/// el estándar agregue mañana no rompe nada —cae en [`AuthResult::Other`]— y la
/// ventana lo lee como «no concluyente».
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthResult {
    /// La autenticación pasó.
    Pass,
    /// La autenticación falló: el correo **no** está autenticado por este método.
    Fail,
    /// SPF «softfail»: el dominio dice que probablemente no, pero no lo rechaza.
    Softfail,
    /// Sin opinión: el dominio publica una política pero no decide (SPF `?all`).
    Neutral,
    /// No hay con qué decidir: el dominio no publica política para este método
    /// (p. ej. sin registro DMARC). **No es una falla**: es ausencia de dato.
    None,
    /// Un error temporal al evaluar (DNS caído). No concluyente.
    Temperror,
    /// Un error permanente al evaluar (registro mal formado). No concluyente.
    Permerror,
    /// Un resultado que el estándar define y acá no se distingue en particular.
    Other,
}

impl AuthResult {
    /// El código con el que se guarda en la base. Lo fija la migración V20 y
    /// **no se reordena**: una base vieja quedaría mal leída.
    pub fn code(self) -> i64 {
        match self {
            AuthResult::Pass => 0,
            AuthResult::Fail => 1,
            AuthResult::Softfail => 2,
            AuthResult::Neutral => 3,
            AuthResult::None => 4,
            AuthResult::Temperror => 5,
            AuthResult::Permerror => 6,
            AuthResult::Other => 7,
        }
    }

    /// Reconstruye el resultado desde el código guardado. Un código que no
    /// conocemos cae en [`AuthResult::Other`]: una fila rara no rompe la lectura.
    pub fn from_code(code: i64) -> Self {
        match code {
            0 => AuthResult::Pass,
            1 => AuthResult::Fail,
            2 => AuthResult::Softfail,
            3 => AuthResult::Neutral,
            4 => AuthResult::None,
            5 => AuthResult::Temperror,
            6 => AuthResult::Permerror,
            _ => AuthResult::Other,
        }
    }

    /// El resultado tal como lo nombra RFC 8601. Desconocido → [`AuthResult::Other`].
    fn parse(keyword: &str) -> Self {
        match keyword.to_ascii_lowercase().as_str() {
            "pass" => AuthResult::Pass,
            "fail" => AuthResult::Fail,
            "softfail" => AuthResult::Softfail,
            "neutral" => AuthResult::Neutral,
            "none" => AuthResult::None,
            "temperror" => AuthResult::Temperror,
            "permerror" => AuthResult::Permerror,
            _ => AuthResult::Other,
        }
    }

    /// Cuál de dos resultados del **mismo** método se queda cuando la cabecera
    /// trae el método repetido (p. ej. varias firmas DKIM): manda un `pass`, si
    /// no un `fail`, si no el primero que se vio. Una firma que pasa alcanza para
    /// decir que el método pasó; que todas fallen es lo que importa avisar.
    fn fold(self, otro: AuthResult) -> AuthResult {
        match (self, otro) {
            (AuthResult::Pass, _) | (_, AuthResult::Pass) => AuthResult::Pass,
            (AuthResult::Fail, _) | (_, AuthResult::Fail) => AuthResult::Fail,
            // Ninguno pasó ni falló: se conserva el primero (`self`).
            _ => self,
        }
    }
}

/// La autenticación del remitente de un mensaje, como la ve la ventana. `None`
/// en un campo: ese método no estaba en la cabecera de confianza.
///
/// Que exista este valor (y no `None` entero) ya quiere decir que había una
/// cabecera `Authentication-Results` de confianza con al menos un método
/// reconocido.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Default)]
pub struct AuthResults {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spf: Option<AuthResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dkim: Option<AuthResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dmarc: Option<AuthResult>,
}

impl AuthResults {
    /// Si no hay ningún método: no hay nada que mostrar.
    pub fn is_empty(&self) -> bool {
        self.spf.is_none() && self.dkim.is_none() && self.dmarc.is_none()
    }
}

/// Lee la autenticación del remitente del valor de **una** cabecera
/// `Authentication-Results` (la de confianza; ver el módulo). Devuelve `None` si
/// no trae ninguno de los tres métodos que mostramos.
///
/// Tolerante a propósito: una cabecera mal formada no debe tumbar la apertura del
/// mensaje. Lo que no se entiende se ignora; lo que se entiende se queda.
pub fn parse(value: &str) -> Option<AuthResults> {
    let sin_comentarios = strip_comments(value);

    let mut results = AuthResults::default();

    // La cabecera es `authserv-id ; metodo=resultado props ; metodo=resultado …`.
    // El primer segmento es el `authserv-id` (y una versión opcional): no es un
    // método, se saltea. Cada segmento siguiente es un método con sus propiedades.
    for segmento in sin_comentarios.split(';').skip(1) {
        let Some((metodo, resultado)) = parse_method(segmento) else {
            continue;
        };
        // El método puede traer `/version`: se corta.
        let metodo = metodo.split('/').next().unwrap_or(metodo).trim();
        let slot = match metodo.to_ascii_lowercase().as_str() {
            "spf" => &mut results.spf,
            "dkim" => &mut results.dkim,
            "dmarc" => &mut results.dmarc,
            // auth, iprev, arc, … no se muestran.
            _ => continue,
        };
        *slot = Some(match *slot {
            Some(previo) => previo.fold(resultado),
            None => resultado,
        });
    }

    if results.is_empty() {
        None
    } else {
        Some(results)
    }
}

/// Saca de un segmento el `metodo` y su `resultado`. El segmento es
/// `metodo = resultado [props…]`: el resultado es la primera palabra después del
/// `=`, y las propiedades (`ptype.prop=valor`) que siguen no se miran.
fn parse_method(segmento: &str) -> Option<(&str, AuthResult)> {
    let (metodo, resto) = segmento.split_once('=')?;
    let metodo = metodo.trim();
    if metodo.is_empty() {
        return None;
    }
    // El resultado es la primera palabra; lo que sigue son propiedades.
    let resultado = resto.split_whitespace().next()?;
    Some((metodo, AuthResult::parse(resultado)))
}

/// Reemplaza por un espacio los comentarios `(...)` de la cabecera, que pueden
/// anidarse y aparecer casi en cualquier lado (RFC 5322 CFWS). Sin esto, un
/// comentario como `spf=pass (sitio: el dominio de bob@x designa…)` metería sus
/// paréntesis, `;` y `=` en el tokenizado.
///
/// Un comentario no cuenta adentro de una cadena entre comillas (`"..."`), donde
/// `(` y `)` son literales; y `\` escapa al carácter siguiente. Se respeta.
fn strip_comments(value: &str) -> String {
    let mut salida = String::with_capacity(value.len());
    let mut profundidad: u32 = 0;
    let mut en_comillas = false;
    let mut escapar = false;

    for c in value.chars() {
        if escapar {
            // El carácter escapado se conserva sólo si estamos en texto visible.
            if profundidad == 0 {
                salida.push(c);
            }
            escapar = false;
            continue;
        }
        match c {
            '\\' if en_comillas || profundidad > 0 => escapar = true,
            '"' if profundidad == 0 => {
                en_comillas = !en_comillas;
                salida.push(c);
            }
            '(' if !en_comillas => profundidad += 1,
            ')' if !en_comillas && profundidad > 0 => {
                profundidad -= 1;
                // El comentario entero se vuelve un espacio: separa tokens que
                // quedaban pegados sin él.
                salida.push(' ');
            }
            _ if profundidad > 0 => {}
            _ => salida.push(c),
        }
    }

    salida
}
