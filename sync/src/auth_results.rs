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
//! la primera que haya es la que puso el remitente, y podría mentir. Para
//! distinguir una de otra hace falta el `authserv-id` —quién dice haber hecho la
//! autenticación— y compararlo contra el `authserv-id` **de confianza** de la
//! cuenta (el que estampa su servidor de entrada). Por eso ahora el authserv-id
//! observado **se preserva** (`vasak-mail#101`): este módulo no decide nada con
//! él —no conoce la configuración de la cuenta—, sólo lo conserva para que aguas
//! abajo (vasak-mail) lo compare contra el de confianza y recién entonces se
//! anime a afirmar «autenticado». Mientras tanto la ventana enmarca el dato como
//! «lo que informó tu servidor», nunca como una verdad absoluta, y un `pass` no
//! sube la confianza por nuestra cuenta: lo que aporta valor es el **aviso**
//! cuando la autenticación falla o falta (decisión #2: lo que no se puede afirmar
//! se ve «no disponible», nunca una mentira).
//!
//! ── Qué se guarda ───────────────────────────────────────────────────────────
//!
//! Tres resultados —SPF, DKIM, DMARC— como un código chico por columna (migración
//! V20), espejo de cómo se guardan S/MIME (V10/V11) y PGP (V15), más el
//! `authserv-id` observado como texto (migración V21). `None` en una columna de
//! método quiere decir que ese método no estaba en la cabecera; las tres en
//! `None` quieren decir que no había cabecera con métodos que leer, y la ventana
//! entonces no muestra nada. El authserv-id se guarda tal cual vino —sin
//! normalizar más que recortar espacios—: la comparación contra el de confianza
//! la hace quien consume, sin distinguir mayúsculas.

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
/// en un campo de método: ese método no estaba en la cabecera.
///
/// Que exista este valor (y no `None` entero) ya quiere decir que había una
/// cabecera `Authentication-Results` con al menos un método reconocido.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
pub struct AuthResults {
    /// El `authserv-id` que trae la cabecera: quién dice haber autenticado el
    /// correo (p. ej. `mx.google.com`). Se preserva **sin juzgarlo acá** para
    /// que aguas abajo se compare, sin distinguir mayúsculas, contra el
    /// authserv-id de confianza de la cuenta: sólo si coincide la cabecera la
    /// estampó el servidor de la persona y un `pass` se puede creer; si no, la
    /// pudo poner quien mandó el correo (`vasak-mail#101`). `None` si la
    /// cabecera no traía un authserv-id legible → no es comparable → aguas abajo
    /// queda «no verificable», nunca «autenticado».
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authserv_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spf: Option<AuthResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dkim: Option<AuthResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dmarc: Option<AuthResult>,
}

impl AuthResults {
    /// Si no hay ningún método: no hay nada que mostrar. El `authserv-id` solo,
    /// sin método, no cuenta: no hay nada que gatear, así que una cabecera así se
    /// trata como vacía (y el authserv-id se descarta con ella).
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

    // La cabecera es `authserv-id ; metodo=resultado props ; metodo=resultado …`.
    // El primer segmento es el `authserv-id` (y una versión opcional): no es un
    // método. Se **preserva** (no se descarta) para comparar aguas abajo contra
    // el authserv-id de confianza de la cuenta. Cada segmento siguiente es un
    // método con sus propiedades.
    let mut segmentos = sin_comentarios.split(';');
    let authserv_id = segmentos.next().and_then(parse_authserv_id);

    let mut results = AuthResults {
        authserv_id,
        ..AuthResults::default()
    };

    for segmento in segmentos {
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

/// El tope de largo de un `authserv-id` que se conserva. Un authserv-id legítimo
/// es la identidad del servidor de entrada —un hostname—, así que no pasa del
/// máximo de un nombre DNS (255). Un valor más largo no es un authserv-id real:
/// es una cabecera armada para hacer daño. Se topea porque el valor se guarda y
/// se serializa a JSON en la respuesta de `GetMessage`, que tiene su propio tope
/// de bytes; un authserv-id de cientos de KiB (p. ej. miles de comillas) haría
/// que esa respuesta se pase del tope y el mensaje **no se pueda abrir**. El
/// cuerpo se recorta antes de serializar, pero el authserv-id no, así que se
/// acota acá, en el origen.
const MAX_AUTHSERV_ID_BYTES: usize = 255;

/// Saca el `authserv-id` del primer segmento de la cabecera (RFC 8601 §2.2:
/// `authserv-id [ CFWS authres-version ]`). Es la **primera palabra** —un
/// dot-atom como `mx.google.com`—; la versión opcional que puede seguirla (un
/// número) y cualquier espacio se descartan. Se devuelve tal cual (recortado),
/// sin pasar a minúsculas ni tocarlo de otra forma: la comparación contra el
/// authserv-id de confianza la hace quien consume, sin distinguir mayúsculas, y
/// normalizar acá sólo escondería diferencias que esa comparación debe ver.
///
/// `None` si el segmento está vacío o es todo espacios: una cabecera sin
/// authserv-id legible no es comparable, y aguas abajo eso es «no verificable».
/// También `None` si pasa de [`MAX_AUTHSERV_ID_BYTES`]: un authserv-id absurdo
/// se **descarta entero**, no se trunca —un prefijo truncado podría parecerse a
/// un id de confianza sin serlo—, y el mensaje sigue abriéndose con el cuerpo y
/// los métodos, sólo que sin authserv-id (fail-safe: «no verificable»).
fn parse_authserv_id(primer_segmento: &str) -> Option<String> {
    primer_segmento
        .split_whitespace()
        .next()
        .filter(|id| id.len() <= MAX_AUTHSERV_ID_BYTES)
        .map(str::to_string)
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

#[cfg(test)]
mod tests {
    use super::AuthResult::*;
    use super::*;

    const GMAIL: &str = "mx.google.com;\r\n       dkim=pass header.i=@banco.com header.s=s1 header.b=abc;\r\n       spf=pass (google.com: domain of bob@banco.com designates 1.2.3.4 as permitted sender) smtp.mailfrom=bob@banco.com;\r\n       dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=banco.com";

    const TODOS: [AuthResult; 8] = [
        Pass, Fail, Softfail, Neutral, None, Temperror, Permerror, Other,
    ];

    #[test]
    fn una_cabecera_tipica_de_gmail_da_spf_dkim_y_dmarc() {
        let a = parse(GMAIL).expect("hay métodos reconocidos");
        assert_eq!(a.spf, Some(Pass));
        assert_eq!(a.dkim, Some(Pass));
        assert_eq!(a.dmarc, Some(Pass));
    }

    #[test]
    fn cada_metodo_toma_su_propio_resultado() {
        let a =
            parse("srv; spf=softfail smtp.mailfrom=x@y; dkim=neutral; dmarc=fail header.from=y")
                .unwrap();
        assert_eq!(a.spf, Some(Softfail));
        assert_eq!(a.dkim, Some(Neutral));
        assert_eq!(a.dmarc, Some(Fail));
    }

    #[test]
    fn un_metodo_ausente_queda_en_none() {
        let a = parse("srv; dmarc=fail header.from=banco.com").unwrap();
        assert_eq!(a.spf, Option::None);
        assert_eq!(a.dkim, Option::None);
        assert_eq!(a.dmarc, Some(Fail));
    }

    #[test]
    fn los_comentarios_con_punto_y_coma_igual_y_parentesis_no_rompen_el_tokenizado() {
        let a = parse(
            "srv; spf=pass (sitio: el dominio de bob@x designa 1.2.3.4; a=b (anidado)) smtp.mailfrom=bob@x; dkim=fail",
        )
        .unwrap();
        assert_eq!(a.spf, Some(Pass));
        assert_eq!(a.dkim, Some(Fail));
    }

    #[test]
    fn un_comentario_no_deja_pasar_un_metodo_falso_escondido_adentro() {
        // El `;` y el `dmarc=pass` están dentro del comentario: no cuentan.
        let a = parse("srv; dkim=fail (x; dmarc=pass)").unwrap();
        assert_eq!(a.dkim, Some(Fail));
        assert_eq!(a.dmarc, Option::None);
    }

    #[test]
    fn un_parentesis_entre_comillas_es_literal_y_no_abre_comentario() {
        let a = parse("srv; dkim=pass header.i=\"a(b\"; spf=fail smtp.mailfrom=x").unwrap();
        assert_eq!(a.dkim, Some(Pass));
        assert_eq!(a.spf, Some(Fail));
    }

    #[test]
    fn strip_comments_respeta_comillas_y_escapes() {
        assert_eq!(strip_comments("a (b) c"), "a   c");
        assert_eq!(strip_comments("a \"(b)\" c"), "a \"(b)\" c");
        assert_eq!(strip_comments("a (b \\) c) d"), "a   d");
        // Cada `)` que cierra deja un espacio: el anidado deja dos.
        assert_eq!(strip_comments("a (b (c) d) e"), "a    e");
        // Un `)` suelto afuera de un comentario se conserva.
        assert_eq!(strip_comments("a ) b"), "a ) b");
        // Un `\` en texto visible no escapa nada: el `(` que sigue abre comentario.
        assert_eq!(strip_comments("a\\(b"), "a\\");
        // Una comilla escapada no cierra la cadena: el `(` que sigue sigue siendo literal.
        assert_eq!(strip_comments("\"a\\\"(b)\" (c)"), "\"a\"(b)\"  ");
    }

    #[test]
    fn un_metodo_repetido_con_un_pass_y_un_fail_queda_en_pass() {
        let a = parse("srv; dkim=fail header.d=a.com; dkim=pass header.d=b.com").unwrap();
        assert_eq!(a.dkim, Some(Pass));
        let b = parse("srv; dkim=pass header.d=a.com; dkim=fail header.d=b.com").unwrap();
        assert_eq!(b.dkim, Some(Pass));
    }

    #[test]
    fn un_metodo_repetido_donde_todos_fallan_queda_en_fail() {
        let a = parse("srv; dkim=fail header.d=a.com; dkim=fail header.d=b.com").unwrap();
        assert_eq!(a.dkim, Some(Fail));
    }

    #[test]
    fn un_metodo_repetido_con_fail_y_otro_resultado_queda_en_fail() {
        let a = parse("srv; dkim=neutral; dkim=fail").unwrap();
        assert_eq!(a.dkim, Some(Fail));
        let b = parse("srv; dkim=fail; dkim=neutral").unwrap();
        assert_eq!(b.dkim, Some(Fail));
    }

    #[test]
    fn un_metodo_repetido_sin_pass_ni_fail_conserva_el_primero() {
        let a = parse("srv; dkim=neutral; dkim=temperror").unwrap();
        assert_eq!(a.dkim, Some(Neutral));
    }

    #[test]
    fn un_resultado_desconocido_cae_en_other() {
        let a = parse("srv; dkim=policy; spf=raro").unwrap();
        assert_eq!(a.dkim, Some(Other));
        assert_eq!(a.spf, Some(Other));
    }

    #[test]
    fn el_resultado_no_distingue_mayusculas() {
        let a = parse("srv; DKIM=PASS; Spf=Fail").unwrap();
        assert_eq!(a.dkim, Some(Pass));
        assert_eq!(a.spf, Some(Fail));
    }

    #[test]
    fn los_metodos_que_no_se_muestran_se_ignoran() {
        let a = parse("srv; iprev=pass; arc=pass; auth=pass; spf=fail").unwrap();
        assert_eq!(a.spf, Some(Fail));
        assert_eq!(a.dkim, Option::None);
        assert_eq!(a.dmarc, Option::None);
    }

    #[test]
    fn la_version_en_el_metodo_se_corta() {
        let a = parse("srv; dkim/1=pass header.d=a.com").unwrap();
        assert_eq!(a.dkim, Some(Pass));
    }

    #[test]
    fn una_cabecera_sin_spf_dkim_ni_dmarc_no_da_nada() {
        assert_eq!(parse("srv"), Option::None);
        assert_eq!(parse("srv; iprev=pass policy.iprev=1.2.3.4"), Option::None);
        assert_eq!(parse(""), Option::None);
    }

    #[test]
    fn los_segmentos_mal_formados_se_saltean_sin_tumbar_el_resto() {
        // Sin `=`, método vacío y resultado ausente: se ignoran; el último vale.
        let a = parse("srv; basura; =pass; spf=; dkim=pass").unwrap();
        assert_eq!(a.spf, Option::None);
        assert_eq!(a.dkim, Some(Pass));
    }

    #[test]
    fn el_authserv_id_no_se_toma_por_un_metodo() {
        // El primer segmento es el authserv-id aunque parezca `metodo=resultado`.
        assert_eq!(parse("dkim=pass"), Option::None);
    }

    #[test]
    fn el_codigo_de_cada_resultado_se_recupera_igual() {
        for r in TODOS {
            assert_eq!(AuthResult::from_code(r.code()), r);
        }
    }

    #[test]
    fn los_codigos_guardados_son_estables_y_distintos() {
        let codigos: Vec<i64> = TODOS.iter().map(|r| r.code()).collect();
        assert_eq!(codigos, vec![0, 1, 2, 3, 4, 5, 6, 7]);
    }

    #[test]
    fn un_codigo_desconocido_cae_en_other() {
        assert_eq!(AuthResult::from_code(99), Other);
        assert_eq!(AuthResult::from_code(-1), Other);
    }

    #[test]
    fn auth_results_sin_metodos_esta_vacio() {
        assert!(AuthResults::default().is_empty());
        assert!(!AuthResults {
            dmarc: Some(Fail),
            ..Default::default()
        }
        .is_empty());
    }

    #[test]
    fn a_la_ventana_solo_llegan_los_metodos_presentes_en_snake_case() {
        let a = AuthResults {
            spf: Some(Softfail),
            dkim: Option::None,
            dmarc: Some(Pass),
            ..Default::default()
        };
        let json = serde_json::to_value(a).unwrap();
        assert_eq!(
            json,
            serde_json::json!({"spf": "softfail", "dmarc": "pass"})
        );
    }

    #[test]
    fn una_cabecera_real_preserva_el_authserv_id_observado() {
        let a = parse(GMAIL).expect("hay métodos reconocidos");
        assert_eq!(a.authserv_id.as_deref(), Some("mx.google.com"));
    }

    #[test]
    fn la_version_opcional_y_los_espacios_no_entran_al_authserv_id() {
        let a = parse("srv 1; dkim=pass").unwrap();
        assert_eq!(a.authserv_id.as_deref(), Some("srv"));
        let b = parse("  mx.google.com   1  ;\r\n dkim=pass").unwrap();
        assert_eq!(b.authserv_id.as_deref(), Some("mx.google.com"));
    }

    #[test]
    fn el_authserv_id_se_guarda_tal_cual_sin_pasar_a_minusculas() {
        // La insensibilidad a mayúsculas la aplica quien compara, no el guardado.
        let a = parse("MX.Google.COM; spf=pass").unwrap();
        assert_eq!(a.authserv_id.as_deref(), Some("MX.Google.COM"));
    }

    #[test]
    fn un_comentario_en_el_primer_segmento_no_se_cuela_en_el_authserv_id() {
        let a = parse("mx.google.com (un comentario); spf=pass").unwrap();
        assert_eq!(a.authserv_id.as_deref(), Some("mx.google.com"));
    }

    #[test]
    fn sin_authserv_legible_los_metodos_igual_se_leen_y_el_authserv_queda_en_none() {
        let a = parse("; spf=pass").unwrap();
        assert_eq!(a.authserv_id, Option::None);
        assert_eq!(a.spf, Some(Pass));
    }

    #[test]
    fn un_authserv_id_sin_metodos_se_descarta_junto_con_la_cabecera() {
        assert_eq!(parse("mx.google.com"), Option::None);
        assert_eq!(parse("mx.google.com; iprev=pass"), Option::None);
    }

    #[test]
    fn el_authserv_id_viaja_a_la_ventana_en_snake_case_y_se_omite_si_no_hay() {
        let con = AuthResults {
            authserv_id: Some("mx.google.com".into()),
            spf: Some(Pass),
            ..Default::default()
        };
        assert_eq!(
            serde_json::to_value(con).unwrap(),
            serde_json::json!({"authserv_id": "mx.google.com", "spf": "pass"})
        );
        let sin = AuthResults {
            spf: Some(Pass),
            ..Default::default()
        };
        assert_eq!(
            serde_json::to_value(sin).unwrap(),
            serde_json::json!({"spf": "pass"})
        );
    }

    #[test]
    fn un_authserv_id_de_mas_de_255_bytes_se_descarta_y_los_metodos_se_leen_igual() {
        let largo = "a".repeat(300);
        let a = parse(&format!("{largo}; spf=pass")).expect("hay métodos");
        assert_eq!(a.authserv_id, Option::None);
        assert_eq!(a.spf, Some(Pass));
    }

    #[test]
    fn un_authserv_id_enorme_no_se_trunca_se_descarta_entero() {
        // Cientos de KiB de comillas: no puede llegar a la respuesta del bus.
        let enorme = "\"".repeat(400 * 1024);
        let a = parse(&format!("{enorme}; dkim=fail")).expect("hay métodos");
        assert_eq!(a.authserv_id, Option::None);
        assert_eq!(a.dkim, Some(Fail));
    }

    #[test]
    fn el_tope_del_authserv_id_es_de_255_bytes_inclusive() {
        let justo = "a".repeat(255);
        let a = parse(&format!("{justo}; spf=pass")).unwrap();
        assert_eq!(a.authserv_id.as_deref(), Some(justo.as_str()));
        let pasado = "a".repeat(256);
        let b = parse(&format!("{pasado}; spf=pass")).unwrap();
        assert_eq!(b.authserv_id, Option::None);
        // Un dot-atom normal sigue conservándose.
        assert_eq!(
            parse("mx.google.com; spf=pass")
                .unwrap()
                .authserv_id
                .as_deref(),
            Some("mx.google.com")
        );
    }
}
