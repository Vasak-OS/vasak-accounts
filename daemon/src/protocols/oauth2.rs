use crate::providers::Provider;
use crate::storage::{Account, AccountDatabase, CapabilityType, SecretStore};
use chrono::{DateTime, Utc};
use oauth2::basic::{BasicClient, BasicErrorResponseType};
use oauth2::TokenResponse;
use oauth2::{
    AuthUrl, AuthorizationCode, ClientId, ClientSecret, CsrfToken, PkceCodeChallenge,
    PkceCodeVerifier, RedirectUrl, RefreshToken, RequestTokenError, Scope, TokenUrl,
};
use std::collections::HashMap;
use std::sync::{Arc, LazyLock};

/// Cuánta vida le tiene que quedar a un token para darlo sin refrescarlo.
///
/// Si se entregara un token que expira en diez segundos, la aplicación armaría
/// su pedido, lo mandaría, y se lo rechazarían — con un error que parece del
/// servidor y es de acá.
const MARGEN: chrono::TimeDelta = chrono::TimeDelta::minutes(5);

/// Lo que el proveedor devolvió al canjear un código o refrescar un token.
///
/// `Clone` porque, con consentimiento por capacidad, los tokens de un grant ya
/// completado esperan en el pendiente a que terminen los demás antes de crear la
/// cuenta (ver [`crate::pending::CollectedGrant`]).
#[derive(Debug, Clone)]
pub struct FreshTokens {
    pub access: String,
    pub refresh: Option<String>,
    pub expires_at: Option<DateTime<Utc>>,
}

/// Por qué falló hablar con el proveedor.
#[derive(Debug)]
pub enum TokenError {
    /// El proveedor dice que la autorización ya no vale: la persona la revocó,
    /// cambió la contraseña, o el refresh_token caducó por no usarse.
    ///
    /// Se distingue del resto porque es el único caso en que la cuenta hay que
    /// marcarla para volver a autorizar. Un corte de red no significa eso, y
    /// tratarlos igual mandaría a reconectar cuentas que están perfectas cada
    /// vez que se cae el wifi.
    Revoked(String),
    Failed(String),
}

impl std::fmt::Display for TokenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TokenError::Revoked(detalle) => write!(
                f,
                "el proveedor ya no acepta esta autorización ({detalle}); \
                 hay que volver a conectar la cuenta"
            ),
            TokenError::Failed(detalle) => write!(f, "{detalle}"),
        }
    }
}

impl std::error::Error for TokenError {}

/// El cliente HTTP con el que se habla con el proveedor.
///
/// Sin redirecciones: un endpoint de token que responde con un redirect es un
/// endpoint que quiere mandar el `client_secret` y el código a otra parte.
fn http_client() -> Result<reqwest::Client, TokenError> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| TokenError::Failed(format!("no se pudo crear el cliente HTTP: {e}")))
}

fn oauth_client(
    provider: &Provider,
    redirect_uri: Option<&str>,
) -> Result<
    BasicClient<
        oauth2::EndpointSet,
        oauth2::EndpointNotSet,
        oauth2::EndpointNotSet,
        oauth2::EndpointNotSet,
        oauth2::EndpointSet,
    >,
    TokenError,
> {
    let client_id = provider
        .client_id
        .clone()
        .ok_or_else(|| TokenError::Failed("el proveedor no tiene client_id".into()))?;

    // Obligatorias para OAuth2. Un proveedor sin ellas es de otro tipo de flujo
    // —el catálogo los distingue— y no tendría que haber llegado hasta acá.
    let falta = |campo: &str| {
        TokenError::Failed(format!("el proveedor '{}' no tiene {campo}", provider.id))
    };

    let mut cliente = BasicClient::new(ClientId::new(client_id))
        .set_auth_uri(
            AuthUrl::new(provider.auth_url.clone().ok_or_else(|| falta("auth_url"))?)
                .map_err(|e| TokenError::Failed(format!("auth_url inválida: {e}")))?,
        )
        .set_token_uri(
            TokenUrl::new(
                provider
                    .token_url
                    .clone()
                    .ok_or_else(|| falta("token_url"))?,
            )
            .map_err(|e| TokenError::Failed(format!("token_url inválida: {e}")))?,
        );

    if let Some(secreto) = provider.client_secret.clone().filter(|s| !s.is_empty()) {
        cliente = cliente.set_client_secret(ClientSecret::new(secreto));
    }

    if let Some(uri) = redirect_uri {
        cliente = cliente.set_redirect_uri(
            RedirectUrl::new(uri.to_string())
                .map_err(|e| TokenError::Failed(format!("redirect_uri inválida: {e}")))?,
        );
    }

    Ok(cliente)
}

/// Arma la URL a la que hay que mandar el navegador, y el verifier que hay que
/// guardar para el canje.
///
/// El verifier se queda del lado del servicio: es lo único que impide que un
/// código de autorización robado sirva para algo, y por eso este paso dejó de
/// vivir en la ventana de configuración.
pub fn authorization_url(
    provider: &Provider,
    capabilities: &[CapabilityType],
    redirect_uri: &str,
) -> Result<(String, String, String), TokenError> {
    let cliente = oauth_client(provider, Some(redirect_uri))?;
    let (desafio, verifier) = PkceCodeChallenge::new_random_sha256();
    let state = CsrfToken::new_random();

    let mut pedido = cliente
        .authorize_url(|| state.clone())
        .set_pkce_challenge(desafio);

    // Los alcances de todas las capacidades pedidas, juntos: así la persona ve
    // una sola pantalla de consentimiento en vez de una por capacidad.
    //
    // Sin repetir. Google devuelve error si el mismo alcance viene dos veces, y
    // dos capacidades del mismo proveedor comparten alcances a menudo.
    let mut vistos = std::collections::BTreeSet::new();
    // Los de identidad primero y siempre: son los que hacen que al terminar se
    // sepa **de quién** es la cuenta. Sin eso no hay forma de armar la dirección
    // de CardDAV —que lleva el correo adentro— ni de autenticarse contra IMAP,
    // donde el usuario viaja en la misma línea que el token.
    let alcances = provider.identity_scopes.iter().chain(
        capabilities
            .iter()
            .flat_map(|c| provider.scopes.get(c).into_iter().flatten()),
    );
    for alcance in alcances {
        if vistos.insert(alcance.clone()) {
            pedido = pedido.add_scope(Scope::new(alcance.clone()));
        }
    }

    for (nombre, valor) in &provider.extra_auth_params {
        pedido = pedido.add_extra_param(nombre.clone(), valor.clone());
    }

    let (url, state) = pedido.url();
    Ok((url.to_string(), verifier.into_secret(), state.into_secret()))
}

/// Canjea el código de autorización por los tokens.
pub async fn exchange_code(
    provider: &Provider,
    code: &str,
    verifier: &str,
    redirect_uri: &str,
) -> Result<FreshTokens, TokenError> {
    let cliente = oauth_client(provider, Some(redirect_uri))?;

    let respuesta = cliente
        .exchange_code(AuthorizationCode::new(code.to_string()))
        .set_pkce_verifier(PkceCodeVerifier::new(verifier.to_string()))
        .request_async(&http_client()?)
        .await
        .map_err(clasificar_error)?;

    let refresh = respuesta.refresh_token().map(|t| t.secret().to_string());
    if refresh.is_none() {
        // No es un error, pero es el que después se ve como «la cuenta dejó de
        // andar en una hora y nadie sabe por qué».
        tracing::warn!(
            "el proveedor '{}' no devolvió refresh_token; la cuenta va a pedir \
             reautenticación cuando expire el access_token",
            provider.id,
        );
    }

    Ok(FreshTokens {
        access: respuesta.access_token().secret().to_string(),
        refresh,
        expires_at: vencimiento(respuesta.expires_in()),
    })
}

/// Traduce el error del proveedor a algo con lo que se pueda decidir.
///
/// Lo único que importa distinguir es `invalid_grant`: es la respuesta con la
/// que el proveedor dice «esta autorización ya no vale». Todo lo demás —red
/// caída, endpoint mal escrito, respuesta ilegible— es un fallo pasajero o de
/// configuración, y marcar la cuenta para reconectar por un corte de wifi
/// mandaría a rehacer el flujo de cuentas que están perfectas.
fn clasificar_error<RE, TE>(error: RequestTokenError<RE, TE>) -> TokenError
where
    RE: std::error::Error,
    TE: oauth2::ErrorResponse,
{
    if let RequestTokenError::ServerResponse(respuesta) = &error {
        let cuerpo = format!("{respuesta}");
        if cuerpo.contains(BasicErrorResponseType::InvalidGrant.as_ref()) {
            return TokenError::Revoked(cuerpo);
        }
        return TokenError::Failed(format!("el proveedor rechazó el pedido: {cuerpo}"));
    }
    TokenError::Failed(format!("no se pudo hablar con el proveedor: {error}"))
}

fn vencimiento(expires_in: Option<std::time::Duration>) -> Option<DateTime<Utc>> {
    let duracion = expires_in?;
    Some(Utc::now() + chrono::Duration::from_std(duracion).ok()?)
}

/// Los alcances guardados en la configuración de una capacidad.
///
/// Los escribe [`capability_config`] al conectar la cuenta, en el campo
/// `scopes`. Son la lista de la que sale el recurso al que pertenece la
/// capacidad.
fn scopes_of(config: &serde_json::Value) -> Vec<String> {
    config
        .get("scopes")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|s| s.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

/// El recurso (host) de un conjunto de alcances: el host de sus URLs, ordenados
/// y sin repetir. La versión anterior partía el token por recurso y lo guardaba
/// bajo `access:{recurso}`; hoy la partición es por capacidad y esto sólo sirve
/// para borrar esa clave legada (ver [`persistir`]).
fn resource_of(scopes: &[String]) -> Option<String> {
    let mut hosts: Vec<String> = scopes
        .iter()
        .filter_map(|alcance| url::Url::parse(alcance).ok())
        .filter_map(|u| u.host_str().map(str::to_string))
        .collect();
    hosts.sort();
    hosts.dedup();
    (!hosts.is_empty()).then(|| hosts.join(","))
}

/// Cómo se guarda y se refresca el token de una capacidad.
struct ResourcePlan {
    /// La clave con la que vive el access_token en el almacén de secretos.
    ///
    /// `access` —la de siempre, un token por cuenta— sólo cuando **todas** las
    /// capacidades de la cuenta piden el **mismo conjunto de alcances**: una
    /// contraseña de aplicación de Nextcloud sin alcances, o una cuenta de una
    /// sola capacidad. Ahí compartir el token no sobre-autoriza a nadie, porque no
    /// hay dos permisos distintos. `access:CAP` —un token por capacidad— en cuanto
    /// dos capacidades piden alcances distintos: el token que se le entrega a un
    /// llamador autorizado para `calendar` no puede llevar los alcances de
    /// `contacts`, o saltearía el permiso de contactos. Microsoft (calendario y
    /// contactos por `graph.microsoft.com`) y Google (calendario, contactos y
    /// Drive por `www.googleapis.com`) agrupaban esas capacidades bajo un token por
    /// **host** con la unión de sus alcances; partir por capacidad lo acota al
    /// mínimo privilegio. Los alcances de una capacidad son de un solo host, así
    /// que el token sigue siendo de un recurso y Microsoft sigue emitiendo el
    /// correcto.
    access_key: String,
    /// Las capacidades que comparten este token: su `expires_at` se actualiza
    /// junto. Con un token por capacidad, sólo la pedida; con el token por cuenta,
    /// todas.
    group: Vec<CapabilityType>,
    /// Los alcances a pedir al refrescar: **sólo los de la capacidad pedida**.
    /// Mínimo privilegio, y para Microsoft lo que determina para qué recurso vale
    /// el token nuevo. (Con el token por cuenta todas piden lo mismo, así que esto
    /// es también su unión.)
    scopes: Vec<String>,
    /// Si el access_token de alcance amplio del canje inicial —guardado bajo la
    /// clave `access`— quedó huérfano y conviene borrarlo. Cierto cuando la cuenta
    /// guarda un token por capacidad (`access:CAP`): ninguna se sirve ya de
    /// `access`, que además lleva la unión de todos los alcances y servirlo
    /// sobre-autorizaría.
    orphan_access_removable: bool,
    /// La clave del **refresh_token** con el que se renueva esta capacidad.
    ///
    /// `refresh:CAP` cuando la cuenta se conectó con **consentimiento por
    /// capacidad**: cada capacidad tiene su propio refresh_token, consentido sólo
    /// a sus alcances, así el token que emite lleva —de verdad, no sólo en el
    /// pedido— únicamente los de esa capacidad. Es lo que cierra la
    /// sobre-autorización *dentro de un mismo recurso* (Graph: calendario y
    /// contactos; Google: +Drive), que acotar el pedido no cierra: el proveedor
    /// devuelve el conjunto consentido completo del recurso sin importar lo pedido.
    ///
    /// `refresh` —el de siempre, uno por cuenta— cuando no hay token por capacidad:
    /// cuentas de alcances compartidos (una sola capacidad, o contraseña de
    /// aplicación), y cuentas conectadas antes de que existiera el consentimiento
    /// por capacidad, que siguen con su refresh amplio hasta reconectar (ver
    /// [`cargar_plan`]). Compartirlo ahí no sobre-autoriza, o no hay forma de
    /// acotarlo sin re-consentir.
    refresh_key: String,
}

/// Decide, para la capacidad pedida, bajo qué clave vive su token, con qué
/// capacidades lo comparte y qué alcances pedir al refrescarlo.
///
/// La cuenta se mira entera: si todas sus capacidades piden los mismos alcances,
/// un token por cuenta alcanza y se usa la clave de siempre. En cuanto dos
/// capacidades piden alcances distintos —correo por IMAP y calendario por Graph,
/// o calendario y contactos de Graph con permisos distintos— se guarda **un token
/// por capacidad**, acotado a sus alcances, para que el de una no le dé a su
/// llamador el permiso de otra.
fn resource_plan(account: &Account, capability: &CapabilityType) -> ResourcePlan {
    let scopes_de = |cap: &CapabilityType| -> std::collections::BTreeSet<String> {
        account
            .capabilities
            .get(cap)
            .map(scopes_of)
            .unwrap_or_default()
            .into_iter()
            .collect()
    };

    // Un token por cuenta alcanza sólo si todas las capacidades piden el mismo
    // conjunto de alcances: ahí ningún token lleva más de lo que su capacidad
    // autoriza. En cuanto dos difieren, compartir el token le daría a la de menos
    // alcances los de la otra —el permiso que no autoriza—, así que cada capacidad
    // lleva el suyo.
    let este = scopes_de(capability);
    let multi = account
        .capabilities
        .keys()
        .any(|cap| scopes_de(cap) != este);

    // El `access` del canje lleva la unión de todos los alcances. En cuanto la
    // cuenta guarda un token por capacidad queda huérfano —ninguna se sirve ya de
    // `access`— y servirlo sobre-autorizaría, así que se borra.
    let orphan_access_removable = multi;

    let access_key = if multi {
        format!("access:{}", capability.as_id())
    } else {
        "access".to_string()
    };

    // El refresh_token con el que se renueva. Con consentimiento por capacidad
    // cada una tiene el suyo (`refresh:CAP`), consentido sólo a sus alcances. Es
    // un **candidato**: si la cuenta se conectó antes de que esto existiera no hay
    // token por capacidad guardado y `cargar_plan` lo baja a `refresh` (el amplio
    // de siempre) para no romperla. Las de alcances compartidos usan `refresh`
    // directo, donde compartir no sobre-autoriza.
    let refresh_key = if multi {
        format!("refresh:{}", capability.as_id())
    } else {
        "refresh".to_string()
    };

    // El grupo: con un token por capacidad, sólo la pedida comparte su
    // vencimiento; con el token por cuenta, todas.
    let group: Vec<CapabilityType> = if multi {
        vec![*capability]
    } else {
        CapabilityType::ALL
            .into_iter()
            .filter(|cap| account.capabilities.contains_key(cap))
            .collect()
    };

    ResourcePlan {
        access_key,
        group,
        scopes: este.into_iter().collect(),
        orphan_access_removable,
        refresh_key,
    }
}

/// Un candado por cuenta que serializa el refresco y la persistencia del token.
///
/// **Por qué por cuenta y no por recurso ni por uid.** Con el token por recurso,
/// al abrir la sesión el cliente de correo (recurso `outlook.office.com`) y el de
/// calendario (recurso `graph.microsoft.com`) piden cada uno su token de la
/// **misma** cuenta a la vez. Los dos refrescos leen el `refresh` compartido, y
/// Microsoft AAD lo **rota en cada uso** (es de un solo uso): el primero lo rota,
/// el segundo llega con el viejo y recibe `invalid_grant`, que
/// [`clasificar_error`] vuelve `Revoked` y manda a reautenticar una cuenta sana
/// —una denegación de servicio del servicio de credenciales—. Y como
/// [`SecretStore::store_secret_in`] es leer → modificar → escribir, dos
/// `persistir` a la vez se pisan y pierden el `refresh` rotado.
///
/// Serializar por cuenta cierra la carrera **intra-cuenta**: los recursos de una
/// misma cuenta refrescan de a uno —el segundo lee el `refresh` ya rotado y
/// persistido— y sus escrituras al almacén quedan ordenadas **entre sí**. **No**
/// por uid, que serializaría los refrescos de cuentas ajenas detrás de una sola
/// llamada de red (lo que `F4` quiso evitar); **no** por recurso, que dejaría
/// competir a los recursos de la misma cuenta por el `refresh` compartido, que es
/// justamente la carrera.
///
/// Esto **no** ordena las escrituras de cuentas **distintas** del mismo uid: siguen
/// haciendo leer → modificar → escribir sobre el `secrets.json` compartido (un
/// archivo por uid) y pueden pisarse, perdiendo un `refresh` rotado —misma clase de
/// DoS, preexistente y fuera del alcance de este candado por cuenta—. Rastreado en
/// vasak-accounts#107 (se arregla serializando sólo el read-modify-write del almacén
/// por uid, sin serializar la red).
///
/// Vive como estático del módulo y no en el estado del demonio porque
/// [`get_valid_access_token`] es una función libre —la usan las pruebas sin un
/// `AccountManager`— y no hay un objeto compartido del que colgarlo. El candado
/// por cuenta y el candado por uid de `main` nunca se sostienen a la vez (el
/// token se obtiene antes de tomar `con_candado`), así que no hay orden de
/// candados que pueda trabarse.
static CANDADOS_POR_CUENTA: LazyLock<CandadosPorCuenta> =
    LazyLock::new(|| tokio::sync::Mutex::new(HashMap::new()));

/// El candado de una sola cuenta. `tokio::sync::Mutex` porque se sostiene a través
/// de la llamada de red del refresco.
type CandadoDeCuenta = Arc<tokio::sync::Mutex<()>>;

/// El registro de candados, uno por `(uid, cuenta)`.
type CandadosPorCuenta = tokio::sync::Mutex<HashMap<(u32, String), CandadoDeCuenta>>;

/// El candado de esta cuenta, creándolo si todavía no existe.
///
/// El `Mutex` del mapa se toma sólo para clonar el `Arc` y se suelta en el acto:
/// nunca se sostiene a través de la llamada de red, que corre bajo el candado de
/// la cuenta devuelto.
async fn candado_de_cuenta(uid: u32, account_id: &str) -> CandadoDeCuenta {
    CANDADOS_POR_CUENTA
        .lock()
        .await
        .entry((uid, account_id.to_string()))
        .or_default()
        .clone()
}

/// Lo que hace falta para decidir el token: la cuenta, la config de la capacidad
/// y el plan de recurso. Se recarga de disco en cada paso para que el doble
/// chequeo tras tomar el candado vea lo que otro llamador acabe de persistir.
fn cargar_plan(
    uid: u32,
    account_id: &str,
    capability: &CapabilityType,
) -> Result<(Account, serde_json::Value, ResourcePlan), TokenError> {
    let mut db = AccountDatabase::for_user(uid)
        .map_err(|e| TokenError::Failed(format!("no se pudo abrir la base: {e}")))?;
    db.load()
        .map_err(|e| TokenError::Failed(format!("no se pudieron cargar las cuentas: {e}")))?;

    let cuenta = db
        .get(account_id)
        .ok_or_else(|| TokenError::Failed(format!("la cuenta '{account_id}' no existe")))?
        .clone();

    let config = cuenta
        .capabilities
        .get(capability)
        .ok_or_else(|| {
            TokenError::Failed(format!(
                "la cuenta no tiene configurado '{}'",
                capability.as_id()
            ))
        })?
        .clone();

    let mut plan = resource_plan(&cuenta, capability);

    // Migración: una cuenta conectada antes del consentimiento por capacidad no
    // tiene `refresh:CAP` guardado, sólo el `refresh` amplio del canje único. Si
    // el token por capacidad no existe, se renueva con el amplio —la cuenta sigue
    // andando— hasta que se reconecte con grants por capacidad. El aislamiento
    // *dentro de un recurso* llega recién al reconectar: un consentimiento ya dado
    // no se puede acotar sin volver a pedirlo.
    if plan.refresh_key != "refresh"
        && SecretStore::get_secret(uid, account_id, &plan.refresh_key).is_err()
    {
        plan.refresh_key = "refresh".to_string();
    }

    Ok((cuenta, config, plan))
}

/// El token cacheado de este recurso **si sirve para entregarlo tal cual**: sin
/// vencimiento (contraseña de aplicación) o con más de [`MARGEN`] de vida.
///
/// `None` cuando falta —una cuenta recién conectada sólo tiene el token del
/// canje, que vale para un recurso, y el del otro se adquiere la primera vez que
/// se pide— o cuando está por vencer: en los dos casos hay que refrescar.
fn token_cacheado_vigente(
    uid: u32,
    account_id: &str,
    plan: &ResourcePlan,
    config: &serde_json::Value,
) -> Option<String> {
    let cacheado = SecretStore::get_secret(uid, account_id, &plan.access_key).ok()?;

    let expires_at = config
        .get("expires_at")
        .and_then(|v| v.as_str())
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|dt| dt.with_timezone(&Utc));

    match expires_at {
        // Sin vencimiento no hay nada que refrescar: es una contraseña de
        // aplicación de IMAP, que vale hasta que se revoque.
        None => {
            tracing::debug!("'{account_id}' no tiene vencimiento; se entrega tal cual");
            Some(cacheado)
        }
        Some(expira) if Utc::now() + MARGEN < expira => {
            tracing::debug!("'{account_id}' sigue válido hasta {expira}");
            Some(cacheado)
        }
        // Por vencer: hay que refrescar.
        Some(_) => None,
    }
}

/// Un access_token **válido** para la cuenta y capacidad indicadas.
///
/// El token es **por capacidad**: el que se le entrega a un llamador lleva sólo
/// los alcances de la capacidad para la que está autorizado, nunca la unión de
/// las otras capacidades de la cuenta —si no, un programa con permiso sólo para
/// `calendar` recibiría un token que también sirve para `contacts` y saltearía su
/// permiso—. Esta función entrega el de la capacidad pedida: si está cacheado y
/// le queda más de cinco minutos de vida, tal cual; si falta o está por vencer,
/// lo adquiere con el refresh_token pidiendo sólo los alcances de esa capacidad,
/// y lo persiste bajo su clave. Como los alcances de una capacidad son de un solo
/// host, el token sigue siendo del recurso correcto: Microsoft emite uno distinto
/// para el correo (`outlook.office.com`) y para Graph (`graph.microsoft.com`), y
/// el de uno responde 401 contra el otro.
///
/// Una cuenta donde **todas las capacidades piden los mismos alcances** —Nextcloud
/// con contraseña de aplicación, o una cuenta de una sola capacidad— sigue con
/// **un token por cuenta**, sin cambio: compartirlo no sobre-autoriza a nadie.
///
/// **Refresco serializado por cuenta.** El caso común —token cacheado y vigente—
/// se resuelve sin candado. Cuando hay que refrescar se toma el candado de la
/// cuenta (ver [`CANDADOS_POR_CUENTA`]) y se **vuelve a mirar la caché** (doble
/// chequeo): si otro llamador ya refrescó esta capacidad mientras esperábamos, se
/// entrega lo que dejó, sin tocar la red; si lo que estaba refrescando era otra
/// capacidad de la misma cuenta, ahora es el turno de ésta y lee el `refresh` ya
/// rotado. Así cada capacidad conserva su token pero los refrescos de una misma
/// cuenta no compiten por el `refresh` compartido.
///
/// Un `TokenError::Revoked` acá significa que la cuenta hay que reconectarla, y
/// quien llama la marca. Lo que **no** hace esta función es marcarla: el
/// almacén lo escribe el que atiende la petición, que es el que también tiene
/// que avisar por la señal.
pub async fn get_valid_access_token(
    uid: u32,
    account_id: &str,
    capability: &CapabilityType,
) -> Result<String, TokenError> {
    // Camino rápido, sin candado: lo habitual es un token cacheado y con vida de
    // sobra, y serializar eso por cuenta sólo agregaría contención.
    let (_, config, plan) = cargar_plan(uid, account_id, capability)?;
    if let Some(token) = token_cacheado_vigente(uid, account_id, &plan, &config) {
        return Ok(token);
    }

    // Hay que refrescar: desde acá, de a uno por cuenta.
    let candado = candado_de_cuenta(uid, account_id).await;
    let _guard = candado.lock().await;

    // Doble chequeo: mientras esperábamos el candado, otro llamador pudo refrescar
    // **este** recurso. Se recarga de disco —ve lo que el otro persistió— y si ya
    // hay un token vigente se entrega sin tocar la red.
    let (cuenta, config, plan) = cargar_plan(uid, account_id, capability)?;
    if let Some(token) = token_cacheado_vigente(uid, account_id, &plan, &config) {
        return Ok(token);
    }

    // Defensa en profundidad: en una cuenta con token por capacidad
    // (`orphan_access_removable`), refrescar sin alcances devolvería el token
    // amplio del canje bajo la clave de esta capacidad, re-introduciendo la
    // sobre-autorización que este módulo evita. Los `.toml` declaran alcances
    // para cada capacidad de Graph y Google, así que no debería pasar; si pasa,
    // es un error de configuración y no un token que se deba emitir.
    if plan.orphan_access_removable && plan.scopes.is_empty() {
        return Err(TokenError::Failed(format!(
            "la capacidad '{}' de '{account_id}' no declara alcances en una cuenta con \
             varias capacidades; refrescar sin ellos daría un token sobre-autorizado",
            capability.as_id()
        )));
    }

    tracing::info!(
        "'{account_id}' necesita un token bajo la clave '{}'; refrescando",
        plan.access_key
    );
    let frescos = refresh(uid, &cuenta, &config, &plan.refresh_key, &plan.scopes).await?;

    persistir(uid, &cuenta, &plan, &frescos)?;
    Ok(frescos.access)
}

/// Cambia el refresh_token por tokens nuevos.
///
/// El proveedor se reconstruye desde la configuración guardada en la cuenta y
/// no desde el catálogo. Es a propósito: si mañana alguien cambia el archivo de
/// `/etc`, las cuentas que ya están conectadas siguen hablando con el servidor
/// al que autorizaron, y no con el que dice el archivo nuevo.
async fn refresh(
    uid: u32,
    cuenta: &Account,
    config: &serde_json::Value,
    refresh_key: &str,
    scopes: &[String],
) -> Result<FreshTokens, TokenError> {
    let refresh_token = SecretStore::get_secret(uid, &cuenta.id, refresh_key).map_err(|e| {
        // No tener refresh_token guardado no es un fallo pasajero: la cuenta no
        // se puede renovar nunca más, así que es exactamente el caso en que hay
        // que volver a autorizar.
        TokenError::Revoked(format!("no hay refresh_token guardado: {e}"))
    })?;

    let provider = provider_desde_config(uid, cuenta, config)?;
    let cliente = oauth_client(&provider, None)?;

    let refresh_token = RefreshToken::new(refresh_token);
    let mut pedido = cliente.exchange_refresh_token(&refresh_token);
    // Sólo los alcances de esta capacidad. Para Microsoft es además lo que decide
    // para qué recurso vale el token nuevo: sin ellos se obtendría otra vez un
    // token del recurso del canje y el otro seguiría respondiendo 401. Mínimo
    // privilegio: nunca más que lo que la cuenta ya usa para este recurso.
    if !scopes.is_empty() {
        pedido = pedido.add_scopes(scopes.iter().cloned().map(Scope::new));
    }

    let respuesta = pedido
        .request_async(&http_client()?)
        .await
        .map_err(clasificar_error)?;

    Ok(FreshTokens {
        access: respuesta.access_token().secret().to_string(),
        // Algunos proveedores rotan el refresh_token en cada uso y otros no
        // devuelven ninguno. Si no vino, el que ya estaba sigue sirviendo.
        refresh: respuesta.refresh_token().map(|t| t.secret().to_string()),
        expires_at: vencimiento(respuesta.expires_in()),
    })
}

/// Reconstruye el proveedor desde lo que quedó guardado al conectar la cuenta.
pub fn provider_desde_config(
    uid: u32,
    cuenta: &Account,
    config: &serde_json::Value,
) -> Result<Provider, TokenError> {
    let campo = |nombre: &str| -> Result<String, TokenError> {
        config
            .get(nombre)
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .ok_or_else(|| {
                TokenError::Failed(format!(
                    "la cuenta '{}' no tiene '{nombre}' guardado; \
                     se conectó con una versión anterior y hay que reconectarla",
                    cuenta.id,
                ))
            })
    };

    Ok(Provider {
        id: cuenta.provider_type.clone(),
        display_name: cuenta.provider_type.clone(),
        kind: crate::providers::ProviderKind::Oauth2,
        auth_url: Some(campo("auth_url")?),
        token_url: Some(campo("token_url")?),
        // Opcional: hay proveedores que no tienen dónde avisar, y una cuenta
        // guardada antes de que esto existiera tampoco lo tiene.
        revocation_url: config
            .get("revocation_url")
            .and_then(|v| v.as_str())
            .map(str::to_string),
        client_id: Some(campo("client_id")?),
        // Si el proveedor no usa secreto no hay ninguno guardado, y eso es
        // normal: no puede ser un error.
        client_secret: SecretStore::get_secret(uid, &cuenta.id, "client_secret").ok(),
        scopes: Default::default(),
        extra_auth_params: Default::default(),
        capabilities: Default::default(),
        // Este proveedor se arma **para refrescar un token**, no para conectar
        // una cuenta: la identidad ya se resolvió al conectarla y las
        // direcciones ya están guardadas. Rellenarlas acá desde el catálogo
        // sería peor que dejarlas vacías —el archivo de /etc puede haber
        // cambiado, y lo que vale para esta cuenta es lo que se guardó con ella—.
        identity_scopes: Default::default(),
        userinfo_url: Default::default(),
        endpoints: Default::default(),
        dav_url: None,
        graph_url: None,
        ldap_url: None,
        ldap_bind_dn: None,
        ldap_password: None,
    })
}

/// Guarda el token nuevo del recurso y su vencimiento.
///
/// El access_token va bajo la clave del recurso (ver [`ResourcePlan`]), así el
/// del correo y el de Graph de una misma cuenta de Microsoft no se pisan. Se
/// guarda **primero**: si se guardara el vencimiento antes y algo fallara en el
/// medio, quedaría una fecha nueva describiendo un token viejo, y nadie volvería
/// a refrescarlo hasta que esa fecha llegara.
fn persistir(
    uid: u32,
    cuenta: &Account,
    plan: &ResourcePlan,
    frescos: &FreshTokens,
) -> Result<(), TokenError> {
    let mut entries = vec![(plan.access_key.as_str(), frescos.access.as_str())];
    if let Some(refresh) = &frescos.refresh {
        // Bajo la misma clave con la que se leyó (ver [`ResourcePlan::refresh_key`]):
        // el refresh rotado de una capacidad va a `refresh:CAP`, el amplio de una
        // cuenta compartida o migrada a `refresh`. Así el rotatorio de un solo uso
        // de cada capacidad no le pisa el refresh a otra.
        entries.push((plan.refresh_key.as_str(), refresh.as_str()));
    }
    let stored = SecretStore::store_secrets_if_account_exists_in(
        &AccountDatabase::directory_for(uid),
        &cuenta.id,
        &entries,
    )
    .map_err(|e| TokenError::Failed(format!("no se pudieron guardar los tokens: {e}")))?;
    // La borraron mientras hablábamos con el proveedor: ni se guarda ni se le
    // entrega a nadie un token de una cuenta que ya no existe.
    if !stored {
        return Err(TokenError::Failed(format!(
            "la cuenta '{}' ya no existe",
            cuenta.id
        )));
    }

    // Con el token ya guardado por capacidad, el access_token de alcance amplio
    // del canje inicial —bajo la clave `access`— quedó huérfano y sin uso: se
    // borra. Sólo cuando la cuenta guarda un token por capacidad (`multi`, ver
    // `orphan_access_removable`); si todas comparten alcances, `access` sigue
    // siendo el token vivo de la cuenta y no se toca.
    if plan.orphan_access_removable {
        SecretStore::remove_secret_in(&AccountDatabase::directory_for(uid), &cuenta.id, "access")
            .map_err(|e| TokenError::Failed(format!("no se pudo borrar el access huérfano: {e}")))?;
        // Y la clave legada por recurso (`access:graph.microsoft.com`) que
        // escribía la versión anterior: con la partición por capacidad ya no se
        // lee, pero quedó en el almacén. Cada capacidad borra la suya en su
        // primer refresh (quitar una clave que no está es un no-op).
        //
        // Salvo que el recurso coincida con el id de una capacidad de la cuenta
        // —un scope con host `calendar`, p. ej.—: ahí `access:calendar` es la
        // clave VIVA de esa capacidad, no una legada, y borrarla tiraría el token
        // recién guardado. No la tocamos.
        if let Some(recurso) = resource_of(&plan.scopes) {
            let es_clave_viva = cuenta.capabilities.keys().any(|cap| recurso == cap.as_id());
            if !es_clave_viva {
                SecretStore::remove_secret_in(
                    &AccountDatabase::directory_for(uid),
                    &cuenta.id,
                    &format!("access:{recurso}"),
                )
                .map_err(|e| {
                    TokenError::Failed(format!("no se pudo borrar el access:{recurso} legado: {e}"))
                })?;
            }
        }
    }

    let Some(expira) = frescos.expires_at else {
        tracing::warn!(
            "el proveedor no dijo cuándo expira el token de '{}'",
            cuenta.id
        );
        return Ok(());
    };

    let mut db = AccountDatabase::for_user(uid)
        .map_err(|e| TokenError::Failed(format!("no se pudo reabrir la base: {e}")))?;
    db.load()
        .map_err(|e| TokenError::Failed(format!("no se pudieron recargar las cuentas: {e}")))?;

    // Si la borraron mientras hablábamos con el proveedor, `update_with` no la
    // resucita.
    db.update_with(&cuenta.id, |actualizada| {
        // El vencimiento, en todas las capacidades que comparten este recurso:
        // usan el mismo token, así que vencen juntas y ninguna lo vuelve a
        // refrescar de más en la misma vuelta.
        for capability in &plan.group {
            if let Some(objeto) = actualizada
                .capabilities
                .get_mut(capability)
                .and_then(|cfg| cfg.as_object_mut())
            {
                objeto.insert(
                    "expires_at".into(),
                    serde_json::Value::String(expira.to_rfc3339()),
                );
            }
        }
    })
    .map_err(|e| TokenError::Failed(format!("no se pudo actualizar la cuenta: {e}")))?;

    tracing::info!("token de '{}' refrescado, expira {expira}", cuenta.id);
    Ok(())
}

/// Le avisa al proveedor que esta autorización ya no vale (RFC 7009).
///
/// Se manda el **refresh_token** y no el de acceso: revocar el refresh invalida
/// toda la concesión —incluidos los de acceso que salieron de él—, mientras que
/// revocar uno de acceso deja al otro vivo y la aplicación seguiría figurando
/// entre las que tienen permiso.
///
/// El estándar pide que el servidor conteste 200 aunque el token ya no valga, así
/// que un token vencido no es un fallo: es el resultado que se buscaba.
pub async fn revoke(provider: &Provider, refresh_token: &str) -> Result<(), TokenError> {
    let url = provider.revocation_url.as_deref().ok_or_else(|| {
        TokenError::Failed(format!(
            "'{}' no tiene dónde avisar que la autorización terminó",
            provider.id
        ))
    })?;

    let client_id = provider
        .client_id
        .as_deref()
        .ok_or_else(|| TokenError::Failed("el proveedor no tiene client_id".into()))?;

    let mut formulario = vec![
        ("token", refresh_token),
        ("token_type_hint", "refresh_token"),
        ("client_id", client_id),
    ];
    if let Some(secreto) = provider.client_secret.as_deref().filter(|s| !s.is_empty()) {
        formulario.push(("client_secret", secreto));
    }

    let respuesta = http_client()?
        .post(url)
        .form(&formulario)
        .send()
        .await
        .map_err(|e| TokenError::Failed(format!("no se pudo avisar a {url}: {e}")))?;

    if respuesta.status().is_success() {
        return Ok(());
    }

    // 400 con `invalid_token` es «ese token ya no existe», que para lo que se
    // quería es lo mismo que haberlo revocado.
    let estado = respuesta.status();
    let cuerpo = respuesta.text().await.unwrap_or_default();
    if estado == reqwest::StatusCode::BAD_REQUEST && cuerpo.contains("invalid_token") {
        return Ok(());
    }

    Err(TokenError::Failed(format!(
        "{url} respondió {estado} al revocar: {}",
        cuerpo.trim()
    )))
}

/// Cuánto se espera a que el proveedor diga quién es la persona.
///
/// **Tiene que haber un plazo, y tiene que ser corto.** Esto corre después de
/// que el pendiente se consumió y el código de autorización se canjeó: un
/// servidor que acepta la conexión y no contesta nunca deja la tarea esperando
/// para siempre, y entonces la cuenta no se guarda y los tokens se pierden. Del
/// otro lado, quien llamó por D-Bus se lleva un tiempo agotado y la persona tiene
/// que rehacer el flujo entero — que es exactamente lo que el comentario de abajo
/// promete que no pasa.
///
/// Diez segundos: bastante menos que el plazo de D-Bus, que es de veinticinco, y
/// de sobra para una petición que en condiciones normales tarda milésimas. Lo
/// marcó CodeRabbit.
const PLAZO_IDENTIDAD: std::time::Duration = std::time::Duration::from_secs(10);

/// Quién es el dueño del token, preguntándoselo al proveedor.
///
/// Devuelve el correo. Es lo que las aplicaciones guardan como `username` y lo
/// que completa las direcciones que lo llevan adentro.
///
/// **No es un error que falle.** Un proveedor sin `userinfo_url`, una respuesta
/// rara o un corte de red dejan la cuenta sin identidad, y eso es peor que
/// tenerla pero mucho mejor que perder la autorización recién concedida: lo que
/// falte se ve como «la cuenta no guardó el usuario», que dice qué hacer. Por eso
/// devuelve `Option` y no `Result`.
pub async fn resolve_identity(provider: &Provider, access_token: &str) -> Option<String> {
    let url = provider.userinfo_url.as_deref()?;

    let respuesta = http_client()
        .ok()?
        .get(url)
        .bearer_auth(access_token)
        .timeout(PLAZO_IDENTIDAD)
        .send()
        .await
        .map_err(|e| tracing::warn!("no se pudo preguntar la identidad a {url}: {e}"))
        .ok()?;

    if !respuesta.status().is_success() {
        tracing::warn!(
            "{url} contestó {} al preguntar la identidad",
            respuesta.status()
        );
        return None;
    }

    let datos: serde_json::Value = respuesta
        .json()
        .await
        .map_err(|e| tracing::warn!("{url} devolvió algo que no es JSON: {e}"))
        .ok()?;

    // `email` es lo que dice OpenID Connect. `preferred_username` y `upn` son de
    // Microsoft, que no siempre manda el primero.
    ["email", "preferred_username", "upn"]
        .iter()
        .find_map(|campo| datos.get(campo).and_then(|v| v.as_str()))
        .map(|s| s.to_string())
}

/// La configuración que se guarda en la capacidad al conectar una cuenta.
///
/// Dos cosas distintas conviven acá:
///
/// 1. **Cómo seguir hablando con el proveedor**: sin `client_id`, `token_url` y
///    `expires_at` guardados, el motor de refresco no tiene con qué hablarle ni
///    cómo saber que hace falta. Antes se guardaba sólo el access_token, y la
///    cuenta se moría en una hora sin decir por qué.
/// 2. **Dónde está el servicio y de quién es**: `url`, los servidores del correo
///    y `username`. Esto es lo que leen las aplicaciones, y faltaba: una cuenta
///    de Google se conectaba bien y después el calendario decía «la cuenta no
///    guardó la dirección de sus calendarios» sin que reconectarla arreglara
///    nada, porque no era algo que se hubiera perdido — nunca se había escrito.
pub fn capability_config(
    provider: &Provider,
    capability: &CapabilityType,
    frescos: &FreshTokens,
    identidad: Option<&str>,
) -> serde_json::Value {
    let mut config = serde_json::json!({
        "client_id": provider.client_id,
        "auth_url": provider.auth_url,
        "token_url": provider.token_url,
        // Se guarda con la cuenta y no se busca en el catálogo al borrarla: si
        // mañana cambia el archivo de /etc, hay que avisarle al servidor al que
        // esta cuenta autorizó y no al que diga el archivo nuevo.
        "revocation_url": provider.revocation_url,
        "scopes": provider.scopes.get(capability).cloned().unwrap_or_default(),
        "expires_at": frescos.expires_at.map(|e| e.to_rfc3339()),
    });

    let Some(objeto) = config.as_object_mut() else {
        return config;
    };

    if let Some(quien) = identidad {
        objeto.insert(
            "username".into(),
            serde_json::Value::String(quien.to_string()),
        );
    }

    // Las direcciones del proveedor, con la identidad puesta donde la plantilla
    // la pide. Una que la necesite y no la tenga **no se guarda a medias**: una
    // URL con `{email}` adentro no es una dirección, es una que falla al usarse
    // diciendo cualquier otra cosa.
    for (clave, valor) in provider.endpoints.get(capability).into_iter().flatten() {
        match valor.resolve(identidad) {
            Some(resuelto) => {
                objeto.insert(clave.clone(), resuelto);
            }
            None => tracing::warn!(
                "el proveedor '{}' necesita la identidad para '{clave}' de {} y no se pudo resolver",
                provider.id,
                capability.as_id(),
            ),
        }
    }

    config
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::providers::EndpointValue;
    use std::collections::HashMap;

    fn proveedor() -> Provider {
        let mut scopes = HashMap::new();
        scopes.insert(
            CapabilityType::Calendar,
            vec!["https://www.googleapis.com/auth/calendar".to_string()],
        );
        // Comparte un alcance con calendario a propósito: es el caso que hace
        // que Google devuelva error si se manda repetido.
        scopes.insert(
            CapabilityType::Contacts,
            vec![
                "https://www.googleapis.com/auth/calendar".to_string(),
                "https://www.googleapis.com/auth/contacts".to_string(),
            ],
        );

        let mut extra = HashMap::new();
        extra.insert("access_type".to_string(), "offline".to_string());

        // Las direcciones, como las declara el archivo del paquete: una fija y
        // una con la identidad adentro, que son los dos casos que hay.
        let mut endpoints = HashMap::new();
        endpoints.insert(
            CapabilityType::Calendar,
            HashMap::from([(
                "url".to_string(),
                EndpointValue::Text("https://apidata.googleusercontent.com/caldav/v2/".into()),
            )]),
        );
        endpoints.insert(
            CapabilityType::Contacts,
            HashMap::from([(
                "url".to_string(),
                EndpointValue::Text(
                    "https://www.googleapis.com/carddav/v1/principals/{email}/".into(),
                ),
            )]),
        );
        endpoints.insert(
            CapabilityType::Email,
            HashMap::from([
                (
                    "imap_server".to_string(),
                    EndpointValue::Text("imap.gmail.com".into()),
                ),
                ("imap_port".to_string(), EndpointValue::Number(993)),
            ]),
        );

        Provider {
            id: "google".into(),
            display_name: "Google".into(),
            kind: crate::providers::ProviderKind::Oauth2,
            auth_url: Some("https://accounts.google.com/o/oauth2/v2/auth".into()),
            token_url: Some("https://oauth2.googleapis.com/token".into()),
            revocation_url: Some("https://oauth2.googleapis.com/revoke".into()),
            client_id: Some("el-client-id".into()),
            client_secret: None,
            scopes,
            extra_auth_params: extra,
            capabilities: Vec::new(),
            identity_scopes: vec!["openid".into()],
            userinfo_url: Some("https://openidconnect.googleapis.com/v1/userinfo".into()),
            endpoints,
            dav_url: None,
            graph_url: None,
            ldap_url: None,
            ldap_bind_dn: None,
            ldap_password: None,
        }
    }

    /// El desafío de PKCE en la URL y el verifier fuera de ella. Es toda la
    /// propiedad que hace que el `code` que maneja la ventana no sea un secreto.
    #[test]
    fn la_url_lleva_el_desafio_de_pkce_y_no_el_verifier() {
        let (url, verifier, _state) = authorization_url(
            &proveedor(),
            &[CapabilityType::Calendar],
            "http://127.0.0.1:45321/callback",
        )
        .unwrap();

        assert!(url.contains("code_challenge="), "falta el desafío: {url}");
        assert!(url.contains("code_challenge_method=S256"), "{url}");
        assert!(!verifier.is_empty());
        assert!(
            !url.contains(&verifier),
            "el verifier no puede viajar en la URL que abre el navegador"
        );
    }

    /// Dos flujos no pueden compartir verifier ni state: si lo hicieran, un
    /// código robado de un flujo serviría para completar otro.
    #[test]
    fn cada_flujo_tiene_su_propio_verifier_y_state() {
        let destino = "http://127.0.0.1:45321/callback";
        let (_, verifier_a, state_a) =
            authorization_url(&proveedor(), &[CapabilityType::Calendar], destino).unwrap();
        let (_, verifier_b, state_b) =
            authorization_url(&proveedor(), &[CapabilityType::Calendar], destino).unwrap();

        assert_ne!(verifier_a, verifier_b);
        assert_ne!(state_a, state_b);
    }

    /// Un alcance repetido hace que Google rechace el pedido entero, y dos
    /// capacidades del mismo proveedor comparten alcances a menudo.
    #[test]
    fn un_alcance_compartido_no_se_manda_dos_veces() {
        let (url, _, _) = authorization_url(
            &proveedor(),
            &[CapabilityType::Calendar, CapabilityType::Contacts],
            "http://127.0.0.1:45321/callback",
        )
        .unwrap();

        let parseada = url::Url::parse(&url).unwrap();
        let scope = parseada
            .query_pairs()
            .find(|(k, _)| k == "scope")
            .map(|(_, v)| v.to_string())
            .expect("la URL tiene que llevar scope");

        let veces = scope
            .split(' ')
            .filter(|s| s.ends_with("/calendar"))
            .count();
        assert_eq!(
            veces, 1,
            "el alcance de calendario se mandó {veces} veces: {scope}"
        );
        assert!(
            scope.contains("/contacts"),
            "falta el de contactos: {scope}"
        );
    }

    /// Sin `access_type=offline` Google no devuelve refresh_token, y la cuenta
    /// se muere en una hora sin que nada lo explique. Por eso el catálogo puede
    /// poner parámetros extra, y por eso hay que comprobar que lleguen.
    #[test]
    fn los_parametros_extra_del_catalogo_llegan_a_la_url() {
        let (url, _, _) = authorization_url(
            &proveedor(),
            &[CapabilityType::Calendar],
            "http://127.0.0.1:45321/callback",
        )
        .unwrap();

        assert!(url.contains("access_type=offline"), "{url}");
        assert!(url.contains("redirect_uri="), "{url}");
        assert!(url.contains("client_id=el-client-id"), "{url}");
        assert!(url.contains("response_type=code"), "{url}");
    }

    #[test]
    fn sin_client_id_no_se_arma_ninguna_url() {
        let mut sin_id = proveedor();
        sin_id.client_id = None;

        assert!(authorization_url(
            &sin_id,
            &[CapabilityType::Calendar],
            "http://127.0.0.1:45321/callback"
        )
        .is_err());
    }

    fn frescos() -> FreshTokens {
        FreshTokens {
            access: "el-access".into(),
            refresh: Some("el-refresh".into()),
            expires_at: None,
        }
    }

    /// Lo que las aplicaciones leen: **dónde está el servicio y de quién es**.
    ///
    /// Faltaba, y no fallaba nada acá: la cuenta se conectaba bien y recién al
    /// abrir el calendario aparecía «la cuenta no guardó la dirección de sus
    /// calendarios». Reconectarla no arreglaba nada, porque no era algo que se
    /// hubiera perdido — nunca se había escrito.
    #[test]
    fn la_configuracion_guardada_dice_donde_esta_el_servicio() {
        let config = capability_config(
            &proveedor(),
            &CapabilityType::Calendar,
            &frescos(),
            Some("pepe@gmail.com"),
        );

        assert_eq!(
            config["url"],
            "https://apidata.googleusercontent.com/caldav/v2/"
        );
        assert_eq!(config["username"], "pepe@gmail.com");
    }

    #[test]
    fn la_direccion_que_lleva_el_correo_adentro_se_completa() {
        let config = capability_config(
            &proveedor(),
            &CapabilityType::Contacts,
            &frescos(),
            Some("pepe@gmail.com"),
        );

        assert_eq!(
            config["url"],
            "https://www.googleapis.com/carddav/v1/principals/pepe@gmail.com/"
        );
    }

    #[test]
    fn sin_identidad_esa_direccion_no_se_guarda_a_medias() {
        // Una URL con `{email}` adentro no es una dirección incompleta: es una
        // que falla al usarse diciendo cualquier otra cosa. Que falte se ve como
        // «la cuenta no guardó la dirección», que al menos dice qué hacer.
        let config = capability_config(&proveedor(), &CapabilityType::Contacts, &frescos(), None);

        assert!(config.get("url").is_none(), "{config}");
        assert!(config.get("username").is_none(), "{config}");
    }

    #[test]
    fn la_direccion_fija_se_guarda_aunque_no_haya_identidad() {
        // La del calendario no lleva el correo adentro, así que no depende de él:
        // negarla también sería perder lo que sí se puede dar.
        let config = capability_config(&proveedor(), &CapabilityType::Calendar, &frescos(), None);

        assert_eq!(
            config["url"],
            "https://apidata.googleusercontent.com/caldav/v2/"
        );
    }

    #[test]
    fn el_correo_guarda_sus_servidores_con_el_puerto_como_numero() {
        // El sincronizador lee `imap_port` como número. Guardado como texto, la
        // cuenta cae al puerto por omisión sin decir nada.
        let config = capability_config(
            &proveedor(),
            &CapabilityType::Email,
            &frescos(),
            Some("pepe@gmail.com"),
        );

        assert_eq!(config["imap_server"], "imap.gmail.com");
        assert_eq!(config["imap_port"], 993);
        assert!(config["imap_port"].is_number(), "{config}");
        // Y el usuario, que en XOAUTH2 viaja en la misma línea que el token.
        assert_eq!(config["username"], "pepe@gmail.com");
    }

    #[test]
    fn los_alcances_de_identidad_se_piden_siempre() {
        // Sin ellos el proveedor no contesta quién es la persona, y sin eso no
        // hay `username` ni dirección de CardDAV.
        let (url, _, _) = authorization_url(
            &proveedor(),
            &[CapabilityType::Calendar],
            "http://127.0.0.1:45321/callback",
        )
        .expect("tiene client_id");

        let scope = url
            .split('&')
            .find_map(|p| p.strip_prefix("scope="))
            .expect("la URL lleva alcances");
        assert!(scope.contains("openid"), "{url}");
    }

    /// Un `userinfo` que acepta la conexión y no contesta **no puede colgar el
    /// flujo**.
    ///
    /// Es el caso feo: esto corre después de consumir el pendiente y de canjear
    /// el código, así que quedarse esperando ahí no significa «sin identidad»,
    /// significa que la cuenta no se guarda y hay que autorizar de nuevo desde
    /// cero.
    ///
    /// El servidor de mentira acepta y se queda callado, que es lo que hace un
    /// balanceador con el backend caído — y lo que **no** se puede reproducir
    /// apagando el puerto, porque ahí la conexión se rechaza en el acto y el
    /// código toma otro camino.
    #[tokio::test]
    async fn un_userinfo_que_no_contesta_no_deja_la_cuenta_colgada() {
        let escucha = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let puerto = escucha.local_addr().unwrap().port();
        // Acepta y no responde. Las conexiones se guardan para que no se cierren
        // al soltarlas, que le diría al cliente que no hay nadie.
        tokio::spawn(async move {
            let mut abiertas = Vec::new();
            while let Ok((flujo, _)) = escucha.accept().await {
                abiertas.push(flujo);
            }
        });

        let mut proveedor = proveedor();
        proveedor.userinfo_url = Some(format!("http://127.0.0.1:{puerto}/userinfo"));

        // Con un margen sobre el plazo: lo que se comprueba es que **vuelve**, y
        // que vuelve por su propio plazo y no por el de esta prueba.
        let empezo = std::time::Instant::now();
        let quien = tokio::time::timeout(
            PLAZO_IDENTIDAD + std::time::Duration::from_secs(5),
            resolve_identity(&proveedor, "el-access"),
        )
        .await
        .expect("se colgó: sin plazo, la cuenta se pierde y hay que rehacer el flujo");

        assert_eq!(quien, None);
        assert!(
            empezo.elapsed() >= PLAZO_IDENTIDAD,
            "volvió antes del plazo, así que no fue el plazo lo que la cortó"
        );
    }

    /// La configuración que se guarda en la cuenta es lo que hace posible el
    /// refresco más adelante. Antes se guardaba sólo el access_token, y sin
    /// `client_id`/`token_url`/`expires_at` el motor no tenía con qué hablarle
    /// al proveedor ni cómo saber que hacía falta.
    #[test]
    fn la_configuracion_guardada_alcanza_para_refrescar() {
        let vence = Utc::now() + chrono::Duration::hours(1);
        let frescos = FreshTokens {
            access: "el-access".into(),
            refresh: Some("el-refresh".into()),
            expires_at: Some(vence),
        };

        let config = capability_config(&proveedor(), &CapabilityType::Calendar, &frescos, None);

        assert_eq!(config["client_id"], "el-client-id");
        assert_eq!(config["token_url"], "https://oauth2.googleapis.com/token");
        assert_eq!(
            config["auth_url"],
            "https://accounts.google.com/o/oauth2/v2/auth"
        );
        assert_eq!(config["expires_at"], vence.to_rfc3339());
        assert_eq!(
            config["scopes"][0],
            "https://www.googleapis.com/auth/calendar"
        );

        // Y ningún token adentro: accounts.json no es donde viven los secretos.
        let texto = config.to_string();
        assert!(
            !texto.contains("el-access") && !texto.contains("el-refresh"),
            "{texto}"
        );
    }

    /// La dirección para avisar se guarda **con la cuenta**.
    ///
    /// Si se buscara en el catálogo al borrarla, un cambio en el archivo de
    /// `/etc` haría que se le avisara al servidor equivocado — o a ninguno, si
    /// alguien lo sacó. La cuenta autorizó a un servidor y a ése hay que
    /// avisarle.
    #[test]
    fn la_direccion_para_revocar_se_guarda_con_la_cuenta() {
        let frescos = FreshTokens {
            access: "el-access".into(),
            refresh: Some("el-refresh".into()),
            expires_at: None,
        };
        let config = capability_config(&proveedor(), &CapabilityType::Calendar, &frescos, None);

        assert_eq!(
            config["revocation_url"],
            "https://oauth2.googleapis.com/revoke"
        );
    }

    /// Un proveedor sin dónde avisar deja el campo nulo, y eso hay que poder
    /// distinguirlo de «se avisó»: Microsoft no expone endpoint de revocación,
    /// así que la autorización queda viva y la persona tiene que quitarla desde
    /// la página de su cuenta.
    #[test]
    fn un_proveedor_sin_donde_avisar_lo_deja_nulo() {
        let mut sin_revocacion = proveedor();
        sin_revocacion.revocation_url = None;

        let frescos = FreshTokens {
            access: "a".into(),
            refresh: None,
            expires_at: None,
        };
        let config = capability_config(&sin_revocacion, &CapabilityType::Calendar, &frescos, None);
        assert!(config["revocation_url"].is_null());
    }

    /// Una cuenta guardada antes de que esto existiera no tiene la dirección, y
    /// eso no puede impedir que se la borre ni que se refresque su token.
    #[test]
    fn una_cuenta_vieja_sin_direccion_de_revocacion_sigue_sirviendo() {
        let cuenta = Account::new("Vieja", "google", Default::default());
        let config = serde_json::json!({
            "client_id": "el-mio",
            "auth_url": "https://ejemplo.com/auth",
            "token_url": "https://ejemplo.com/token",
        });

        let provider = provider_desde_config(1000, &cuenta, &config).unwrap();
        assert_eq!(provider.revocation_url, None);
        assert_eq!(provider.client_id.as_deref(), Some("el-mio"));
    }

    /// Un proveedor que no dice cuándo expira deja `expires_at` en nulo, y eso
    /// significa «no refrescar», no «refrescar ya».
    #[test]
    fn sin_vencimiento_la_configuracion_lo_deja_nulo() {
        let frescos = FreshTokens {
            access: "el-access".into(),
            refresh: None,
            expires_at: None,
        };
        let config = capability_config(&proveedor(), &CapabilityType::Calendar, &frescos, None);
        assert!(config["expires_at"].is_null());
    }

    /// El margen es lo que impide entregar un token que expira mientras la
    /// aplicación arma su pedido.
    #[test]
    fn el_margen_es_de_cinco_minutos() {
        assert_eq!(MARGEN, chrono::TimeDelta::minutes(5));
    }

    /// `Revoked` y `Failed` se tratan distinto: uno manda a reconectar la cuenta
    /// y el otro no, así que el mensaje tiene que dejar claro cuál es cuál.
    #[test]
    fn el_error_de_revocado_dice_que_hay_que_reconectar() {
        let revocado = TokenError::Revoked("invalid_grant".into()).to_string();
        assert!(revocado.contains("volver a conectar"), "{revocado}");

        let otro = TokenError::Failed("se cayó la red".into()).to_string();
        assert!(!otro.contains("volver a conectar"), "{otro}");
    }

    // -----------------------------------------------------------------------
    // Adquisición de token por recurso (M4 / F4)
    //
    // Estas pruebas van contra `get_valid_access_token`, que abre la base y el
    // almacén de secretos reales redirigidos con `VASAK_ACCOUNTS_TEST_ROOT` (sólo
    // en depuración). Comparten ese entorno de proceso, así que se serializan con
    // un candado; cada una usa su propio directorio y su propio uid.
    // -----------------------------------------------------------------------

    static TOKEN_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    fn set_test_root() -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("vasak-accounts-token-{}", uuid::Uuid::new_v4()));
        std::env::set_var("VASAK_ACCOUNTS_TEST_ROOT", &dir);
        dir
    }

    fn cap_config(
        port: u16,
        scopes: &[&str],
        expires_at: Option<DateTime<Utc>>,
    ) -> serde_json::Value {
        let mut config = serde_json::json!({
            "client_id": "cid",
            "auth_url": "https://login.example.test/auth",
            "token_url": format!("http://127.0.0.1:{port}/token"),
            "scopes": scopes,
        });
        if let Some(expira) = expires_at {
            config.as_object_mut().unwrap().insert(
                "expires_at".into(),
                serde_json::Value::String(expira.to_rfc3339()),
            );
        }
        config
    }

    fn seed(uid: u32, account: Account, refresh: &str) -> String {
        let mut db = AccountDatabase::for_user(uid).unwrap();
        db.load().unwrap();
        let id = db.add(account).unwrap();
        SecretStore::store_secret(uid, &id, "refresh", refresh).unwrap();
        id
    }

    fn headers_end(data: &[u8]) -> Option<usize> {
        data.windows(4).position(|w| w == b"\r\n\r\n")
    }

    fn content_length(headers: &[u8]) -> usize {
        String::from_utf8_lossy(headers)
            .lines()
            .find_map(|linea| {
                linea
                    .to_ascii_lowercase()
                    .strip_prefix("content-length:")
                    .and_then(|v| v.trim().parse::<usize>().ok())
            })
            .unwrap_or(0)
    }

    /// Un endpoint de token de mentira.
    ///
    /// Devuelve un access_token nuevo en cada canje —con un contador, para que dos
    /// recursos nunca reciban el mismo— y registra los alcances que se le
    /// pidieron, que es lo que prueba que cada recurso pide sólo los suyos. Con
    /// `invalid_grant` contesta el error con el que un proveedor dice que la
    /// autorización ya no vale.
    struct FakeToken {
        port: u16,
        pedidos: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
        _handle: tokio::task::JoinHandle<()>,
    }

    async fn fake_token(invalid_grant: bool) -> FakeToken {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let escucha = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = escucha.local_addr().unwrap().port();
        let pedidos = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let registro = pedidos.clone();

        let handle = tokio::spawn(async move {
            let mut n = 0u32;
            while let Ok((mut flujo, _)) = escucha.accept().await {
                // Leer encabezados y, por `Content-Length`, el cuerpo entero.
                let mut datos = Vec::new();
                let mut buf = [0u8; 1024];
                let mut total: Option<usize> = None;
                loop {
                    match flujo.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(k) => datos.extend_from_slice(&buf[..k]),
                    }
                    if total.is_none() {
                        if let Some(pos) = headers_end(&datos) {
                            total = Some(pos + 4 + content_length(&datos[..pos]));
                        }
                    }
                    if total.is_some_and(|t| datos.len() >= t) {
                        break;
                    }
                }

                let cuerpo = headers_end(&datos)
                    .map(|pos| datos[pos + 4..].to_vec())
                    .unwrap_or_default();
                let scope = url::form_urlencoded::parse(&cuerpo)
                    .find(|(clave, _)| clave == "scope")
                    .map(|(_, valor)| valor.into_owned())
                    .unwrap_or_default();
                registro.lock().unwrap().push(scope);

                let respuesta = if invalid_grant {
                    let cuerpo = r#"{"error":"invalid_grant","error_description":"expirado"}"#;
                    format!(
                        "HTTP/1.1 400 Bad Request\r\ncontent-type: application/json\r\n\
                         content-length: {}\r\nconnection: close\r\n\r\n{cuerpo}",
                        cuerpo.len()
                    )
                } else {
                    n += 1;
                    let cuerpo = format!(
                        "{{\"access_token\":\"tok-{n}\",\"token_type\":\"bearer\",\
                         \"expires_in\":3600,\"refresh_token\":\"rt-{n}\"}}"
                    );
                    format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\
                         content-length: {}\r\nconnection: close\r\n\r\n{cuerpo}",
                        cuerpo.len()
                    )
                };
                let _ = flujo.write_all(respuesta.as_bytes()).await;
                let _ = flujo.flush().await;
            }
        });

        FakeToken {
            port,
            pedidos,
            _handle: handle,
        }
    }

    /// `vasak-accounts#121`: un refresco que termina después de borrar la cuenta
    /// no guarda nada **ni entrega** el token fresco: falla, y de la cuenta
    /// borrada no queda ningún secreto.
    #[tokio::test]
    async fn persistir_tras_borrar_la_cuenta_falla_y_no_deja_secretos() {
        let _guard = TOKEN_TEST_LOCK.lock().await;
        let _root = set_test_root();
        let uid = 900_077;

        let mut caps = HashMap::new();
        caps.insert(
            CapabilityType::Email,
            cap_config(1, &["offline_access"], None),
        );
        let id = seed(uid, Account::new("Borrada", "google", caps), "rt-0");
        let (cuenta, _, plan) = cargar_plan(uid, &id, &CapabilityType::Email).unwrap();

        // Como `RemoveAccount`: la cuenta y después sus secretos.
        let mut db = AccountDatabase::for_user(uid).unwrap();
        db.load().unwrap();
        db.remove(&id).unwrap();
        SecretStore::forget_account(uid, &id).unwrap();

        let frescos = FreshTokens {
            access: "acceso-fresco".into(),
            refresh: Some("refresh-vivo".into()),
            expires_at: Some(Utc::now() + chrono::Duration::hours(1)),
        };
        let error =
            persistir(uid, &cuenta, &plan, &frescos).expect_err("no debía entregar el token");

        assert!(
            matches!(&error, TokenError::Failed(d) if d.contains("ya no existe")),
            "{error}"
        );
        assert!(SecretStore::get_secret(uid, &id, "access").is_err());
        assert!(SecretStore::get_secret(uid, &id, "refresh").is_err());
    }

    /// Pedir la capacidad de un recurso canjea y cachea un token de **ese**
    /// recurso, y un segundo recurso de la misma cuenta obtiene uno distinto: no
    /// reusa el del primero. Es la invariante que destraba la lectura de
    /// calendar/contacts de Microsoft (P3/P4).
    #[tokio::test]
    async fn cada_recurso_recibe_y_cachea_su_propio_token() {
        let _guard = TOKEN_TEST_LOCK.lock().await;
        let _root = set_test_root();
        let server = fake_token(false).await;
        let uid = 900_001;

        let pasado = Utc::now() - chrono::Duration::hours(1);
        let mut caps = HashMap::new();
        caps.insert(
            CapabilityType::Email,
            cap_config(
                server.port,
                &[
                    "offline_access",
                    "https://outlook.office.com/IMAP.AccessAsUser.All",
                    "https://outlook.office.com/SMTP.Send",
                ],
                Some(pasado),
            ),
        );
        caps.insert(
            CapabilityType::Calendar,
            cap_config(
                server.port,
                &[
                    "offline_access",
                    "https://graph.microsoft.com/Calendars.Read",
                ],
                Some(pasado),
            ),
        );
        let id = seed(uid, Account::new("Trabajo", "microsoft", caps), "rt-0");
        // El token del canje, el que hoy es «el único de la cuenta». Vale para un
        // solo recurso, así que ni el correo ni Graph pueden reusarlo.
        SecretStore::store_secret(uid, &id, "access", "token-del-canje").unwrap();

        let correo = get_valid_access_token(uid, &id, &CapabilityType::Email)
            .await
            .unwrap();
        let calendario = get_valid_access_token(uid, &id, &CapabilityType::Calendar)
            .await
            .unwrap();

        // Ninguno reusa el token por cuenta del canje.
        assert_ne!(correo, "token-del-canje");
        assert_ne!(calendario, "token-del-canje");

        // Cada token vive bajo la clave de su recurso.
        assert_eq!(
            SecretStore::get_secret(uid, &id, "access:email").unwrap(),
            correo
        );
        assert_eq!(
            SecretStore::get_secret(uid, &id, "access:calendar").unwrap(),
            calendario
        );
        // El del correo no se reusó para Graph.
        assert_ne!(correo, calendario);

        // Mínimo privilegio: el correo pidió sólo lo de outlook y el calendario
        // sólo lo de graph, nunca los del otro recurso.
        let pedidos = server.pedidos.lock().unwrap().clone();
        assert_eq!(pedidos.len(), 2, "un canje por recurso: {pedidos:?}");
        assert!(
            pedidos[0].contains("outlook.office.com")
                && !pedidos[0].contains("graph.microsoft.com"),
            "el correo pidió alcances de Graph: {pedidos:?}"
        );
        assert!(
            pedidos[1].contains("graph.microsoft.com")
                && !pedidos[1].contains("outlook.office.com"),
            "el calendario pidió alcances de outlook: {pedidos:?}"
        );
    }

    /// El caso de no-regresión **real**: un proveedor **sin alcances** —una
    /// contraseña de aplicación estilo Nextcloud— sigue con **un token por
    /// cuenta**, bajo la clave de siempre `access` y compartido entre sus
    /// capacidades. Sin alcances no hay host, así que no hay recurso que partir:
    /// la clave nunca se vuelve `access:HOST`.
    ///
    /// Antes esta prueba usaba dos URL del mismo dominio (`api.example.test/...`),
    /// que caen igual en «un solo recurso» pero no demuestran el caso que de
    /// verdad no cambia —el que no tiene alcances ni vencimiento—, y daba
    /// confianza falsa.
    #[tokio::test]
    async fn un_proveedor_sin_alcances_sigue_con_un_token_por_cuenta() {
        let _guard = TOKEN_TEST_LOCK.lock().await;
        let _root = set_test_root();
        // Un servidor de token igual: lo que esta prueba exige es que **nunca** se
        // le pida nada, porque una contraseña de aplicación no se refresca.
        let server = fake_token(false).await;
        let uid = 900_002;

        // Sin alcances y sin vencimiento: así se guarda una contraseña de
        // aplicación de Nextcloud, que vale hasta que se revoque.
        let mut caps = HashMap::new();
        caps.insert(CapabilityType::Calendar, cap_config(server.port, &[], None));
        caps.insert(CapabilityType::Contacts, cap_config(server.port, &[], None));
        let id = seed(uid, Account::new("Nube", "custom", caps), "rt-0");
        // La contraseña de aplicación, bajo la clave por cuenta de siempre.
        SecretStore::store_secret(uid, &id, "access", "clave-de-app").unwrap();

        let calendario = get_valid_access_token(uid, &id, &CapabilityType::Calendar)
            .await
            .unwrap();
        let contactos = get_valid_access_token(uid, &id, &CapabilityType::Contacts)
            .await
            .unwrap();

        // Las dos capacidades comparten el único token de la cuenta, tal cual.
        assert_eq!(calendario, "clave-de-app");
        assert_eq!(calendario, contactos);
        assert_eq!(
            SecretStore::get_secret(uid, &id, "access").unwrap(),
            calendario
        );
        // No se refrescó ni una vez: una contraseña de aplicación no tiene
        // vencimiento, así que el token se entrega sin tocar la red.
        assert_eq!(
            server.pedidos.lock().unwrap().len(),
            0,
            "una contraseña de aplicación no debe refrescarse"
        );
    }

    /// Un refresco fallido devuelve error y **no** entrega el token viejo cacheado
    /// del recurso: entregarlo sería dar por bueno algo que el servidor ya rechaza.
    #[tokio::test]
    async fn un_refresh_fallido_no_devuelve_un_token_viejo() {
        let _guard = TOKEN_TEST_LOCK.lock().await;
        let _root = set_test_root();
        let server = fake_token(true).await;
        let uid = 900_003;

        let pasado = Utc::now() - chrono::Duration::hours(1);
        let mut caps = HashMap::new();
        caps.insert(
            CapabilityType::Email,
            cap_config(
                server.port,
                &[
                    "offline_access",
                    "https://outlook.office.com/IMAP.AccessAsUser.All",
                ],
                Some(pasado),
            ),
        );
        caps.insert(
            CapabilityType::Calendar,
            cap_config(
                server.port,
                &[
                    "offline_access",
                    "https://graph.microsoft.com/Calendars.Read",
                ],
                Some(pasado),
            ),
        );
        let id = seed(uid, Account::new("Trabajo", "microsoft", caps), "rt-0");
        // Un token viejo cacheado para Graph, vencido: no debe entregarse.
        SecretStore::store_secret(uid, &id, "access:calendar", "token-viejo").unwrap();

        let resultado = get_valid_access_token(uid, &id, &CapabilityType::Calendar).await;

        assert!(
            matches!(resultado, Err(TokenError::Revoked(_))),
            "un invalid_grant es reconexión, no token viejo: {resultado:?}"
        );
        // El token viejo quedó donde estaba, pero no se devolvió como válido.
        assert_eq!(
            SecretStore::get_secret(uid, &id, "access:calendar").unwrap(),
            "token-viejo"
        );
    }

    /// Un endpoint de token que **rota el refresh_token en cada uso** y rechaza el
    /// reuso del viejo, como hace Microsoft AAD (el refresh es de un solo uso).
    ///
    /// Arranca con `rt-0` como único refresh válido. Cada canje exitoso emite un
    /// access nuevo (`tok-{n}`) y rota el refresh válido a `rt-{n}`; el refresh
    /// anterior deja de servir. Un canje que llega con un refresh que ya no es el
    /// vigente recibe `invalid_grant`, que es con lo que un proveedor dice que la
    /// autorización ya no vale. Registra, en orden, el `refresh_token` que recibió
    /// cada canje: así la prueba ve si el segundo refresco usó el token ya rotado
    /// (serializado) o el viejo (carrera).
    struct FakeRotatingToken {
        port: u16,
        refreshes: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
        _handle: tokio::task::JoinHandle<()>,
    }

    async fn fake_rotating_token() -> FakeRotatingToken {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let escucha = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = escucha.local_addr().unwrap().port();
        let refreshes = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let registro = refreshes.clone();

        let handle = tokio::spawn(async move {
            let mut valido = "rt-0".to_string();
            let mut n = 0u32;
            while let Ok((mut flujo, _)) = escucha.accept().await {
                let mut datos = Vec::new();
                let mut buf = [0u8; 1024];
                let mut total: Option<usize> = None;
                loop {
                    match flujo.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(k) => datos.extend_from_slice(&buf[..k]),
                    }
                    if total.is_none() {
                        if let Some(pos) = headers_end(&datos) {
                            total = Some(pos + 4 + content_length(&datos[..pos]));
                        }
                    }
                    if total.is_some_and(|t| datos.len() >= t) {
                        break;
                    }
                }

                let cuerpo = headers_end(&datos)
                    .map(|pos| datos[pos + 4..].to_vec())
                    .unwrap_or_default();
                let recibido = url::form_urlencoded::parse(&cuerpo)
                    .find(|(clave, _)| clave == "refresh_token")
                    .map(|(_, valor)| valor.into_owned())
                    .unwrap_or_default();
                registro.lock().unwrap().push(recibido.clone());

                let respuesta = if recibido == valido {
                    n += 1;
                    valido = format!("rt-{n}");
                    let cuerpo = format!(
                        "{{\"access_token\":\"tok-{n}\",\"token_type\":\"bearer\",\
                         \"expires_in\":3600,\"refresh_token\":\"rt-{n}\"}}"
                    );
                    format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\
                         content-length: {}\r\nconnection: close\r\n\r\n{cuerpo}",
                        cuerpo.len()
                    )
                } else {
                    // Reuso de un refresh ya rotado: es la carrera que el candado
                    // por cuenta evita.
                    let cuerpo =
                        r#"{"error":"invalid_grant","error_description":"refresh ya usado"}"#;
                    format!(
                        "HTTP/1.1 400 Bad Request\r\ncontent-type: application/json\r\n\
                         content-length: {}\r\nconnection: close\r\n\r\n{cuerpo}",
                        cuerpo.len()
                    )
                };
                let _ = flujo.write_all(respuesta.as_bytes()).await;
                let _ = flujo.flush().await;
            }
        });

        FakeRotatingToken {
            port,
            refreshes,
            _handle: handle,
        }
    }

    /// **El corazón de H1.** Dos recursos de la **misma** cuenta piden su token a
    /// la vez contra un proveedor que rota el refresh en cada uso (uso único) y
    /// rechaza el reuso. Es lo que pasa al abrir sesión: el cliente de correo
    /// (`outlook.office.com`) y el de calendario (`graph.microsoft.com`) de una
    /// cuenta de Microsoft arrancan juntos, los dos leen el `refresh` compartido y
    /// los dos lo quieren canjear.
    ///
    /// Con el candado por cuenta, los dos refrescos se serializan: el primero rota
    /// `rt-0` → `rt-1` y lo persiste, y el segundo lee ya `rt-1`. Los dos resuelven,
    /// cada recurso queda con su token, y la cuenta **no** queda revocada.
    ///
    /// Sin el candado (revertido), los dos leen `rt-0` antes de que ninguno
    /// persista, el primero lo rota y el segundo llega con el viejo → `invalid_grant`
    /// → `Revoked`: una cuenta sana mandada a reautenticar, la denegación de
    /// servicio que H1 cierra. Verificado en rojo quitando el candado de
    /// `get_valid_access_token`: el calendario vuelve `Err(Revoked)` y los refresh
    /// registrados son `["rt-0", "rt-0"]` (los dos reusaron el viejo).
    #[tokio::test]
    async fn dos_recursos_concurrentes_no_revocan_la_cuenta_con_refresh_rotatorio() {
        let _guard = TOKEN_TEST_LOCK.lock().await;
        let _root = set_test_root();
        let server = fake_rotating_token().await;
        let uid = 900_005;

        let pasado = Utc::now() - chrono::Duration::hours(1);
        let mut caps = HashMap::new();
        caps.insert(
            CapabilityType::Email,
            cap_config(
                server.port,
                &[
                    "offline_access",
                    "https://outlook.office.com/IMAP.AccessAsUser.All",
                ],
                Some(pasado),
            ),
        );
        caps.insert(
            CapabilityType::Calendar,
            cap_config(
                server.port,
                &[
                    "offline_access",
                    "https://graph.microsoft.com/Calendars.Read",
                ],
                Some(pasado),
            ),
        );
        let id = seed(uid, Account::new("Trabajo", "microsoft", caps), "rt-0");

        // Los dos recursos a la vez, como al abrir la sesión.
        let (correo, calendario) = tokio::join!(
            get_valid_access_token(uid, &id, &CapabilityType::Email),
            get_valid_access_token(uid, &id, &CapabilityType::Calendar),
        );

        // Ninguno quedó revocado: los dos resolvieron.
        let correo = correo.expect("el correo no debe quedar revocado por la carrera");
        let calendario = calendario.expect("el calendario no debe quedar revocado por la carrera");

        // Cada recurso con su propio token, bajo su clave.
        assert_ne!(correo, calendario);
        assert_eq!(
            SecretStore::get_secret(uid, &id, "access:email").unwrap(),
            correo
        );
        assert_eq!(
            SecretStore::get_secret(uid, &id, "access:calendar").unwrap(),
            calendario
        );

        // La prueba de que se serializó: el segundo canje llegó con el refresh ya
        // rotado por el primero, no con el viejo. Sin candado serían `["rt-0","rt-0"]`.
        let refreshes = server.refreshes.lock().unwrap().clone();
        assert_eq!(
            refreshes,
            vec!["rt-0".to_string(), "rt-1".to_string()],
            "los refrescos no se serializaron: {refreshes:?}"
        );

        // Y el refresh rotado final quedó persistido para la próxima vez.
        assert_eq!(
            SecretStore::get_secret(uid, &id, "refresh").unwrap(),
            "rt-2"
        );
    }

    /// El split de Google **funciona de verdad**: una cuenta con correo por
    /// `mail.google.com` y calendario por `www.googleapis.com` se parte en **dos**
    /// tokens por capacidad, los dos válidos, cada uno cacheado bajo su `access:CAP`
    /// y pidiendo sólo los alcances de su capacidad. Google emite tokens de alcance
    /// completo y no rota el refresh, así que los dos recursos conviven sin 401 ni
    /// re-consentimiento.
    ///
    /// La prueba vieja de recurso usaba hosts de un solo dominio y daba confianza
    /// falsa sobre Google. Verificado en rojo volviendo `resource_plan` a una sola
    /// clave `access`: entonces nunca se escribe `access:email` ni
    /// `access:calendar` —las dos capacidades se pisan bajo `access`— y los
    /// `get_secret` de esas claves hacen fallar la prueba.
    #[tokio::test]
    async fn una_cuenta_de_google_se_parte_en_dos_tokens_por_capacidad() {
        let _guard = TOKEN_TEST_LOCK.lock().await;
        let _root = set_test_root();
        // Google no rota el refresh: el endpoint común, que emite un token nuevo por
        // canje sin rechazar nada, lo modela bien.
        let server = fake_token(false).await;
        let uid = 900_006;

        let pasado = Utc::now() - chrono::Duration::hours(1);
        let mut caps = HashMap::new();
        caps.insert(
            CapabilityType::Email,
            cap_config(server.port, &["https://mail.google.com/"], Some(pasado)),
        );
        caps.insert(
            CapabilityType::Calendar,
            cap_config(
                server.port,
                &["https://www.googleapis.com/auth/calendar"],
                Some(pasado),
            ),
        );
        let id = seed(uid, Account::new("Personal", "google", caps), "rt-0");
        // El token del canje, como lo tiene una cuenta ya conectada: vale para un
        // solo recurso, así que ni el correo ni el calendario pueden reusarlo.
        SecretStore::store_secret(uid, &id, "access", "token-del-canje").unwrap();

        let correo = get_valid_access_token(uid, &id, &CapabilityType::Email)
            .await
            .unwrap();
        let calendario = get_valid_access_token(uid, &id, &CapabilityType::Calendar)
            .await
            .unwrap();

        // Dos tokens distintos, ninguno el del canje.
        assert_ne!(correo, "token-del-canje");
        assert_ne!(calendario, "token-del-canje");
        assert_ne!(correo, calendario);

        // Cada uno bajo la clave de su capacidad: el split se escribió de verdad.
        assert_eq!(
            SecretStore::get_secret(uid, &id, "access:email").unwrap(),
            correo
        );
        assert_eq!(
            SecretStore::get_secret(uid, &id, "access:calendar").unwrap(),
            calendario
        );

        // Mínimo privilegio: cada capacidad pidió sólo sus alcances.
        let pedidos = server.pedidos.lock().unwrap().clone();
        assert_eq!(pedidos.len(), 2, "un canje por capacidad: {pedidos:?}");
        assert!(
            pedidos[0].contains("mail.google.com") && !pedidos[0].contains("googleapis.com/auth"),
            "el correo pidió alcances que no son suyos: {pedidos:?}"
        );
        assert!(
            pedidos[1].contains("www.googleapis.com") && !pedidos[1].contains("mail.google.com"),
            "el calendario pidió alcances que no son suyos: {pedidos:?}"
        );
    }

    /// Doble chequeo, misma capacidad, concurrente: dos llamadores de la **misma**
    /// capacidad (calendario de Microsoft) piden a la vez con la caché vencida. El
    /// primero toma el candado y refresca; el segundo espera, y al tomar el candado
    /// **recarga de disco y re-mira la caché** —que el primero acaba de dejar
    /// vigente— y entrega ese token sin un segundo canje.
    ///
    /// Es el borde que cubre el doble chequeo (la recarga tras tomar el candado).
    /// Verificado en rojo quitando ese segundo `token_cacheado_vigente` de
    /// `get_valid_access_token`: el segundo llamador refresca igual —dos canjes— y
    /// los dos tokens dejan de coincidir.
    #[tokio::test]
    async fn el_segundo_llamador_de_la_misma_capacidad_reusa_lo_que_persistio_el_primero() {
        let _guard = TOKEN_TEST_LOCK.lock().await;
        let _root = set_test_root();
        let server = fake_token(false).await;
        let uid = 900_007;

        let pasado = Utc::now() - chrono::Duration::hours(1);
        let mut caps = HashMap::new();
        caps.insert(
            CapabilityType::Email,
            cap_config(server.port, CORREO, Some(pasado)),
        );
        caps.insert(
            CapabilityType::Calendar,
            cap_config(server.port, GRAPH, Some(pasado)),
        );
        let id = seed(uid, Account::new("Trabajo", "microsoft", caps), "rt-0");
        SecretStore::store_secret(uid, &id, "access", "token-del-canje").unwrap();

        // Dos pedidos del calendario a la vez.
        let (uno, otro) = tokio::join!(
            get_valid_access_token(uid, &id, &CapabilityType::Calendar),
            get_valid_access_token(uid, &id, &CapabilityType::Calendar),
        );
        let uno = uno.unwrap();
        let otro = otro.unwrap();

        // El segundo salió de la caché que dejó el primero: mismo token.
        assert_eq!(uno, otro);
        assert_eq!(
            SecretStore::get_secret(uid, &id, "access:calendar").unwrap(),
            uno
        );
        // Un solo canje: el doble chequeo le ahorró el segundo.
        assert_eq!(
            server.pedidos.lock().unwrap().len(),
            1,
            "el doble chequeo no evitó el segundo canje: {:?}",
            server.pedidos.lock().unwrap()
        );
    }

    /// Seguridad (mínimo privilegio): `GetAccessToken` autoriza al llamador por **una**
    /// capacidad. Un programa con permiso sólo para el calendario no puede recibir
    /// un bearer que también sirva para los contactos, aunque los dos vivan en el
    /// mismo host (`graph.microsoft.com`).
    ///
    /// Verificado en rojo con `resource_plan` agrupando por host: el canje del
    /// calendario pedía la unión de Graph (`Calendars.Read` + `Contacts.Read`), el
    /// token se guardaba bajo `access:graph.microsoft.com` y se compartía con los
    /// contactos.
    #[tokio::test]
    async fn el_token_de_calendario_no_lleva_los_alcances_de_contactos() {
        let _guard = TOKEN_TEST_LOCK.lock().await;
        let _root = set_test_root();
        let server = fake_token(false).await;
        let uid = 900_008;

        let pasado = Utc::now() - chrono::Duration::hours(1);
        let contactos_graph = &[
            "offline_access",
            "https://graph.microsoft.com/Contacts.Read",
        ];
        let mut caps = HashMap::new();
        caps.insert(
            CapabilityType::Email,
            cap_config(server.port, CORREO, Some(pasado)),
        );
        caps.insert(
            CapabilityType::Calendar,
            cap_config(server.port, GRAPH, Some(pasado)),
        );
        caps.insert(
            CapabilityType::Contacts,
            cap_config(server.port, contactos_graph, Some(pasado)),
        );
        let id = seed(uid, Account::new("Trabajo", "microsoft", caps), "rt-0");
        SecretStore::store_secret(uid, &id, "access", "token-del-canje").unwrap();

        let calendario = get_valid_access_token(uid, &id, &CapabilityType::Calendar)
            .await
            .unwrap();

        // El canje del calendario pidió sólo sus alcances: nada de contactos.
        {
            let pedidos = server.pedidos.lock().unwrap();
            assert_eq!(pedidos.len(), 1, "un canje: {pedidos:?}");
            assert!(
                pedidos[0].contains("Calendars.Read"),
                "el calendario no pidió su alcance: {pedidos:?}"
            );
            assert!(
                !pedidos[0].contains("Contacts.Read"),
                "el token de calendario lleva el alcance de contactos: {pedidos:?}"
            );
        }
        // Vive bajo la clave de su capacidad, no bajo una de host compartida.
        assert_eq!(
            SecretStore::get_secret(uid, &id, "access:calendar").unwrap(),
            calendario
        );
        assert!(SecretStore::get_secret(uid, &id, "access:graph.microsoft.com").is_err());

        // Los contactos reciben un token propio, con sus alcances y no los del calendario.
        let contactos = get_valid_access_token(uid, &id, &CapabilityType::Contacts)
            .await
            .unwrap();
        assert_ne!(
            contactos, calendario,
            "calendario y contactos comparten token"
        );
        assert_eq!(
            SecretStore::get_secret(uid, &id, "access:contacts").unwrap(),
            contactos
        );
        let pedidos = server.pedidos.lock().unwrap();
        assert_eq!(pedidos.len(), 2, "un canje por capacidad: {pedidos:?}");
        assert!(
            pedidos[1].contains("Contacts.Read") && !pedidos[1].contains("Calendars.Read"),
            "el token de contactos lleva alcances que no son suyos: {pedidos:?}"
        );
    }

    /// alcances que no son URL —`offline_access`, `openid`— no aportan host y se
    /// descartan: están para pedir el refresh_token y la identidad, no apuntan a
    /// ningún servicio.
    #[test]
    fn el_recurso_sale_del_host_de_los_alcances() {
        let correo = vec![
            "offline_access".to_string(),
            "https://outlook.office.com/IMAP.AccessAsUser.All".to_string(),
            "https://outlook.office.com/SMTP.Send".to_string(),
        ];
        assert_eq!(resource_of(&correo).as_deref(), Some("outlook.office.com"));

        let graph = vec![
            "offline_access".to_string(),
            "openid".to_string(),
            "https://graph.microsoft.com/Calendars.Read".to_string(),
        ];
        assert_eq!(resource_of(&graph).as_deref(), Some("graph.microsoft.com"));
    }

    /// Casos borde del parseo de alcances.
    #[test]
    fn el_parseo_de_alcances_descarta_lo_que_no_es_url() {
        // Una contraseña de aplicación no tiene alcances: sin recurso.
        assert_eq!(resource_of(&[]), None);

        // Los alcances que no son URL —solos o mezclados— no aportan host:
        // `offline_access` pide el refresh_token y `openid` la identidad, pero
        // ninguno apunta a un servicio.
        assert_eq!(resource_of(&["offline_access".to_string()]), None);
        assert_eq!(resource_of(&["openid".to_string()]), None);
        assert_eq!(
            resource_of(&["offline_access".to_string(), "openid".to_string()]),
            None
        );

        // Mezclados con una URL, sólo cuenta el host de la URL.
        assert_eq!(
            resource_of(&[
                "openid".to_string(),
                "offline_access".to_string(),
                "https://graph.microsoft.com/Calendars.Read".to_string(),
            ])
            .as_deref(),
            Some("graph.microsoft.com")
        );

        // Varios hosts distintos: ordenados y sin repetir, para que la clave de
        // caché sea la misma vengan como vengan los alcances.
        assert_eq!(
            resource_of(&[
                "https://outlook.office.com/IMAP.AccessAsUser.All".to_string(),
                "https://graph.microsoft.com/Calendars.Read".to_string(),
                "https://graph.microsoft.com/Contacts.Read".to_string(),
            ])
            .as_deref(),
            Some("graph.microsoft.com,outlook.office.com")
        );
    }

    /// Seguridad (S2): en una cuenta con token por capacidad, una capacidad sin
    /// alcances no se refresca: sin alcances el proveedor devolvería el token amplio
    /// del canje bajo la clave de esa capacidad.
    #[tokio::test]
    async fn una_capacidad_sin_alcances_en_cuenta_multi_no_canjea_token() {
        let _guard = TOKEN_TEST_LOCK.lock().await;
        let _root = set_test_root();
        let server = fake_token(false).await;
        let uid = 900_020;

        let pasado = Utc::now() - chrono::Duration::hours(1);
        let mut caps = HashMap::new();
        caps.insert(
            CapabilityType::Email,
            cap_config(server.port, CORREO, Some(pasado)),
        );
        caps.insert(
            CapabilityType::Calendar,
            cap_config(server.port, GRAPH, Some(pasado)),
        );
        caps.insert(
            CapabilityType::Contacts,
            cap_config(server.port, &[], Some(pasado)),
        );
        let id = seed(uid, Account::new("Trabajo", "microsoft", caps), "rt-0");

        let r = get_valid_access_token(uid, &id, &CapabilityType::Contacts).await;

        assert!(
            matches!(r, Err(TokenError::Failed(_))),
            "una capacidad sin alcances obtuvo token: {r:?}"
        );
        assert!(
            server.pedidos.lock().unwrap().is_empty(),
            "se hizo un canje para una capacidad sin alcances"
        );
    }

    /// La guarda no afecta a la cuenta de una sola capacidad sin alcances (una
    /// contraseña de aplicación): ahí no hay partición por capacidad.
    #[tokio::test]
    async fn una_cuenta_de_una_capacidad_sin_alcances_sigue_obteniendo_token() {
        let _guard = TOKEN_TEST_LOCK.lock().await;
        let _root = set_test_root();
        let server = fake_token(false).await;
        let uid = 900_021;

        let pasado = Utc::now() - chrono::Duration::hours(1);
        let mut caps = HashMap::new();
        caps.insert(
            CapabilityType::Email,
            cap_config(server.port, &[], Some(pasado)),
        );
        let id = seed(uid, Account::new("Unica", "microsoft", caps), "rt-0");

        let r = get_valid_access_token(uid, &id, &CapabilityType::Email).await;

        assert!(r.is_ok(), "la cuenta de una capacidad dejó de andar: {r:?}");
    }

    /// El primer refresh de una capacidad borra la clave legada por recurso
    /// (`access:graph.microsoft.com`) que escribía la versión anterior.
    #[tokio::test]
    async fn el_refresh_borra_la_clave_legada_por_recurso() {
        let _guard = TOKEN_TEST_LOCK.lock().await;
        let _root = set_test_root();
        let server = fake_token(false).await;
        let uid = 900_022;

        let pasado = Utc::now() - chrono::Duration::hours(1);
        let mut caps = HashMap::new();
        caps.insert(
            CapabilityType::Email,
            cap_config(server.port, CORREO, Some(pasado)),
        );
        caps.insert(
            CapabilityType::Calendar,
            cap_config(server.port, GRAPH, Some(pasado)),
        );
        let id = seed(uid, Account::new("Trabajo", "microsoft", caps), "rt-0");
        SecretStore::store_secret(
            uid,
            &id,
            "access:graph.microsoft.com",
            "token-viejo-por-host",
        )
        .unwrap();

        get_valid_access_token(uid, &id, &CapabilityType::Calendar)
            .await
            .unwrap();

        assert!(
            SecretStore::get_secret(uid, &id, "access:graph.microsoft.com").is_err(),
            "la clave legada por recurso sigue en el almacén"
        );
        assert!(SecretStore::get_secret(uid, &id, "access:calendar").is_ok());
    }

    /// Un scope cuyo host coincide con el id de una capacidad (`https://calendar/read`)
    /// hace que `resource_of` dé `calendar`: `access:calendar` es la clave VIVA de
    /// esa capacidad, no una legada, y la limpieza no puede borrar el token que
    /// acaba de guardar.
    #[tokio::test]
    async fn el_refresh_no_borra_el_token_vivo_cuando_el_recurso_coincide_con_la_capacidad() {
        let _guard = TOKEN_TEST_LOCK.lock().await;
        let _root = set_test_root();
        let server = fake_token(false).await;
        let uid = 900_023;

        let pasado = Utc::now() - chrono::Duration::hours(1);
        let host_calendar: &[&str] = &["offline_access", "https://calendar/read"];
        let mut caps = HashMap::new();
        caps.insert(
            CapabilityType::Email,
            cap_config(server.port, CORREO, Some(pasado)),
        );
        caps.insert(
            CapabilityType::Calendar,
            cap_config(server.port, host_calendar, Some(pasado)),
        );
        let id = seed(uid, Account::new("Trabajo", "microsoft", caps), "rt-0");

        let token = get_valid_access_token(uid, &id, &CapabilityType::Calendar)
            .await
            .unwrap();

        assert_eq!(
            SecretStore::get_secret(uid, &id, "access:calendar").unwrap(),
            token,
            "la limpieza de la clave legada borró el token vivo de la capacidad"
        );
    }

    fn cuenta_con(caps: &[(CapabilityType, &[&str])]) -> Account {
        let capabilities = caps
            .iter()
            .map(|(cap, scopes)| (*cap, cap_config(1, scopes, None)))
            .collect();
        Account::new("Cuenta", "microsoft", capabilities)
    }

    const CORREO: &[&str] = &[
        "offline_access",
        "https://outlook.office.com/IMAP.AccessAsUser.All",
    ];
    const GRAPH: &[&str] = &[
        "offline_access",
        "https://graph.microsoft.com/Calendars.Read",
    ];

    /// `vasak-accounts#106`: el `access` del canje sólo es huérfano en una cuenta
    /// cuyas capacidades piden alcances distintos (token por capacidad).
    #[test]
    fn el_access_del_canje_es_huerfano_cuando_los_alcances_difieren() {
        // Dos recursos, todos con host: huérfano.
        let multi = cuenta_con(&[
            (CapabilityType::Email, CORREO),
            (CapabilityType::Calendar, GRAPH),
        ]);
        assert!(resource_plan(&multi, &CapabilityType::Email).orphan_access_removable);
        assert!(resource_plan(&multi, &CapabilityType::Calendar).orphan_access_removable);

        // Alcances distintos en cada capacidad, incluida una sin host
        // (`offline_access`, `openid`): cada una guarda su `access:CAP`, así que
        // ninguna se sirve del `access` amplio del canje y se puede borrar.
        let con_none = cuenta_con(&[
            (CapabilityType::Email, CORREO),
            (CapabilityType::Calendar, GRAPH),
            (CapabilityType::Contacts, &["offline_access", "openid"]),
        ]);
        for cap in [
            CapabilityType::Email,
            CapabilityType::Calendar,
            CapabilityType::Contacts,
        ] {
            assert!(
                resource_plan(&con_none, &cap).orphan_access_removable,
                "{cap:?} se serviría del access amplio del canje"
            );
        }

        // Un solo recurso: el `access` es el token de la cuenta.
        let single = cuenta_con(&[
            (CapabilityType::Calendar, GRAPH),
            (CapabilityType::Contacts, GRAPH),
        ]);
        assert!(!resource_plan(&single, &CapabilityType::Calendar).orphan_access_removable);

        // Sin alcances (contraseña de aplicación): tampoco.
        let sin_alcances = cuenta_con(&[(CapabilityType::Calendar, &[])]);
        assert!(!resource_plan(&sin_alcances, &CapabilityType::Calendar).orphan_access_removable);
    }

    /// Persiste un token fresco para `capability` de una cuenta sembrada con
    /// `access = canje`, y devuelve el id para mirar el almacén.
    fn persistir_con_canje(
        uid: u32,
        caps: &[(CapabilityType, &[&str])],
        capability: CapabilityType,
    ) -> String {
        let id = seed(uid, cuenta_con(caps), "rt-0");
        SecretStore::store_secret(uid, &id, "access", "token-del-canje").unwrap();
        let (cuenta, _, plan) = cargar_plan(uid, &id, &capability).unwrap();
        let frescos = FreshTokens {
            access: "token-fresco".into(),
            refresh: Some("rt-1".into()),
            expires_at: Some(Utc::now() + chrono::Duration::hours(1)),
        };
        persistir(uid, &cuenta, &plan, &frescos).unwrap();
        id
    }

    /// `vasak-accounts#106`: tras guardar el token del recurso, el `access` de
    /// alcance amplio del canje se borra; el del recurso y el refresh quedan.
    #[tokio::test]
    async fn persistir_en_multi_recurso_borra_el_access_huerfano_del_canje() {
        let _guard = TOKEN_TEST_LOCK.lock().await;
        let _root = set_test_root();
        let uid = 900_101;

        let id = persistir_con_canje(
            uid,
            &[
                (CapabilityType::Email, CORREO),
                (CapabilityType::Calendar, GRAPH),
            ],
            CapabilityType::Calendar,
        );

        assert!(
            SecretStore::get_secret(uid, &id, "access").is_err(),
            "el access del canje sigue en disco"
        );
        assert_eq!(
            SecretStore::get_secret(uid, &id, "access:calendar").unwrap(),
            "token-fresco"
        );
        assert_eq!(
            SecretStore::get_secret(uid, &id, "refresh").unwrap(),
            "rt-1"
        );
    }

    /// Control: en una cuenta de un solo recurso el `access` **es** el token de
    /// la cuenta y no se toca.
    #[tokio::test]
    async fn persistir_en_un_solo_recurso_conserva_el_access() {
        let _guard = TOKEN_TEST_LOCK.lock().await;
        let _root = set_test_root();
        let uid = 900_102;

        let id = persistir_con_canje(
            uid,
            &[
                (CapabilityType::Calendar, GRAPH),
                (CapabilityType::Contacts, GRAPH),
            ],
            CapabilityType::Calendar,
        );

        assert_eq!(
            SecretStore::get_secret(uid, &id, "access").unwrap(),
            "token-fresco"
        );
    }

    /// Con una capacidad sin host (`offline_access` solo) la cuenta tiene alcances
    /// distintos, así que se guarda un token por capacidad y el `access` amplio del
    /// canje se borra: ya no se sirve a nadie (antes la capacidad sin host se
    /// servía de él, con la unión de todos los alcances).
    #[tokio::test]
    async fn persistir_con_una_capacidad_sin_host_borra_el_access_amplio() {
        let _guard = TOKEN_TEST_LOCK.lock().await;
        let _root = set_test_root();
        let uid = 900_103;

        let id = persistir_con_canje(
            uid,
            &[
                (CapabilityType::Email, CORREO),
                (CapabilityType::Calendar, GRAPH),
                (CapabilityType::Contacts, &["offline_access"]),
            ],
            CapabilityType::Calendar,
        );

        assert!(
            SecretStore::get_secret(uid, &id, "access").is_err(),
            "quedó el access amplio del canje, que sobre-autorizaría"
        );
        assert_eq!(
            SecretStore::get_secret(uid, &id, "access:calendar").unwrap(),
            "token-fresco"
        );
    }

    /// Siembra una cuenta vencida de dos capacidades con `refresh_*` dados y
    /// devuelve el id. `por_capacidad` es lo que se guarda bajo `refresh:calendar`;
    /// `legado` lo que queda bajo `refresh`. Sólo se guardan los que vienen.
    fn seed_vencida(
        uid: u32,
        port: u16,
        caps: &[(CapabilityType, &[&str])],
        legado: &str,
        por_capacidad: Option<&str>,
    ) -> String {
        let pasado = Utc::now() - chrono::Duration::hours(1);
        let capabilities = caps
            .iter()
            .map(|(cap, scopes)| (*cap, cap_config(port, scopes, Some(pasado))))
            .collect();
        let id = seed(
            uid,
            Account::new("Cuenta", "microsoft", capabilities),
            legado,
        );
        if let Some(rt) = por_capacidad {
            SecretStore::store_secret(uid, &id, "refresh:calendar", rt).unwrap();
        }
        id
    }

    /// Consentimiento por capacidad, ruta de lectura: una cuenta multi con
    /// `refresh:CAP` se renueva con ESE refresh y el rotado vuelve a esa clave.
    ///
    /// El `refresh` legado queda con un valor que el proveedor rechaza: si el
    /// código lo leyera (como antes de este cambio), el canje volvería
    /// `invalid_grant` y el refresh de la capacidad no se tocaría.
    #[tokio::test]
    async fn una_cuenta_multi_renueva_con_el_refresh_de_su_capacidad() {
        let _guard = TOKEN_TEST_LOCK.lock().await;
        let _root = set_test_root();
        let server = fake_rotating_token().await;
        let uid = 900_201;

        let id = seed_vencida(
            uid,
            server.port,
            &[
                (CapabilityType::Email, CORREO),
                (CapabilityType::Calendar, GRAPH),
            ],
            "rt-legado-invalido",
            Some("rt-0"),
        );

        let token = get_valid_access_token(uid, &id, &CapabilityType::Calendar)
            .await
            .expect("tiene que renovar con refresh:calendar");

        assert_eq!(
            server.refreshes.lock().unwrap().clone(),
            vec!["rt-0".to_string()],
            "el canje no usó el refresh de la capacidad"
        );
        assert_eq!(
            SecretStore::get_secret(uid, &id, "access:calendar").unwrap(),
            token
        );
        // El rotado vuelve a la clave de la capacidad...
        assert_eq!(
            SecretStore::get_secret(uid, &id, "refresh:calendar").unwrap(),
            "rt-1"
        );
        // ...y el legado no se pisa.
        assert_eq!(
            SecretStore::get_secret(uid, &id, "refresh").unwrap(),
            "rt-legado-invalido"
        );
    }

    /// Migración: una cuenta multi conectada antes (sin `refresh:CAP`, sólo el
    /// `refresh` amplio) sigue renovando con `refresh` en vez de caerse con «no
    /// hay refresh_token». El rotado queda bajo `refresh`, sin inventar
    /// `refresh:CAP`.
    #[tokio::test]
    async fn una_cuenta_multi_sin_refresh_por_capacidad_cae_al_refresh_legado() {
        let _guard = TOKEN_TEST_LOCK.lock().await;
        let _root = set_test_root();
        let server = fake_rotating_token().await;
        let uid = 900_202;

        let id = seed_vencida(
            uid,
            server.port,
            &[
                (CapabilityType::Email, CORREO),
                (CapabilityType::Calendar, GRAPH),
            ],
            "rt-0",
            None,
        );

        get_valid_access_token(uid, &id, &CapabilityType::Calendar)
            .await
            .expect("la cuenta migrada no puede caerse por no tener refresh:calendar");

        assert_eq!(
            server.refreshes.lock().unwrap().clone(),
            vec!["rt-0".to_string()]
        );
        assert_eq!(
            SecretStore::get_secret(uid, &id, "refresh").unwrap(),
            "rt-1"
        );
        assert!(
            SecretStore::get_secret(uid, &id, "refresh:calendar").is_err(),
            "la migración no debe inventar un refresh por capacidad"
        );
    }

    /// Una cuenta de alcances compartidos (dos capacidades con los mismos) sigue
    /// con un único `refresh`, aunque exista un `refresh:calendar` suelto.
    #[tokio::test]
    async fn una_cuenta_de_alcances_compartidos_sigue_con_un_solo_refresh() {
        let _guard = TOKEN_TEST_LOCK.lock().await;
        let _root = set_test_root();
        let server = fake_rotating_token().await;
        let uid = 900_203;

        let id = seed_vencida(
            uid,
            server.port,
            &[
                (CapabilityType::Calendar, GRAPH),
                (CapabilityType::Contacts, GRAPH),
            ],
            "rt-0",
            Some("rt-ajeno"),
        );

        get_valid_access_token(uid, &id, &CapabilityType::Calendar)
            .await
            .unwrap();

        assert_eq!(
            server.refreshes.lock().unwrap().clone(),
            vec!["rt-0".to_string()],
            "una cuenta compartida debe renovar con `refresh`"
        );
        assert_eq!(
            SecretStore::get_secret(uid, &id, "refresh").unwrap(),
            "rt-1"
        );
        assert_eq!(
            SecretStore::get_secret(uid, &id, "refresh:calendar").unwrap(),
            "rt-ajeno"
        );
    }

    /// Una cuenta de una sola capacidad usa `refresh`.
    #[test]
    fn una_cuenta_de_una_capacidad_usa_la_clave_refresh() {
        let sola = cuenta_con(&[(CapabilityType::Calendar, GRAPH)]);
        assert_eq!(
            resource_plan(&sola, &CapabilityType::Calendar).refresh_key,
            "refresh"
        );

        let multi = cuenta_con(&[
            (CapabilityType::Email, CORREO),
            (CapabilityType::Calendar, GRAPH),
        ]);
        assert_eq!(
            resource_plan(&multi, &CapabilityType::Email).refresh_key,
            "refresh:email"
        );
    }

    // `guardar_secretos_de_oauth` vive en `main.rs`, pero escribe en el almacén
    // real redirigido por `VASAK_ACCOUNTS_TEST_ROOT`, una variable de proceso que
    // estas pruebas ya se disputan con `TOKEN_TEST_LOCK`. Van acá para tomar el
    // mismo candado y no pisarse el directorio con las demás.

    fn grant(
        caps: &[CapabilityType],
        access: &str,
        refresh: &str,
    ) -> crate::pending::CollectedGrant {
        crate::pending::CollectedGrant {
            capabilities: caps.to_vec(),
            tokens: FreshTokens {
                access: access.into(),
                refresh: Some(refresh.into()),
                expires_at: None,
            },
        }
    }

    /// Con varios grants (consentimiento por capacidad) cada capacidad guarda su
    /// par bajo `access:CAP` / `refresh:CAP`, y no queda un `refresh` único.
    #[tokio::test]
    async fn varios_grants_guardan_access_y_refresh_por_capacidad() {
        let _guard = TOKEN_TEST_LOCK.lock().await;
        let _root = set_test_root();
        let uid = 900_301;

        crate::guardar_secretos_de_oauth(
            uid,
            "cuenta-multi",
            &proveedor(),
            &[
                grant(&[CapabilityType::Email], "a-correo", "r-correo"),
                grant(&[CapabilityType::Calendar], "a-cal", "r-cal"),
            ],
        )
        .unwrap();

        let leer = |clave: &str| SecretStore::get_secret(uid, "cuenta-multi", clave);
        assert_eq!(leer("access:email").unwrap(), "a-correo");
        assert_eq!(leer("refresh:email").unwrap(), "r-correo");
        assert_eq!(leer("access:calendar").unwrap(), "a-cal");
        assert_eq!(leer("refresh:calendar").unwrap(), "r-cal");
        assert!(leer("refresh").is_err(), "no puede quedar un refresh único");
        assert!(leer("access").is_err(), "no puede quedar un access único");
    }

    /// Con un solo grant —una capacidad, o varias de alcances compartidos— van
    /// bajo `access` / `refresh`, las claves de siempre.
    #[tokio::test]
    async fn un_solo_grant_guarda_access_y_refresh_sin_sufijo() {
        let _guard = TOKEN_TEST_LOCK.lock().await;
        let _root = set_test_root();
        let uid = 900_302;

        crate::guardar_secretos_de_oauth(
            uid,
            "cuenta-simple",
            &proveedor(),
            &[grant(
                &[CapabilityType::Calendar, CapabilityType::Contacts],
                "a-1",
                "r-1",
            )],
        )
        .unwrap();

        let leer = |clave: &str| SecretStore::get_secret(uid, "cuenta-simple", clave);
        assert_eq!(leer("access").unwrap(), "a-1");
        assert_eq!(leer("refresh").unwrap(), "r-1");
        assert!(leer("refresh:calendar").is_err());
        assert!(leer("refresh:contacts").is_err());
    }
}
