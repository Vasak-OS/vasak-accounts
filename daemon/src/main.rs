mod auth;
mod pending;
mod permissions;
mod polkit;
mod protocols;
mod providers;
mod storage;
use std::collections::HashMap;
use std::sync::Arc;

use tokio::sync::Mutex;

use pending::{Flow, NextcloudFlow, OAuthFlow, PendingAuth, PendingAuths};
use storage::{AccountDatabase, CapabilityType};

use zbus::fdo::DBusProxy;
use zbus::fdo::Error as FdoError;
use zbus::interface;
use zbus::message::Header;
use zbus::names::BusName;
use zbus::object_server::SignalEmitter;

/// Decides whether `caller` may use `capability` on `account_id`.
///
/// The answer comes from `vasak-permissions`, a system service, and no longer
/// from a list inside `accounts.json`. That list lived in the user's own
/// configuration directory: any program running as them could rewrite it and
/// grant itself anything, so it protected nothing.
async fn authorize(
    caller: &auth::PinnedCaller,
    db: &AccountDatabase,
    account_id: &str,
    capability: &str,
) -> zbus::fdo::Result<CapabilityType> {
    // `InvalidArgs` y no `Failed`: un nombre de capacidad mal escrito es un
    // argumento malo, y el cliente que lo mandó puede distinguirlo de un fallo
    // del servicio y arreglarlo.
    let cap: CapabilityType = capability
        .parse()
        .map_err(|e: storage::UnknownCapability| FdoError::InvalidArgs(e.to_string()))?;

    let account = db
        .get(account_id)
        .ok_or_else(|| FdoError::Failed(format!("Cuenta '{account_id}' no encontrada")))?;

    // Named so the dialog can say which account is being asked for.
    let granted = permissions::check(caller.pid, &cap, &account.display_name).await?;

    if !granted {
        tracing::warn!(
            "ACCESS DENIED — PID {} no autorizado para '{}' en cuenta {}",
            caller.pid,
            capability,
            account_id,
        );
        return Err(FdoError::AccessDenied(format!(
            "El programa no tiene permiso para '{capability}' en esta cuenta. \
             Podés cambiarlo en Configuración → Privacidad y seguridad."
        )));
    }

    Ok(cap)
}

/// Estructura principal del servicio AccountManager.
/// Los métodos definidos en el bloque `#[interface]` se exponen como
/// métodos D-Bus en la interfaz `ar.net.vasak.os.AccountManager`.
#[derive(Clone, Default)]
struct AccountManager {
    /// Los flujos de autorización a medio terminar. Sólo en memoria: ver
    /// [`pending`].
    pendientes: Arc<Mutex<PendingAuths>>,

    /// Un candado por usuario que serializa la sección leer → modificar →
    /// guardar de los métodos que escriben.
    ///
    /// Sin esto, dos pedidos del mismo uid —`RegisterAccount` y
    /// `RemoveAccount`, por ejemplo— abren cada uno su propia
    /// [`AccountDatabase`], y el último `save()` pisa la escritura del otro:
    /// la cuenta que agregó el primero desaparece de `accounts.json` sin
    /// ningún error.
    ///
    /// `tokio::sync::Mutex` y no `std::sync::Mutex`: el guard se mantiene a
    /// través de `await` en `RemoveAccount` (la revocación al proveedor tarda
    /// hasta 10 s), y un `std` en ese tramo dejaría un hilo del runtime
    /// esperando un candado que sólo puede soltar un task que necesita ese
    /// mismo hilo.
    ///
    /// Vive en el struct y no en un `LazyLock` global: zbus construye el
    /// objeto una sola vez (`serve_at` en `main`) y lo comparte entre todas
    /// las llamadas, así que el mapa vive tanto como el servicio. `pendientes`
    /// es lo mismo, y mezclar los dos estilos sería peor.
    candados: Arc<Mutex<HashMap<u32, Arc<Mutex<()>>>>>,
}

/// Abre la base del usuario y la carga, que es el arranque de casi todo método.
fn open_db(uid: u32) -> zbus::fdo::Result<AccountDatabase> {
    let mut db = AccountDatabase::for_user(uid)
        .map_err(|e| FdoError::Failed(format!("Error al abrir base de datos: {e}")))?;
    db.load()
        .map_err(|e| FdoError::Failed(format!("Error al cargar cuentas: {e}")))?;
    Ok(db)
}

/// Los nombres de secreto que sólo puede escribir el flujo de autorización.
///
/// `RegisterAccount` es para credenciales que la persona escribe —la contraseña
/// de aplicación de IMAP, por ejemplo—. Un refresh_token o un client_secret no
/// se escriben a mano: salen de `CompleteAuth`, que es el único que sabe con qué
/// proveedor se corresponden y guarda junto a ellos las URLs para renovarlos.
/// Aceptarlos por acá dejaría cuentas OAuth a medio armar, sin la configuración
/// que el motor de refresco necesita, que es exactamente el estado que hacía que
/// una cuenta se muriera en una hora.
const SECRETOS_DE_OAUTH: [&str; 2] = ["refresh", "client_secret"];

/// Las claves de secreto que no pueden aparecer dentro de la **configuración** de
/// una capacidad.
///
/// Simétrico a [`SECRETOS_DE_OAUTH`], pero del otro lado: `GetAccountData`
/// devuelve el config tal cual a cualquier aplicación con permiso de la
/// capacidad, así que un secreto escrito ahí —una `ldap_password`, por ejemplo—
/// quedaría a la vista. Las contraseñas viajan por `secrets_json` bajo la clave
/// `access` y terminan cifradas en `vasak-keyring`, nunca en el config. Para LDAP
/// pre-provisionado la contraseña la pone el catálogo de root, no el llamante.
const SECRETOS_EN_CONFIG: [&str; 1] = ["ldap_password"];

/// Rechaza un secreto escrito dentro de la configuración de una capacidad.
///
/// Simétrico al guard de [`SECRETOS_DE_OAUTH`]: un secreto no puede ir en la
/// configuración, que `GetAccountData` devuelve a cualquier app con permiso. Las
/// contraseñas viajan por `secrets_json` y se cifran en el llavero.
fn reject_secrets_in_config(
    capabilities: &HashMap<CapabilityType, serde_json::Value>,
) -> zbus::fdo::Result<()> {
    for config in capabilities.values() {
        if let Some(obj) = config.as_object() {
            for prohibida in &SECRETOS_EN_CONFIG {
                if obj.contains_key(*prohibida) {
                    return Err(FdoError::InvalidArgs(format!(
                        "'{prohibida}' no puede ir en la configuración: \
                         GetAccountData la devuelve a cualquier app con permiso. \
                         La contraseña viaja en secrets_json bajo 'access' y \
                         queda cifrada en el llavero"
                    )));
                }
            }
        }
    }
    Ok(())
}

/// LDAP pre-provisionado: la contraseña del bind vive en el catálogo de root
/// (`ldap_password`), que la pantalla no puede leer para mandarla en
/// `secrets_json`. Si la cuenta es de un proveedor LDAP del catálogo con
/// contraseña y el llamante no trajo una (`trajo_access`), se copia al llavero
/// bajo la clave `access` —donde el sync la busca—, o la cuenta nunca
/// sincronizaría («la contraseña guardada está vacía»). Devuelve si migró.
fn migrate_ldap_secret(
    directory: &std::path::Path,
    account_id: &str,
    provider: Option<&providers::Provider>,
    trajo_access: bool,
) -> Result<bool, storage::StorageError> {
    if trajo_access {
        return Ok(false);
    }
    let Some(proveedor) = provider.filter(|p| p.kind == providers::ProviderKind::Ldap) else {
        return Ok(false);
    };
    let Some(clave) = proveedor
        .ldap_password
        .as_deref()
        .filter(|c| !c.trim().is_empty())
    else {
        return Ok(false);
    };
    storage::SecretStore::store_secret_in(directory, account_id, "access", clave)?;
    Ok(true)
}

// ---------------------------------------------------------------------------
// Helper: extrae el PID del llamante desde la cabecera D-Bus
// ---------------------------------------------------------------------------

async fn caller_pid_and_uid(
    connection: &zbus::Connection,
    header: &Header<'_>,
) -> zbus::fdo::Result<(u32, u32)> {
    let sender = header
        .sender()
        .ok_or_else(|| FdoError::Failed("Sender no presente en la cabecera".into()))?;

    tracing::debug!("Nombre único del emisor: {}", sender);

    let dbus_proxy = DBusProxy::new(connection)
        .await
        .map_err(|e| FdoError::Failed(format!("Error al crear proxy D-Bus: {}", e)))?;

    let name = BusName::from(sender.clone());
    let pid = dbus_proxy
        .get_connection_unix_process_id(name.clone())
        .await
        .map_err(|e| FdoError::Failed(format!("Error al obtener PID para '{}': {}", sender, e)))?;

    // The daemon serves every session on the machine, so the caller's user is
    // what keeps one person's accounts out of another person's requests.
    let uid = dbus_proxy
        .get_connection_unix_user(name)
        .await
        .map_err(|e| {
            FdoError::Failed(format!("Error al obtener usuario para '{}': {}", sender, e))
        })?;

    Ok((pid, uid))
}

/// Obtiene el PID del llamante y lo **fija con un pidfd** de inmediato, para que
/// el binario resuelto no pueda ser suplantado por reciclado de PID mientras se
/// realiza la verificación (cierra la ventana TOCTOU).
async fn caller_identity(
    connection: &zbus::Connection,
    header: &Header<'_>,
) -> zbus::fdo::Result<(auth::PinnedCaller, u32)> {
    let (pid, uid) = caller_pid_and_uid(connection, header).await?;
    let caller = auth::PinnedCaller::capture(pid).map_err(FdoError::Failed)?;
    Ok((caller, uid))
}

#[interface(name = "ar.net.vasak.os.AccountManager")]
impl AccountManager {
    /// Método `Ping` — identifica al cliente llamante (PID + binario).
    async fn ping(
        &self,
        #[zbus(connection)] connection: &zbus::Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> zbus::fdo::Result<String> {
        let (caller, _uid) = caller_identity(connection, &header).await?;

        tracing::info!(
            "Ping recibido del PID: {} (Ruta: {})",
            caller.pid,
            caller.exe.display(),
        );

        Ok(format!(
            "OK: PID {} identificado correctamente (Ruta: {})",
            caller.pid,
            caller.exe.display(),
        ))
    }

    /// Método `GetAccountData` — retorna datos de una cuenta solo si el
    /// proceso llamante tiene permiso en la ACL para la capability solicitada.
    async fn get_account_data(
        &self,
        #[zbus(connection)] connection: &zbus::Connection,
        #[zbus(header)] header: Header<'_>,
        account_id: String,
        capability: String,
    ) -> zbus::fdo::Result<String> {
        let (caller, uid) = caller_identity(connection, &header).await?;

        let mut db = AccountDatabase::for_user(uid)
            .map_err(|e| FdoError::Failed(format!("Error al abrir base de datos: {}", e)))?;
        db.load()
            .map_err(|e| FdoError::Failed(format!("Error al cargar cuentas: {}", e)))?;

        let cap = authorize(&caller, &db, &account_id, &capability).await?;

        let account = db
            .get(&account_id)
            .ok_or_else(|| FdoError::Failed(format!("Cuenta '{}' no encontrada", account_id)))?;

        let data = account.capabilities.get(&cap).ok_or_else(|| {
            FdoError::Failed(format!(
                "Capability '{}' no configurada en la cuenta",
                capability
            ))
        })?;

        let response = serde_json::json!({
            "account_id": account_id,
            "display_name": account.display_name,
            "provider_type": account.provider_type,
            "capability": capability,
            "config": data,
        });

        serde_json::to_string_pretty(&response)
            .map_err(|e| FdoError::Failed(format!("Error de serialización: {}", e)))
    }

    /// Método `ListAccounts` — las cuentas del usuario que llama.
    ///
    /// Un resumen, no la cuenta entera, y **sin pedir permiso**. Que la
    /// pantalla de cuentas o la app de calendario puedan dibujar una lista no
    /// puede costar un diálogo por cuenta: preguntar por algo tan seguido es lo
    /// que enseña a apretar «permitir» sin leer, y ahí se pierde el valor de
    /// preguntar cuando importa.
    ///
    /// Lo que se paga por eso es que la lista la ve cualquier programa del
    /// usuario. Por eso sale un resumen —nombre, proveedor, qué capacidades
    /// tiene, cuáles de ésas todavía no se pueden usar, y si hay que
    /// reconectarla— y no la configuración completa, que sigue detrás de
    /// `GetAccountData`. Un token nunca sale por acá.
    ///
    /// Las que «todavía no se pueden usar» (`unavailable_capabilities`) salen
    /// del catálogo de proveedores: es el gestor de archivos, que sólo llama a
    /// esto para dibujar la barra lateral, el que necesita poder decir «todavía
    /// no disponible» en vez de «volvé a conectarla».
    async fn list_accounts(
        &self,
        #[zbus(connection)] connection: &zbus::Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> zbus::fdo::Result<String> {
        let (_caller, uid) = caller_identity(connection, &header).await?;
        let db = open_db(uid)?;

        // Sin las credenciales de la persona: las direcciones de servicio salen
        // sólo de los archivos de root, así que el catálogo plano alcanza. Y un
        // catálogo que no se puede leer no deja sin lista a la pantalla —eso ya
        // lo reporta `ListProviders`—: acá se avisa y no se marca nada.
        let catalogo = providers::load().unwrap_or_else(|e| {
            tracing::warn!("ListAccounts sin catálogo de proveedores: {e}");
            HashMap::new()
        });

        let resumenes = summarize_accounts(db.all(), &catalogo);

        serde_json::to_string(&resumenes)
            .map_err(|e| FdoError::Failed(format!("Error de serialización: {e}")))
    }

    /// Método `ListProviders` — qué proveedores se pueden conectar.
    ///
    /// Incluye los que **no** están listos, con `configured: false`, para que la
    /// pantalla pueda mostrarlos apagados y decir por qué en vez de esconderlos.
    /// Un proveedor que desaparece de la lista parece un proveedor que no existe.
    async fn list_providers(
        &self,
        #[zbus(connection)] connection: &zbus::Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> zbus::fdo::Result<String> {
        // Por usuario: el `client_id` de un proveedor puede ser el que esa
        // persona puso, así que `configured` es distinto para cada una.
        let (_caller, uid) = caller_identity(connection, &header).await?;

        let catalogo = providers::load_for(uid)
            .map_err(|e| FdoError::Failed(format!("Error al leer el catálogo: {e}")))?;

        let mut lista: Vec<serde_json::Value> = catalogo
            .values()
            .map(|proveedor| {
                serde_json::json!({
                    "id": proveedor.id,
                    "display_name": proveedor.display_name,
                    "capabilities": proveedor.capabilities()
                        .iter()
                        .map(|c| c.as_id())
                        .collect::<Vec<_>>(),
                    // Las que ofrece y todavía no puede dar, para que la pantalla
                    // las muestre apagadas y no rotas. Subconjunto de
                    // `capabilities`, que sigue entera: una capacidad que
                    // desaparece de la lista parece una que no existe.
                    "unavailable_capabilities": proveedor.unavailable_capabilities()
                        .iter()
                        .map(|c| c.as_id())
                        .collect::<Vec<_>>(),
                    // Sin lo que le falte no se puede empezar ningún flujo, y
                    // eso es lo único que la pantalla necesita saber para
                    // decidir si el botón va encendido.
                    "configured": proveedor.is_configured(),
                    "kind": match proveedor.kind {
                        providers::ProviderKind::Oauth2 => "oauth2",
                        providers::ProviderKind::Nextcloud => "nextcloud",
                        providers::ProviderKind::CardDav => "carddav",
                        providers::ProviderKind::GraphApi => "graph",
                        providers::ProviderKind::Ldap => "ldap",
                    },
                })
            })
            .collect();
        lista.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));

        serde_json::to_string(&lista)
            .map_err(|e| FdoError::Failed(format!("Error de serialización: {e}")))
    }

    /// Método `SetProviderCredentials` — guarda **tus** credenciales de un
    /// proveedor.
    ///
    /// VasakOS no distribuye un `client_id` para Google ni para Microsoft:
    /// registrarlo con Google para llegar al correo exige una evaluación de
    /// seguridad paga y anual. Lo que sí puede hacer cualquiera, gratis y en
    /// diez minutos, es registrar su propia aplicación en la consola del
    /// proveedor. Este método es para pegar eso desde la pantalla, en vez de
    /// tener que editar un archivo como administrador.
    ///
    /// **Sólo el `client_id` y el secreto.** Nunca las URLs ni los alcances:
    /// eso decide a qué servidor se le manda un código de autorización, y sale
    /// únicamente de los archivos de root. Con ese límite, lo peor que se puede
    /// hacer desde acá es poner un identificador equivocado y que el flujo
    /// falle.
    ///
    /// Y por usuario, no del equipo: es una credencial personal, sacada con la
    /// cuenta de quien la pone. Eso también es lo que hace que no haga falta la
    /// contraseña de administrador para algo que sólo afecta a quien lo hace.
    async fn set_provider_credentials(
        &self,
        #[zbus(connection)] connection: &zbus::Connection,
        #[zbus(header)] header: Header<'_>,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
        provider_id: String,
        client_id: String,
        client_secret: String,
    ) -> zbus::fdo::Result<()> {
        let (_caller, uid) = caller_identity(connection, &header).await?;

        let client_id = client_id.trim().to_string();
        if client_id.is_empty() {
            return Err(FdoError::InvalidArgs(
                "el client_id no puede estar vacío; para quitarlo está \
                 ClearProviderCredentials"
                    .into(),
            ));
        }

        // Que el proveedor exista y sea de los que usan client_id. Sin esto se
        // podría dejar credenciales para «nextcloud» —que no las usa— o para un
        // nombre inventado, y quedarían en el archivo sin que nada las lea ni
        // avise.
        let proveedor = providers::load()
            .map_err(|e| FdoError::Failed(format!("Error al leer el catálogo: {e}")))?
            .remove(&provider_id)
            .ok_or_else(|| {
                FdoError::InvalidArgs(format!("no hay ningún proveedor '{provider_id}'"))
            })?;

        // Los dos tipos que se registran con un client_id propio: OAuth2 y Graph
        // (Microsoft). Nextcloud, CardDAV y LDAP no usan client_id —sus
        // credenciales las da el servidor de la persona—, así que dejarlo sería
        // guardar algo que nada lee.
        if !matches!(
            proveedor.kind,
            providers::ProviderKind::Oauth2 | providers::ProviderKind::GraphApi
        ) {
            return Err(FdoError::InvalidArgs(format!(
                "'{provider_id}' no usa client_id: las credenciales las emite el \
                 servidor de la propia persona"
            )));
        }

        let client_secret = client_secret.trim();
        self.con_candado(uid, || async {
            providers::UserCredentials::store(
                uid,
                &provider_id,
                Some(providers::UserCredentials {
                    client_id,
                    // Vacío es «no tiene», no «es la cadena vacía»: hay proveedores
                    // que rechazan el pedido si se les manda un secreto vacío.
                    client_secret: (!client_secret.is_empty()).then(|| client_secret.to_string()),
                }),
            )
            .map_err(|e| FdoError::Failed(e.to_string()))
        })
        .await?;

        tracing::info!("credenciales propias guardadas para '{provider_id}' (uid {uid})");
        Self::accounts_changed(&emitter, uid).await?;
        Ok(())
    }

    /// Método `ClearProviderCredentials` — quita las credenciales propias.
    ///
    /// Las cuentas ya conectadas **siguen funcionando**: cada una guarda el
    /// `client_id` con el que se autorizó, así que renovar su token no depende
    /// de esto. Lo que deja de poder hacerse es conectar cuentas nuevas con ese
    /// proveedor.
    async fn clear_provider_credentials(
        &self,
        #[zbus(connection)] connection: &zbus::Connection,
        #[zbus(header)] header: Header<'_>,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
        provider_id: String,
    ) -> zbus::fdo::Result<()> {
        let (_caller, uid) = caller_identity(connection, &header).await?;

        self.con_candado(uid, || async {
            providers::UserCredentials::store(uid, &provider_id, None)
                .map_err(|e| FdoError::Failed(e.to_string()))
        })
        .await?;

        tracing::info!("credenciales propias de '{provider_id}' borradas (uid {uid})");
        Self::accounts_changed(&emitter, uid).await?;
        Ok(())
    }

    /// Método `BeginAuth` — empieza a conectar una cuenta OAuth2.
    ///
    /// Devuelve la URL a la que hay que mandar el navegador, un `request_id` y
    /// el `state` que va a volver en el callback.
    ///
    /// El `code_verifier` de PKCE se genera acá y **se queda acá**. Eso es todo
    /// el motivo de que este método exista: antes el intercambio ocurría en la
    /// ventana de configuración, así que el refresh_token pasaba por un proceso
    /// del usuario — justo lo que se había evitado al mover los tokens a
    /// archivos de root. Un código de autorización sin su verifier no sirve
    /// para nada, así que lo que la ventana maneja ahora no es un secreto.
    ///
    /// Conectar una cuenta *tuya* no pide permiso: es tuya. Lo que lo pide es
    /// que un programa llegue después al token.
    async fn begin_auth(
        &self,
        #[zbus(connection)] connection: &zbus::Connection,
        #[zbus(header)] header: Header<'_>,
        provider_id: String,
        capabilities: String,
        redirect_uri: String,
    ) -> zbus::fdo::Result<String> {
        let (_caller, uid) = caller_identity(connection, &header).await?;

        let capacidades = parse_capabilities(&capabilities)?;
        if capacidades.is_empty() {
            return Err(FdoError::InvalidArgs(
                "hay que pedir al menos una capacidad".into(),
            ));
        }

        // Antes de armar nada: adónde vuelve el código de autorización lo elige
        // quien llama, y sin esto podría pedir que termine en un servidor ajeno
        // y quedarse con la cuenta.
        if !pending::is_loopback_redirect(&redirect_uri) {
            return Err(FdoError::InvalidArgs(format!(
                "redirect_uri tiene que apuntar a este equipo por http \
                 (127.0.0.1, localhost o [::1]); llegó '{redirect_uri}'"
            )));
        }

        let proveedor = providers::resolve(
            uid,
            &provider_id,
            // El flujo de navegador conecta tanto `oauth2` como `graph`: Graph es
            // OAuth2 de Microsoft, mismo intercambio de código con PKCE.
            &[
                providers::ProviderKind::Oauth2,
                providers::ProviderKind::GraphApi,
            ],
            &capacidades,
        )
        .map_err(|e| FdoError::Failed(e.to_string()))?;

        // Lo que el proveedor ofrece pero todavía no puede dar se descarta acá,
        // antes de abrir el navegador: así no se le pide a Google un alcance que
        // no se va a poder usar, y la cuenta queda **sin** la capacidad en vez
        // de con una que dice «volvé a conectarla» sin que reconectar arregle
        // nada. `CompleteAuth` hereda la lista recortada por el pendiente.
        let filtrado = proveedor
            .filter_available(&capacidades)
            .map_err(|e| FdoError::InvalidArgs(e.to_string()))?;
        for descartada in &filtrado.discarded {
            tracing::warn!(
                "'{}' todavía no tiene dirección de servicio para '{}': se conecta sin ella",
                proveedor.id,
                descartada.as_id(),
            );
        }
        let capacidades = filtrado.available;
        if capacidades.is_empty() {
            return Err(FdoError::InvalidArgs(
                "ninguna de las capacidades pedidas está disponible todavía en este proveedor"
                    .into(),
            ));
        }

        // El plan de grants. Con consentimiento por capacidad se consiente **una
        // capacidad por grant**, para que cada refresh_token quede acotado a sus
        // alcances: así el token que emite lleva —de verdad, no sólo en el pedido—
        // sólo los de esa capacidad, lo que acotar el pedido no logra dentro de un
        // mismo recurso. Cuando todas piden lo mismo (una sola, o alcances
        // compartidos) una sola pantalla alcanza y no sobre-autoriza.
        let grants = plan_de_grants(&proveedor, &capacidades);
        let (primero, resto) = grants
            .split_first()
            .expect("capacidades no está vacío, así que plan_de_grants tampoco");

        let (auth_url, verifier, state) =
            protocols::oauth2::authorization_url(&proveedor, primero, &redirect_uri)
                .map_err(|e| FdoError::Failed(e.to_string()))?;

        let request_id = self
            .pendientes
            .lock()
            .await
            .insert(PendingAuth::new(
                uid,
                Flow::OAuth2(OAuthFlow {
                    provider_id: proveedor.id.clone(),
                    capabilities: capacidades.clone(),
                    redirect_uri,
                    verifier,
                    state: state.clone(),
                    grant_capabilities: primero.clone(),
                    remaining_grants: resto.to_vec(),
                    collected: vec![],
                    identity: None,
                }),
            ))
            .map_err(FdoError::Failed)?;

        tracing::info!("autorización '{request_id}' iniciada para '{provider_id}' (uid {uid})");

        serde_json::to_string(&serde_json::json!({
            "request_id": request_id,
            "auth_url": auth_url,
            "state": state,
        }))
        .map_err(|e| FdoError::Failed(format!("Error de serialización: {e}")))
    }

    /// Método `CompleteAuth` — canjea el código y crea la cuenta.
    ///
    /// El canje lo hace este servicio, contra el proveedor, con el verifier que
    /// nunca salió de acá. Los tokens van derecho al almacén de root: el
    /// programa que armó la cuenta no los puede leer después sin permiso, igual
    /// que cualquier otro.
    // Tres de estos argumentos no son argumentos: `connection`, `header` y el
    // emisor de señales los inyecta zbus. Los que la persona manda son los
    // otros, y son los que la interfaz D-Bus necesita.
    #[allow(clippy::too_many_arguments)]
    async fn complete_auth(
        &self,
        #[zbus(connection)] connection: &zbus::Connection,
        #[zbus(header)] header: Header<'_>,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
        request_id: String,
        code: String,
        state: String,
        display_name: String,
    ) -> zbus::fdo::Result<String> {
        let (_caller, uid) = caller_identity(connection, &header).await?;

        let pendiente = self
            .pendientes
            .lock()
            .await
            .take_oauth(&request_id, uid, &state)
            .map_err(|e| FdoError::AccessDenied(e.to_string()))?;

        // Del catálogo otra vez, y no de lo guardado en el pendiente: si el
        // client_secret cambió entre que se abrió el navegador y volvió, el
        // canje tiene que usar el de ahora.
        let proveedor = providers::resolve(
            uid,
            &pendiente.provider_id,
            // Igual que en `BeginAuth`: el canje sirve para `oauth2` y para `graph`.
            &[
                providers::ProviderKind::Oauth2,
                providers::ProviderKind::GraphApi,
            ],
            &pendiente.capabilities,
        )
        .map_err(|e| FdoError::Failed(e.to_string()))?;

        let frescos = protocols::oauth2::exchange_code(
            &proveedor,
            &code,
            &pendiente.verifier,
            &pendiente.redirect_uri,
        )
        .await
        .map_err(|e| FdoError::Failed(e.to_string()))?;

        // De quién es la cuenta. Se resuelve con el token del primer grant y se
        // reusa: con consentimiento por capacidad hay varios grants y pedirla en
        // cada uno serían N llamadas iguales. Que no se resuelva no corta el flujo
        // —ver `resolve_identity`—, y sólo se avisa una vez, en el primer grant.
        let identidad = match pendiente.identity {
            Some(id) => Some(id),
            None => {
                let resuelta =
                    protocols::oauth2::resolve_identity(&proveedor, &frescos.access).await;
                if resuelta.is_none() {
                    tracing::warn!(
                        "cuenta de '{}' conectada sin identidad: las aplicaciones van a \
                         pedir que se reconecte",
                        proveedor.id,
                    );
                }
                resuelta
            }
        };

        // Este grant, al montón de los ya completados.
        let mut collected = pendiente.collected;
        collected.push(pending::CollectedGrant {
            capabilities: pendiente.grant_capabilities.clone(),
            tokens: frescos,
        });

        // ¿Faltan grants, o ya se consintió todo? La decisión y, en el último
        // grant, el armado del config de cada capacidad viven en `tras_canjear_grant`
        // —puro, sin D-Bus ni red— para poder probarlos; acá queda sólo el camino de
        // integración. Si falta consentir, la cuenta no se crea todavía: se abre la
        // siguiente pantalla y se devuelve su URL con un `request_id` nuevo que
        // arrastra lo ya juntado (la identidad incluida), así un flujo abandonado a
        // la mitad no deja una cuenta a medias ni tokens huérfanos en el almacén.
        let capabilities = match tras_canjear_grant(
            &proveedor,
            pendiente.remaining_grants,
            &collected,
            identidad.as_deref(),
        ) {
            TrasGrant::ProximoGrant { capacidades, resto } => {
                let (auth_url, verifier, estado) = protocols::oauth2::authorization_url(
                    &proveedor,
                    &capacidades,
                    &pendiente.redirect_uri,
                )
                .map_err(|e| FdoError::Failed(e.to_string()))?;

                let nuevo_id = self
                    .pendientes
                    .lock()
                    .await
                    .insert(PendingAuth::new(
                        uid,
                        Flow::OAuth2(OAuthFlow {
                            provider_id: pendiente.provider_id,
                            capabilities: pendiente.capabilities,
                            redirect_uri: pendiente.redirect_uri,
                            verifier,
                            state: estado.clone(),
                            grant_capabilities: capacidades,
                            remaining_grants: resto,
                            collected,
                            identity: identidad,
                        }),
                    ))
                    .map_err(FdoError::Failed)?;

                return serde_json::to_string(&serde_json::json!({
                    "request_id": nuevo_id,
                    "auth_url": auth_url,
                    "state": estado,
                }))
                .map_err(|e| FdoError::Failed(format!("Error de serialización: {e}")));
            }
            TrasGrant::CrearCuenta(capabilities) => capabilities,
        };

        // Último grant: se crea la cuenta. El nombre que puso la persona, o el del
        // proveedor si dejó el campo vacío. Sin esto la lista mostraría cuentas sin
        // nombre.
        let nombre = if display_name.trim().is_empty() {
            proveedor.display_name.clone()
        } else {
            display_name
        };

        let account_id = self
            .con_candado(uid, || async {
                let mut db = open_db(uid)?;
                let cuenta = storage::Account::new(&nombre, &proveedor.id, capabilities);
                let account_id = db
                    .add(cuenta)
                    .map_err(|e| FdoError::Failed(format!("Error al guardar la cuenta: {e}")))?;

                // Los secretos después de la cuenta: si esto falla, queda una cuenta sin
                // token que la persona puede borrar y rehacer. Al revés quedarían tokens
                // huérfanos que nada limpia.
                guardar_secretos_de_oauth(uid, &account_id, &proveedor, &collected)?;

                Ok::<_, FdoError>(account_id)
            })
            .await?;

        tracing::info!(
            "cuenta '{account_id}' conectada a '{}' (uid {uid})",
            proveedor.id
        );
        Self::accounts_changed(&emitter, uid).await?;
        Ok(account_id)
    }

    /// Método `BeginNextcloudLogin` — empieza a conectar un Nextcloud.
    ///
    /// Otro flujo, y por buenas razones: en Nextcloud **no hay nada que
    /// registrar**. La persona escribe la dirección de su servidor y ese
    /// servidor emite una contraseña de aplicación. Ni `client_id`, ni
    /// verificación, ni auditoría — es el único proveedor que funciona sin que
    /// nadie pague ni tramite nada, y por eso fue el primero en entrar.
    ///
    /// Devuelve la URL que hay que abrir en el navegador y un `request_id` con
    /// el que después se sondea.
    async fn begin_nextcloud_login(
        &self,
        #[zbus(connection)] connection: &zbus::Connection,
        #[zbus(header)] header: Header<'_>,
        server: String,
        display_name: String,
    ) -> zbus::fdo::Result<String> {
        let (_caller, uid) = caller_identity(connection, &header).await?;

        let servidor = protocols::nextcloud::normalize_server(&server)
            .map_err(|e| FdoError::InvalidArgs(e.to_string()))?;

        // Del catálogo, aunque no aporte URLs: es de ahí que salen las
        // capacidades que una cuenta de Nextcloud va a tener, y así se pueden
        // recortar sin recompilar.
        let proveedor =
            providers::resolve(uid, "nextcloud", &[providers::ProviderKind::Nextcloud], &[])
                .map_err(|e| FdoError::Failed(e.to_string()))?;

        let inicio = protocols::nextcloud::start_login(&servidor)
            .await
            .map_err(|e| FdoError::Failed(e.to_string()))?;

        let request_id = self
            .pendientes
            .lock()
            .await
            .insert(PendingAuth::new(
                uid,
                Flow::Nextcloud(NextcloudFlow {
                    server: servidor.clone(),
                    display_name,
                    capabilities: proveedor.capabilities(),
                    poll_token: inicio.poll_token,
                    poll_endpoint: inicio.poll_endpoint,
                }),
            ))
            .map_err(FdoError::Failed)?;

        tracing::info!("inicio de sesión '{request_id}' abierto en {servidor} (uid {uid})");

        serde_json::to_string(&serde_json::json!({
            "request_id": request_id,
            "login_url": inicio.login_url,
        }))
        .map_err(|e| FdoError::Failed(format!("Error de serialización: {e}")))
    }

    /// Método `PollNextcloudLogin` — un sondeo.
    ///
    /// Devuelve `{"status":"pending"}` mientras la persona no haya terminado en
    /// el navegador, y `{"status":"done","account_id":"…"}` cuando el servidor
    /// entrega las credenciales.
    ///
    /// Un sondeo por llamada y no un bucle acá adentro: un método D-Bus que se
    /// queda esperando minutos supera el tiempo de espera del bus y el cliente
    /// recibe un error de transporte en vez de una respuesta. El bucle lo hace
    /// el cliente, con llamadas cortas.
    ///
    /// La contraseña de aplicación no pasa por quien llama: se guarda acá y lo
    /// que vuelve es el identificador de la cuenta.
    async fn poll_nextcloud_login(
        &self,
        #[zbus(connection)] connection: &zbus::Connection,
        #[zbus(header)] header: Header<'_>,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
        request_id: String,
    ) -> zbus::fdo::Result<String> {
        let (_caller, uid) = caller_identity(connection, &header).await?;

        let flujo = self
            .pendientes
            .lock()
            .await
            .peek_nextcloud(&request_id, uid)
            .map_err(|e| FdoError::AccessDenied(e.to_string()))?;

        let credenciales =
            match protocols::nextcloud::poll(&flujo.poll_endpoint, &flujo.poll_token).await {
                Ok(credenciales) => credenciales,
                // Todavía no terminó. No es un error: es el caso normal de los
                // primeros sondeos, y el flujo tiene que seguir esperando.
                Err(protocols::nextcloud::NextcloudError::Pending) => {
                    return Ok(serde_json::json!({ "status": "pending" }).to_string())
                }
                Err(otro) => return Err(FdoError::Failed(otro.to_string())),
            };

        let account_id = self.guardar_nextcloud(uid, &flujo, &credenciales).await?;

        // Se saca recién ahora: el sondeo se repite, y quitarlo antes habría
        // dejado sin nada que buscar al intento siguiente.
        self.pendientes.lock().await.cancel(&request_id, uid);

        tracing::info!(
            "cuenta '{account_id}' conectada a {} (uid {uid})",
            flujo.server
        );
        Self::accounts_changed(&emitter, uid).await?;

        Ok(serde_json::json!({ "status": "done", "account_id": account_id }).to_string())
    }

    /// Método `CancelAuth` — descarta un flujo que la persona abandonó.
    ///
    /// Sin esto habría que esperar cinco minutos a que venza, y mientras tanto
    /// ocupa lugar contra el tope de flujos simultáneos.
    async fn cancel_auth(
        &self,
        #[zbus(connection)] connection: &zbus::Connection,
        #[zbus(header)] header: Header<'_>,
        request_id: String,
    ) -> zbus::fdo::Result<bool> {
        let (_caller, uid) = caller_identity(connection, &header).await?;
        Ok(self.pendientes.lock().await.cancel(&request_id, uid))
    }

    /// Método `RegisterAccount` — agrega una cuenta con credenciales de
    /// contraseña.
    ///
    /// Es el camino de IMAP/SMTP, CalDAV y compañía: la persona escribe un
    /// servidor y una contraseña de aplicación, y eso va derecho al almacén de
    /// root. El programa que armó la cuenta no la puede leer después sin
    /// permiso, igual que cualquier otro.
    ///
    /// **No** acepta secretos de OAuth2. Ésos salen de `CompleteAuth`, que es el
    /// único que sabe con qué proveedor se corresponden y guarda junto a ellos
    /// las URLs para renovarlos; aceptarlos por acá dejaría cuentas OAuth sin la
    /// configuración que el motor de refresco necesita, que es exactamente el
    /// estado en que una cuenta se moría en una hora.
    ///
    /// Agregar una cuenta a tu *propio* usuario no pide permiso: es tuya. Lo que
    /// lo pide es que un programa llegue al token.
    // Tres de estos argumentos no son argumentos: `connection`, `header` y el
    // emisor de señales los inyecta zbus. Los que la persona manda son los
    // otros, y son los que la interfaz D-Bus necesita.
    #[allow(clippy::too_many_arguments)]
    async fn register_account(
        &self,
        #[zbus(connection)] connection: &zbus::Connection,
        #[zbus(header)] header: Header<'_>,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
        display_name: String,
        provider_type: String,
        capabilities_json: String,
        secrets_json: String,
    ) -> zbus::fdo::Result<String> {
        let (_caller, uid) = caller_identity(connection, &header).await?;

        let capabilities: HashMap<CapabilityType, serde_json::Value> =
            serde_json::from_str(&capabilities_json)
                .map_err(|e| FdoError::InvalidArgs(format!("capabilities inválidas: {e}")))?;
        let secrets: HashMap<String, String> = serde_json::from_str(&secrets_json)
            .map_err(|e| FdoError::InvalidArgs(format!("secretos inválidos: {e}")))?;

        for nombre in &SECRETOS_DE_OAUTH {
            if secrets.contains_key(*nombre) {
                return Err(FdoError::InvalidArgs(format!(
                    "'{nombre}' no se puede registrar por acá: las cuentas OAuth2 \
                     se conectan con BeginAuth y CompleteAuth, que guardan además \
                     las URLs necesarias para renovar el token"
                )));
            }
        }

        reject_secrets_in_config(&capabilities)?;

        // Si el llamante ya trae la contraseña (alta manual, «otro servidor»), no
        // hay nada que migrar del catálogo.
        let trajo_access = secrets.contains_key("access");

        let account_id = self
            .con_candado(uid, || async {
                let mut db = open_db(uid)?;
                let cuenta = storage::Account::new(&display_name, &provider_type, capabilities);
                let account_id = db
                    .add(cuenta)
                    .map_err(|e| FdoError::Failed(format!("Error al guardar la cuenta: {e}")))?;

                for (clave, valor) in secrets {
                    storage::SecretStore::store_secret(uid, &account_id, &clave, &valor).map_err(
                        |e| FdoError::Failed(format!("Error al guardar el secreto: {e}")),
                    )?;
                }

                let proveedor = if trajo_access {
                    None
                } else {
                    providers::load_for(uid)
                        .ok()
                        .and_then(|c| c.get(&provider_type).cloned())
                };
                migrate_ldap_secret(
                    &storage::AccountDatabase::directory_for(uid),
                    &account_id,
                    proveedor.as_ref(),
                    trajo_access,
                )
                .map_err(|e| FdoError::Failed(format!("Error al guardar el secreto: {e}")))?;
                Ok::<_, FdoError>(account_id)
            })
            .await?;

        tracing::info!("Cuenta '{account_id}' registrada para el usuario {uid}");
        Self::accounts_changed(&emitter, uid).await?;
        Ok(account_id)
    }

    /// Método `RemoveAccount` — borra la cuenta, sus secretos, y **le avisa al
    /// proveedor**.
    ///
    /// Sin el aviso, borrar una cuenta borraba lo de acá y del otro lado
    /// quedaba todo vivo: la autorización seguía figurando entre las
    /// aplicaciones con acceso, y el token servía hasta caducar. Quien borra una
    /// cuenta espera que se corte el acceso, no que se esconda.
    ///
    /// **Si el aviso falla, la cuenta se borra igual.** Negarse dejaría a
    /// alguien sin poder sacar una cuenta porque no tiene red, o porque el
    /// servidor de su casa está apagado — y eso es peor que el problema. Lo que
    /// sí se hace es decirlo, porque queda algo que la persona puede terminar de
    /// hacer desde la web del proveedor.
    ///
    /// Pasa por polkit, y eso es nuevo: antes cualquier programa corriendo con
    /// tu cuenta podía llamar acá y dejarte sin cuentas en silencio. Agregar una
    /// se deshace sola —la borrás—; borrarla no: se va la credencial y, desde
    /// que se le avisa al proveedor, además se corta el acceso del otro lado.
    ///
    /// Devuelve JSON: `{"removed":bool,"revoked":bool,"detail":"…"}`.
    async fn remove_account(
        &self,
        #[zbus(connection)] connection: &zbus::Connection,
        #[zbus(header)] header: Header<'_>,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
        account_id: String,
    ) -> zbus::fdo::Result<String> {
        let (caller, uid) = caller_identity(connection, &header).await?;

        // Antes que nada: si la persona cancela el diálogo no hay que haberle
        // avisado al proveedor ni haber tocado el disco.
        polkit::authorize_removal(connection, &caller).await?;

        let (borrada, revocacion) = self
            .con_candado(uid, || async {
                let mut db = open_db(uid)?;

                // El aviso va **antes** de borrar: hace falta el secreto para mandarlo.
                let revocacion = match db.get(&account_id).cloned() {
                    Some(cuenta) => revocar(uid, &cuenta).await,
                    None => Revocacion::NoHaceFalta,
                };

                let borrada = db
                    .remove(&account_id)
                    .map_err(|e| FdoError::Failed(format!("Error al eliminar la cuenta: {e}")))?;

                // Los secretos se limpian siempre, incluso si los metadatos ya no
                // estaban: si no, queda una credencial viva en disco para una cuenta que
                // la persona cree que no existe.
                storage::SecretStore::forget_account(uid, &account_id)
                    .map_err(|e| FdoError::Failed(format!("Error al borrar los secretos: {e}")))?;

                Ok::<_, FdoError>((borrada, revocacion))
            })
            .await?;

        if borrada {
            Self::accounts_changed(&emitter, uid).await?;
        }

        let (revocada, detalle) = match revocacion {
            Revocacion::Hecha => (true, String::new()),
            Revocacion::NoHaceFalta => (true, String::new()),
            Revocacion::Fallo(detalle) => {
                tracing::warn!(
                    "'{account_id}' se borró sin poder avisarle al proveedor: {detalle}"
                );
                (false, detalle)
            }
        };

        serde_json::to_string(&serde_json::json!({
            "removed": borrada,
            "revoked": revocada,
            "detail": detalle,
        }))
        .map_err(|e| FdoError::Failed(format!("Error de serialización: {e}")))
    }

    /// Señal `AccountsChanged` — algo cambió en las cuentas de este usuario.
    ///
    /// Una sola señal sin detalle, y no cuatro con el id de la cuenta adentro.
    /// Dos razones.
    ///
    /// La primera es que este servicio atiende a todo el equipo desde el bus del
    /// sistema, así que una señal la reciben todas las sesiones. Con el id
    /// adentro, quien esté escuchando se enteraría de que a la persona de al
    /// lado le cambió tal cuenta. Un `uid` y nada más no dice nada que no se
    /// pueda ver con `who`.
    ///
    /// La segunda es que funciona mejor. Quien la recibe vuelve a leer —lo que
    /// le importe— y ve el estado completo, incluida la marca de
    /// reautenticación. Con señales que llevan el cambio adentro, una que se
    /// pierde deja al cliente creyendo algo que no es, y hay que reconciliar
    /// igual.
    ///
    /// **Qué hay que releer:** `ListAccounts` **y** `ListProviders`. Las dos
    /// cosas cambian por acá: agregar o quitar una cuenta mueve la primera, y
    /// poner o sacar credenciales propias mueve el `configured` de la segunda.
    /// Releer sólo una deja la pantalla mostrando un proveedor apagado que ya
    /// está listo, o al revés.
    #[zbus(signal)]
    async fn accounts_changed(emitter: &SignalEmitter<'_>, uid: u32) -> zbus::Result<()>;

    /// Método `GetAccessToken` — un access_token **válido** para la cuenta y
    /// capacidad indicadas, refrescándolo si hace falta.
    async fn get_access_token(
        &self,
        #[zbus(connection)] connection: &zbus::Connection,
        #[zbus(header)] header: Header<'_>,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
        account_id: String,
        capability: String,
    ) -> zbus::fdo::Result<String> {
        let (caller, uid) = caller_identity(connection, &header).await?;

        let db = open_db(uid)?;
        let cap = authorize(&caller, &db, &account_id, &capability).await?;

        match protocols::oauth2::get_valid_access_token(uid, &account_id, &cap).await {
            Ok(token) => {
                // Una cuenta que vuelve a andar deja de pedir reautenticación.
                // Pasa cuando la persona la reconecta, y sin esto la pantalla
                // seguiría diciendo que hay algo que arreglar.
                let cambio = self
                    .con_candado(uid, || async { marcar_reauth(uid, &account_id, false) })
                    .await?;
                if cambio {
                    Self::accounts_changed(&emitter, uid).await?;
                }
                Ok(token)
            }
            // El proveedor dice que la autorización ya no vale. Se anota en la
            // cuenta y se avisa: es la diferencia entre «reconectá esta cuenta»
            // y un error de red que se repite para siempre sin decir qué hacer.
            Err(protocols::oauth2::TokenError::Revoked(detalle)) => {
                tracing::warn!("'{account_id}' necesita reautenticación: {detalle}");
                let cambio = self
                    .con_candado(uid, || async { marcar_reauth(uid, &account_id, true) })
                    .await?;
                if cambio {
                    Self::accounts_changed(&emitter, uid).await?;
                }
                Err(FdoError::Failed(format!(
                    "hay que volver a conectar la cuenta: {detalle}"
                )))
            }
            Err(otro) => Err(FdoError::Failed(format!("Error al obtener token: {otro}"))),
        }
    }
}

/// Lo que hace falta para dejar armada una cuenta de Nextcloud.
///
/// Va aparte del bloque de la interfaz porque no es un método D-Bus.
impl AccountManager {
    /// Guarda la cuenta y su contraseña de aplicación.
    ///
    /// Cada capacidad se guarda con **su** dirección DAV ya armada, para que las
    /// aplicaciones no tengan que saber cómo se construye: el gestor de archivos
    /// pide la configuración de `drive`, el calendario la de `calendar`, y ahí
    /// está la URL contra la que hablar.
    ///
    /// Sin `expires_at`, y eso es a propósito: una contraseña de aplicación no
    /// caduca, así que no hay nada que refrescar. El motor de tokens ya trata la
    /// ausencia de vencimiento como «entregala tal cual», que es exactamente lo
    /// correcto acá.
    async fn guardar_nextcloud(
        &self,
        uid: u32,
        flujo: &NextcloudFlow,
        credenciales: &protocols::nextcloud::Credentials,
    ) -> zbus::fdo::Result<String> {
        // El servidor que dice el servidor, no el que escribió la persona: si
        // Nextcloud vive detrás de un nombre distinto del que se tipeó, las
        // rutas DAV tienen que armarse con el que él mismo declara.
        let servidor = protocols::nextcloud::normalize_server(&credenciales.server)
            .unwrap_or_else(|_| flujo.server.clone());
        let rutas = protocols::nextcloud::dav_urls(&servidor, &credenciales.login_name);

        let capabilities: HashMap<CapabilityType, serde_json::Value> = flujo
            .capabilities
            .iter()
            .map(|capacidad| {
                // De `DavUrls`, y no de un `match` escrito acá: la misma lista
                // que dice qué capacidades tienen dirección es la que decide lo
                // que se anuncia como no disponible, así que no pueden
                // separarse. `BeginAuth` ya descarta lo que no está en esa
                // lista, pero si algo llegara igual, queda `null` y no una URL
                // armada a mano que no va a ningún lado.
                let url = rutas.for_capability(capacidad);
                (
                    *capacidad,
                    serde_json::json!({
                        "server": servidor,
                        "username": credenciales.login_name,
                        "url": url,
                        // Autenticación básica con la contraseña de aplicación:
                        // así lo espera WebDAV, y decirlo acá evita que cada
                        // aplicación lo adivine.
                        "auth": "basic",
                    }),
                )
            })
            .collect();

        let nombre = if flujo.display_name.trim().is_empty() {
            // El usuario y el host, que es más útil que «Nextcloud» a secas
            // cuando alguien conecta dos servidores.
            let host = url::Url::parse(&servidor)
                .ok()
                .and_then(|u| u.host_str().map(str::to_string))
                .unwrap_or_else(|| servidor.clone());
            format!("{} en {host}", credenciales.login_name)
        } else {
            flujo.display_name.clone()
        };

        let account_id = self
            .con_candado(uid, || async {
                let mut db = open_db(uid)?;
                let cuenta = storage::Account::new(&nombre, "nextcloud", capabilities);
                let account_id = db
                    .add(cuenta)
                    .map_err(|e| FdoError::Failed(format!("Error al guardar la cuenta: {e}")))?;

                // El secreto después de la cuenta: si esto falla, queda una cuenta sin
                // credencial que la persona puede borrar y rehacer. Al revés quedaría
                // una credencial huérfana que nada limpia.
                storage::SecretStore::store_token(uid, &account_id, &credenciales.app_password)
                    .map_err(|e| {
                        FdoError::Failed(format!("Error al guardar la contraseña: {e}"))
                    })?;

                Ok::<_, FdoError>(account_id)
            })
            .await?;

        Ok(account_id)
    }

    /// El candado de este usuario, creándolo si todavía no existe.
    async fn candado(&self, uid: u32) -> Arc<Mutex<()>> {
        self.candados.lock().await.entry(uid).or_default().clone()
    }

    /// Ejecuta `f` con el candado del usuario tomado de principio a fin.
    ///
    /// El guard se mantiene a través de los `await` de `f`: es lo que hace
    /// que la sección leer → modificar → guardar sea atómica por uid.
    async fn con_candado<F, Fut, R>(&self, uid: u32, f: F) -> R
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = R>,
    {
        let candado = self.candado(uid).await;
        let _guard = candado.lock().await;
        f().await
    }
}

/// Cómo salió el aviso al proveedor.
enum Revocacion {
    Hecha,
    /// No había a quién avisarle: una cuenta con contraseña de aplicación de
    /// IMAP no tiene ninguna autorización del otro lado — la contraseña es de la
    /// persona y la revoca desde su proveedor si quiere.
    NoHaceFalta,
    Fallo(String),
}

/// Cuánto se espera al proveedor antes de seguir sin él.
///
/// Corto: borrar una cuenta tiene que sentirse inmediato, y el aviso es algo que
/// conviene hacer pero que no puede demorar la respuesta. Si no llega a tiempo,
/// se borra igual y se dice.
const ESPERA_DE_REVOCACION: std::time::Duration = std::time::Duration::from_secs(10);

/// Le avisa al proveedor que la autorización de esta cuenta ya no vale.
async fn revocar(uid: u32, cuenta: &storage::Account) -> Revocacion {
    let intento = tokio::time::timeout(ESPERA_DE_REVOCACION, revocar_sin_tope(uid, cuenta)).await;

    match intento {
        Err(_) => Revocacion::Fallo(format!(
            "el proveedor no contestó en {} segundos",
            ESPERA_DE_REVOCACION.as_secs()
        )),
        Ok(resultado) => resultado,
    }
}

async fn revocar_sin_tope(uid: u32, cuenta: &storage::Account) -> Revocacion {
    // Nextcloud no tiene tokens que revocar: lo que hay es una contraseña de
    // aplicación, y el servidor la borra si se le pide con ella misma.
    if cuenta.provider_type == "nextcloud" {
        return revocar_nextcloud(uid, cuenta).await;
    }

    // El resto: sólo las que pasaron por un flujo OAuth2 tienen algo que
    // revocar. Una de IMAP con contraseña de aplicación no autorizó nada — la
    // contraseña es de la persona.
    let Some((capacidad, config)) = cuenta
        .capabilities
        .iter()
        .find(|(_, c)| c.get("client_id").is_some())
    else {
        return Revocacion::NoHaceFalta;
    };

    let provider = match protocols::oauth2::provider_desde_config(uid, cuenta, config) {
        Ok(provider) => provider,
        Err(e) => return Revocacion::Fallo(e.to_string()),
    };

    if provider.revocation_url.is_none() {
        // Se dice, no se calla: la autorización queda viva del otro lado y la
        // persona puede quitarla desde la página de su cuenta.
        return Revocacion::Fallo(format!(
            "{} no tiene dónde avisar que la autorización terminó; \
             quitala desde la página de tu cuenta",
            cuenta.provider_type,
        ));
    }

    let refresh = match storage::SecretStore::get_secret(uid, &cuenta.id, "refresh") {
        Ok(refresh) => refresh,
        // Sin refresh_token no hay concesión que revocar: o nunca vino uno, o la
        // cuenta ya estaba muerta.
        Err(_) => return Revocacion::NoHaceFalta,
    };

    tracing::debug!(
        "avisando a '{}' que '{}' termina",
        cuenta.provider_type,
        capacidad.as_id()
    );
    match protocols::oauth2::revoke(&provider, &refresh).await {
        Ok(()) => Revocacion::Hecha,
        Err(e) => Revocacion::Fallo(e.to_string()),
    }
}

async fn revocar_nextcloud(uid: u32, cuenta: &storage::Account) -> Revocacion {
    let Some(config) = cuenta.capabilities.values().next() else {
        return Revocacion::NoHaceFalta;
    };
    let (Some(server), Some(usuario)) = (
        config.get("server").and_then(|v| v.as_str()),
        config.get("username").and_then(|v| v.as_str()),
    ) else {
        return Revocacion::Fallo("la cuenta no guardó el servidor ni el usuario".into());
    };

    let Ok(app_password) = storage::SecretStore::get_token(uid, &cuenta.id) else {
        return Revocacion::NoHaceFalta;
    };

    match protocols::nextcloud::revoke_app_password(server, usuario, &app_password).await {
        Ok(()) => Revocacion::Hecha,
        Err(e) => Revocacion::Fallo(e.to_string()),
    }
}

/// Interpreta la lista de capacidades que llegó como JSON.
///
/// Acepta `["email","calendar"]`. Un nombre desconocido se rechaza nombrando los
/// válidos, en vez de conectar una cuenta a la que después le falte la mitad de
/// lo que la persona creía haber pedido.
fn parse_capabilities(json: &str) -> zbus::fdo::Result<Vec<CapabilityType>> {
    let nombres: Vec<String> = serde_json::from_str(json).map_err(|e| {
        FdoError::InvalidArgs(format!(
            "capabilities tiene que ser una lista JSON de nombres, como \
             [\"email\",\"calendar\"]: {e}"
        ))
    })?;

    let mut capacidades = Vec::new();
    for nombre in nombres {
        let capacidad: CapabilityType = nombre
            .parse()
            .map_err(|e: storage::UnknownCapability| FdoError::InvalidArgs(e.to_string()))?;
        // Sin repetir: pedir dos veces lo mismo duplicaría los alcances y hay
        // proveedores que responden error por eso.
        if !capacidades.contains(&capacidad) {
            capacidades.push(capacidad);
        }
    }
    Ok(capacidades)
}

/// Los resúmenes que `ListAccounts` entrega, con lo que cada cuenta tiene y
/// todavía no puede usar según su proveedor.
///
/// Aparte y sin D-Bus para poder probarlo. El proveedor se busca en el catálogo
/// por `provider_type`; si ya no está —se quitó el archivo, o la cuenta se
/// registró a mano con un nombre que no es un proveedor— no se marca nada: no
/// se inventa lo que no se sabe.
fn summarize_accounts(
    accounts: &[storage::Account],
    catalog: &HashMap<String, providers::Provider>,
) -> Vec<storage::AccountSummary> {
    accounts
        .iter()
        .map(|cuenta| {
            let sin_direccion = catalog
                .get(&cuenta.provider_type)
                .map(providers::Provider::unavailable_capabilities)
                .unwrap_or_default();
            cuenta.summary(&sin_direccion)
        })
        .collect()
}

/// Guarda los tokens de una cuenta recién conectada.
///
/// El `client_secret` se guarda con la cuenta y no se lee del catálogo cada vez:
/// si mañana cambia el archivo de `/etc`, las cuentas ya conectadas siguen
/// renovándose con el secreto con el que se autorizaron.
/// Qué hacer después de canjear un grant del consentimiento por capacidad.
enum TrasGrant {
    /// Falta consentir: las capacidades del próximo grant y los grants que quedan
    /// después de ése.
    ProximoGrant {
        capacidades: Vec<CapabilityType>,
        resto: Vec<Vec<CapabilityType>>,
    },
    /// Se consintió todo: el config de cada capacidad, listo para crear la cuenta.
    CrearCuenta(HashMap<CapabilityType, serde_json::Value>),
}

/// Con los grants ya juntados, decide si falta abrir otra pantalla de
/// consentimiento o ya se puede crear la cuenta; en el segundo caso arma el
/// config de cada capacidad con los tokens del grant que la consintió (cada una
/// con su propio vencimiento y sus propios alcances).
///
/// Puro a propósito: ni D-Bus ni red, así la decisión y el armado del config se
/// prueban sin el camino de integración de `complete_auth` —que necesita bus del
/// sistema, catálogo de `/etc` y una vuelta de red al proveedor—.
fn tras_canjear_grant(
    proveedor: &providers::Provider,
    remaining_grants: Vec<Vec<CapabilityType>>,
    collected: &[pending::CollectedGrant],
    identidad: Option<&str>,
) -> TrasGrant {
    match remaining_grants.split_first() {
        Some((siguiente, resto)) => TrasGrant::ProximoGrant {
            capacidades: siguiente.to_vec(),
            resto: resto.to_vec(),
        },
        None => {
            let mut capabilities: HashMap<CapabilityType, serde_json::Value> = HashMap::new();
            for grant in collected {
                for capacidad in &grant.capabilities {
                    capabilities.insert(
                        *capacidad,
                        protocols::oauth2::capability_config(
                            proveedor,
                            capacidad,
                            &grant.tokens,
                            identidad,
                        ),
                    );
                }
            }
            TrasGrant::CrearCuenta(capabilities)
        }
    }
}

/// Cómo se reparten las capacidades en pantallas de consentimiento (grants).
///
/// Un grant **por capacidad** cuando dos piden alcances distintos: así cada
/// refresh_token queda consentido sólo a su capacidad, y el token que emite no
/// lleva los alcances de otra dentro del mismo recurso. Un **solo** grant con
/// todas cuando piden lo mismo (una sola capacidad, o alcances compartidos):
/// compartir no sobre-autoriza. Es el mismo criterio `multi` con el que
/// `resource_plan` decide la clave del token, así lo que se escribe al conectar
/// es lo que la ruta de lectura busca al refrescar.
fn plan_de_grants(
    proveedor: &providers::Provider,
    capacidades: &[CapabilityType],
) -> Vec<Vec<CapabilityType>> {
    let alcances_de = |cap: &CapabilityType| -> std::collections::BTreeSet<String> {
        proveedor
            .scopes
            .get(cap)
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .collect()
    };
    let primero = capacidades.first().map(&alcances_de).unwrap_or_default();
    let multi = capacidades.iter().any(|c| alcances_de(c) != primero);
    if multi {
        capacidades.iter().map(|c| vec![*c]).collect()
    } else {
        vec![capacidades.to_vec()]
    }
}

/// Guarda los secretos de una cuenta OAuth recién conectada: el `client_secret`
/// si lo hay, y el par access/refresh de cada grant bajo su clave.
///
/// Con varios grants (consentimiento por capacidad) cada capacidad guarda su par
/// bajo `access:CAP`/`refresh:CAP`, para que el refresh de una quede consentido
/// sólo a sus alcances. Con un solo grant —una capacidad, o alcances
/// compartidos— van bajo `access`/`refresh`, el de siempre. El criterio
/// (`collected.len() > 1`) es el mismo `multi` de `resource_plan`, así lo que se
/// escribe acá es lo que la ruta de lectura busca después.
fn guardar_secretos_de_oauth(
    uid: u32,
    account_id: &str,
    proveedor: &providers::Provider,
    collected: &[pending::CollectedGrant],
) -> zbus::fdo::Result<()> {
    let guardar = |clave: &str, valor: &str| -> zbus::fdo::Result<()> {
        storage::SecretStore::store_secret(uid, account_id, clave, valor)
            .map_err(|e| FdoError::Failed(format!("Error al guardar '{clave}': {e}")))
    };

    if let Some(secreto) = proveedor.client_secret.as_deref().filter(|s| !s.is_empty()) {
        guardar("client_secret", secreto)?;
    }

    let multi = collected.len() > 1;
    for grant in collected {
        for capacidad in &grant.capabilities {
            let (clave_access, clave_refresh) = if multi {
                (
                    format!("access:{}", capacidad.as_id()),
                    format!("refresh:{}", capacidad.as_id()),
                )
            } else {
                ("access".to_string(), "refresh".to_string())
            };
            guardar(&clave_access, &grant.tokens.access)?;
            if let Some(refresh) = &grant.tokens.refresh {
                guardar(&clave_refresh, refresh)?;
            }
        }
    }
    Ok(())
}

/// Escribe la marca de reautenticación. Devuelve si cambió algo.
fn marcar_reauth(uid: u32, account_id: &str, necesita: bool) -> zbus::fdo::Result<bool> {
    let mut db = open_db(uid)?;
    db.set_needs_reauth(account_id, necesita)
        .map_err(|e| FdoError::Failed(format!("Error al marcar la cuenta: {e}")))
}

/// The system bus, always, in a released build.
///
/// Debug builds can be pointed at a session bus to exercise the whole chain
/// without root. Compiled out of release entirely rather than guarded at
/// runtime: a token broker that could be moved onto a bus the user controls
/// would be handing its requests to whatever claimed the name there.
#[cfg(debug_assertions)]
fn service_bus() -> zbus::Result<zbus::connection::Builder<'static>> {
    if std::env::var_os("VASAK_ACCOUNTS_TEST_ROOT").is_some() {
        tracing::warn!("MODO DE DESARROLLO: usando el bus de sesión");
        return zbus::connection::Builder::session();
    }
    zbus::connection::Builder::system()
}

#[cfg(not(debug_assertions))]
fn service_bus() -> zbus::Result<zbus::connection::Builder<'static>> {
    zbus::connection::Builder::system()
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Inicializamos el logging con tracing.
    // La variable de entorno RUST_LOG permite filtrar niveles:
    //   RUST_LOG=info   → mensajes info y superiores (por defecto)
    //   RUST_LOG=debug  → mensajes debug e info
    //   RUST_LOG=trace  → todos los mensajes (más verboso)
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    tracing::info!("Iniciando AccountManager…");

    // Construimos la conexión D-Bus en el bus de sesión:
    // 1. Solicitamos el nombre well-known 'ar.net.vasak.os.AccountManager'.
    // 2. Registramos nuestro objeto en la ruta '/ar/net/vasak/os/AccountManager'.
    // The system bus, as root. The tokens live in root-owned files now, so the
    // daemon has to be somewhere a program running as the user cannot be: a
    // service in the session could be replaced by anything that got there
    // first, and would be able to read the files it serves.
    let _connection = service_bus()
        .map_err(|e| format!("Error al conectar al bus del sistema: {}", e))?
        .name("ar.net.vasak.os.AccountManager")
        .map_err(|e| format!("Error al solicitar nombre D-Bus: {}", e))?
        .serve_at("/ar/net/vasak/os/AccountManager", AccountManager::default())
        .map_err(|e| format!("Error al registrar el servicio: {}", e))?
        .build()
        .await?;

    tracing::info!(
        "AccountManager corriendo en 'ar.net.vasak.os.AccountManager' \
         (objeto en '/ar/net/vasak/os/AccountManager')"
    );

    tracing::info!("Esperando peticiones… (Ctrl+C para detener)");

    // Mantenemos el proceso vivo hasta recibir Ctrl+C
    tokio::signal::ctrl_c().await?;

    tracing::info!("AccountManager detenido");

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::Account;

    /// **Lo que ven los clientes de `AccountManager` no cambia sin querer.**
    ///
    /// Los nombres, las firmas y las señales, leídos del `Introspect` que
    /// contesta el objeto de verdad, contra `dbus/ar.net.vasak.os.AccountManager.txt`.
    /// El archivo se escribió con la salida de zbus 4, antes de subir a la 5
    /// (`Vasak-OS/vasak-accounts#58`): la ventana de cuentas, el sincronizador y
    /// cada aplicación que pide un token hablan esta interfaz, y un salto del
    /// andamiaje de D-Bus no lo dice en ninguna otra prueba. Cambiarla a
    /// propósito es cambiar también ese archivo, en el mismo PR.
    #[tokio::test]
    async fn la_interfaz_de_cuentas_no_cambia_para_sus_clientes() {
        const PATH: &str = "/ar/net/vasak/os/AccountManager";
        let (_server, client) =
            vasak_accounts_common::introspection::serve_p2p(PATH, AccountManager::default())
                .await
                .unwrap();
        let xml = vasak_accounts_common::introspection::introspect(&client, PATH)
            .await
            .unwrap();
        let surface = vasak_accounts_common::introspection::interface_surface(
            &xml,
            "ar.net.vasak.os.AccountManager",
        )
        .expect("el objeto publica la interfaz");
        assert_eq!(
            surface,
            include_str!("../dbus/ar.net.vasak.os.AccountManager.txt"),
            "la interfaz cambió; si es a propósito, esto es lo que hay ahora:\n{surface}"
        );
    }

    /// Sin remitente no hay a quién atribuir el pedido, y **ningún** método que
    /// cambia algo o da un secreto sigue adelante: todos contestan `Failed`
    /// antes de tocar la base, el catálogo o la red.
    ///
    /// Por una conexión punto a punto, donde los mensajes llegan sin
    /// remitente: es el caso de un llamante que no se pudo identificar. Pasa
    /// además por cada método con su firma de verdad, así que también dice que
    /// siguen contestando por el bus con los argumentos que mandan sus clientes.
    #[tokio::test]
    async fn sin_identidad_del_llamante_ningun_metodo_sigue_adelante() {
        const PATH: &str = "/ar/net/vasak/os/AccountManager";
        const INTERFACE: &str = "ar.net.vasak.os.AccountManager";
        let (_server, client) =
            vasak_accounts_common::introspection::serve_p2p(PATH, AccountManager::default())
                .await
                .unwrap();
        // Cada método con los argumentos de su firma; lo que valen no importa,
        // porque ninguno tiene que llegar a mirarlos.
        async fn refused<B>(client: &zbus::Connection, method: &str, body: &B)
        where
            B: serde::Serialize + zbus::zvariant::DynamicType,
        {
            let result = client
                .call_method(None::<&str>, PATH, Some(INTERFACE), method, body)
                .await;
            let Err(zbus::Error::MethodError(name, detail, _)) = result else {
                panic!("{method} siguió adelante sin saber quién llama: {result:?}");
            };
            assert_eq!(
                name.as_str(),
                "org.freedesktop.DBus.Error.Failed",
                "{method}"
            );
            assert!(
                detail.as_deref().unwrap_or_default().contains("Sender"),
                "{method} tiene que frenar en la identidad: {detail:?}"
            );
        }

        refused(&client, "Ping", &()).await;
        refused(
            &client,
            "SetProviderCredentials",
            &("google", "id", "secreto"),
        )
        .await;
        refused(&client, "ClearProviderCredentials", &("google",)).await;
        refused(
            &client,
            "CompleteAuth",
            &("pedido", "codigo", "estado", "Trabajo"),
        )
        .await;
        refused(&client, "PollNextcloudLogin", &("pedido",)).await;
        refused(
            &client,
            "RegisterAccount",
            &("Trabajo", "custom", "{}", "{}"),
        )
        .await;
        refused(&client, "RemoveAccount", &("cuenta",)).await;
        refused(&client, "GetAccessToken", &("cuenta", "email")).await;
    }

    #[test]
    fn una_lista_de_capacidades_se_interpreta() {
        assert_eq!(
            parse_capabilities(r#"["email","calendar"]"#).unwrap(),
            vec![CapabilityType::Email, CapabilityType::Calendar],
        );
        assert_eq!(parse_capabilities("[]").unwrap(), vec![]);
    }

    /// Un nombre desconocido se rechaza en vez de ignorarse. Ignorarlo dejaría
    /// una cuenta conectada a la que le falta la mitad de lo que la persona
    /// creyó pedir, y el fallo aparecería recién cuando la app de calendario no
    /// encontrara nada.
    #[test]
    fn un_nombre_desconocido_frena_todo() {
        let error = parse_capabilities(r#"["email","calendario"]"#).unwrap_err();
        assert!(error.to_string().contains("calendario"), "{error}");
        assert!(
            error.to_string().contains("calendar"),
            "tiene que decir los válidos: {error}"
        );
    }

    /// Pedir dos veces lo mismo duplicaría los alcances en la URL, y hay
    /// proveedores que responden error por eso.
    #[test]
    fn las_capacidades_repetidas_se_piden_una_sola_vez() {
        assert_eq!(
            parse_capabilities(r#"["email","email","calendar"]"#).unwrap(),
            vec![CapabilityType::Email, CapabilityType::Calendar],
        );
    }

    #[test]
    fn lo_que_no_es_una_lista_de_nombres_se_rechaza() {
        for malo in [
            "",
            "email",
            "{}",
            r#"{"email":true}"#,
            "[1,2]",
            "[null]",
            "[[\"email\"]]",
        ] {
            assert!(
                parse_capabilities(malo).is_err(),
                "{malo:?} tenía que rechazarse"
            );
        }
    }

    /// El error de un JSON mal armado tiene que mostrar la forma esperada: es un
    /// error que ve quien programa una aplicación cliente.
    #[test]
    fn el_error_de_formato_muestra_un_ejemplo() {
        let error = parse_capabilities("no es json").unwrap_err().to_string();
        assert!(error.contains("[\"email\",\"calendar\"]"), "{error}");
    }

    /// `RegisterAccount` es para contraseñas escritas a mano. Los secretos de
    /// OAuth salen de `CompleteAuth`, que además guarda las URLs para renovar:
    /// aceptarlos por el otro camino dejaría cuentas que no se pueden refrescar.
    #[test]
    fn los_secretos_de_oauth_estan_nombrados() {
        assert!(SECRETOS_DE_OAUTH.contains(&"refresh"));
        assert!(SECRETOS_DE_OAUTH.contains(&"client_secret"));
        // `access` no está: una contraseña de aplicación de IMAP se guarda ahí y
        // sí se registra por RegisterAccount.
        assert!(!SECRETOS_DE_OAUTH.contains(&"access"));
    }

    /// Un proveedor OAuth2 de prueba con dirección para el calendario y no
    /// para Drive: lo que le pasa a Google hoy, en chico.
    fn catalogo_de_prueba() -> HashMap<String, providers::Provider> {
        let proveedor: providers::Provider = toml::from_str(
            r#"
                id = "amedias"
                display_name = "A medias"
                auth_url = "https://ejemplo.com/auth"
                token_url = "https://ejemplo.com/token"

                [scopes]
                calendar = ["cal"]
                drive = ["drv"]

                [endpoints.calendar]
                url = "https://ejemplo.com/caldav/"
            "#,
        )
        .unwrap();
        HashMap::from([(proveedor.id.clone(), proveedor)])
    }

    fn cuenta_con(provider_type: &str, capacidades: &[CapabilityType]) -> storage::Account {
        let capabilities = capacidades
            .iter()
            .map(|c| (*c, serde_json::json!({})))
            .collect();
        storage::Account::new("Alguien", provider_type, capabilities)
    }

    /// Lo que la barra lateral del gestor de archivos lee: de cada cuenta, lo
    /// que su proveedor todavía no puede dar, y sólo lo que la cuenta tiene.
    #[test]
    fn el_resumen_de_cada_cuenta_lleva_lo_que_su_proveedor_no_puede_dar() {
        let catalogo = catalogo_de_prueba();
        let cuentas = [
            cuenta_con(
                "amedias",
                &[CapabilityType::Calendar, CapabilityType::Drive],
            ),
            cuenta_con("amedias", &[CapabilityType::Calendar]),
        ];

        let resumenes = summarize_accounts(&cuentas, &catalogo);

        assert_eq!(resumenes.len(), 2);
        assert_eq!(resumenes[0].unavailable_capabilities, vec!["drive"]);
        assert_eq!(resumenes[0].capabilities, vec!["calendar", "drive"]);
        // La segunda no tiene Drive, así que no hay nada que marcar.
        assert!(resumenes[1].unavailable_capabilities.is_empty());
    }

    /// Un proveedor que ya no está en el catálogo no marca nada: no se inventa
    /// lo que no se sabe, y la cuenta sigue apareciendo en la lista.
    #[test]
    fn una_cuenta_de_un_proveedor_que_ya_no_esta_no_marca_nada() {
        let catalogo = catalogo_de_prueba();
        let cuentas = [cuenta_con("desaparecido", &[CapabilityType::Drive])];

        let resumenes = summarize_accounts(&cuentas, &catalogo);

        assert_eq!(resumenes.len(), 1);
        assert_eq!(resumenes[0].capabilities, vec!["drive"]);
        assert!(resumenes[0].unavailable_capabilities.is_empty());
    }

    // ---------------------------------------------------------------------------
    // Pruebas de concurrencia: el candado por uid
    // ---------------------------------------------------------------------------

    /// Un directorio temporal para las pruebas de concurrencia.
    fn dir_de_prueba() -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("vasak-accounts-conc-{}", uuid::Uuid::new_v4()));
        dir
    }

    /// Simula la sección crítica de `RegisterAccount`: abrir la base, agregar la
    /// cuenta y guardar.
    ///
    /// `pausa` se usa para forzar el interleaving en la prueba de sabotaje, donde
    /// no hay candado que serialice: las dos tareas tienen que cargar antes de que
    /// cualquiera agregue, o la segunda escritura pisa a la primera.
    async fn registrar(
        manager: AccountManager,
        dir: std::path::PathBuf,
        uid: u32,
        nombre: &'static str,
        pausa: Option<Arc<tokio::sync::Barrier>>,
    ) {
        manager
            .con_candado(uid, || async move {
                let mut db = AccountDatabase::in_directory(dir).unwrap();
                db.load().unwrap();
                match pausa {
                    Some(b) => {
                        b.wait().await;
                    }
                    None => {
                        tokio::task::yield_now().await;
                    }
                }
                db.add(Account::new(nombre, "imap", HashMap::new()))
                    .unwrap();
            })
            .await;
    }

    /// La prueba que pide el issue: dos `RegisterAccount` concurrentes del mismo
    /// uid, en bucle, y al final están las dos cuentas.
    #[tokio::test]
    async fn dos_registros_concurrentes_del_mismo_uid_no_pierden_cuentas() {
        let dir = dir_de_prueba();
        let manager = AccountManager::default();
        let uid = 1000;

        let m1 = manager.clone();
        let d1 = dir.clone();
        let m2 = manager.clone();
        let d2 = dir.clone();

        let t1 = tokio::spawn(async move { registrar(m1, d1, uid, "Uno", None).await });
        let t2 = tokio::spawn(async move { registrar(m2, d2, uid, "Dos", None).await });

        t1.await.unwrap();
        t2.await.unwrap();

        let mut db = AccountDatabase::in_directory(dir.clone()).unwrap();
        db.load().unwrap();
        assert_eq!(db.len(), 2, "las dos cuentas tienen que estar");

        std::fs::remove_dir_all(dir).unwrap_or_default();
    }

    /// Simula la sección crítica de `RemoveAccount`: abrir la base, borrar la
    /// cuenta y guardar.
    async fn remover(
        manager: AccountManager,
        dir: std::path::PathBuf,
        uid: u32,
        account_id: String,
        pausa: Option<Arc<tokio::sync::Barrier>>,
    ) {
        manager
            .con_candado(uid, || async move {
                let mut db = AccountDatabase::in_directory(dir).unwrap();
                db.load().unwrap();
                match pausa {
                    Some(b) => {
                        b.wait().await;
                    }
                    None => {
                        tokio::task::yield_now().await;
                    }
                }
                db.remove(&account_id).unwrap();
            })
            .await;
    }

    /// Dos `RemoveAccount` concurrentes del mismo uid: las dos cuentas tienen
    /// que desaparecer.
    #[tokio::test]
    async fn dos_remociones_concurrentes_del_mismo_uid_no_pierden_cuentas() {
        let dir = dir_de_prueba();
        let manager = AccountManager::default();
        let uid = 1000;

        // Crear dos cuentas primero.
        let mut db = AccountDatabase::in_directory(dir.clone()).unwrap();
        db.load().unwrap();
        let id1 = db.add(Account::new("Uno", "imap", HashMap::new())).unwrap();
        let id2 = db.add(Account::new("Dos", "imap", HashMap::new())).unwrap();
        drop(db);

        let m1 = manager.clone();
        let d1 = dir.clone();
        let m2 = manager.clone();
        let d2 = dir.clone();

        let t1 = tokio::spawn(async move { remover(m1, d1, uid, id1, None).await });
        let t2 = tokio::spawn(async move { remover(m2, d2, uid, id2, None).await });

        t1.await.unwrap();
        t2.await.unwrap();

        let mut db = AccountDatabase::in_directory(dir.clone()).unwrap();
        db.load().unwrap();
        assert_eq!(db.len(), 0, "las dos cuentas tienen que estar borradas");

        std::fs::remove_dir_all(dir).unwrap_or_default();
    }

    /// Simula la sección crítica de `marcar_reauth`: abrir la base, marcar la
    /// cuenta y guardar.
    ///
    /// `cambios` cuenta cuántas veces la marca cambió de verdad: con el candado,
    /// exactamente una de las dos llamadas concurrentes lo hace.
    async fn marcar_reauth_concurrente(
        manager: AccountManager,
        dir: std::path::PathBuf,
        uid: u32,
        account_id: String,
        necesita: bool,
        cambios: Arc<std::sync::atomic::AtomicUsize>,
        pausa: Option<Arc<tokio::sync::Barrier>>,
    ) {
        manager
            .con_candado(uid, || async move {
                let mut db = AccountDatabase::in_directory(dir).unwrap();
                db.load().unwrap();
                match pausa {
                    Some(b) => {
                        b.wait().await;
                    }
                    None => {
                        tokio::task::yield_now().await;
                    }
                }
                if db.set_needs_reauth(&account_id, necesita).unwrap() {
                    cambios.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
            })
            .await;
    }

    /// Dos `marcar_reauth` concurrentes del mismo uid con el mismo valor: la
    /// primera cambia la marca y la segunda la ve ya cambiada y no hace nada.
    ///
    /// Se cuenta cuántas veces `set_needs_reauth` devuelve `true` (es decir,
    /// cambió la marca). Con el candado, exactamente una de las dos llamadas
    /// cambia la marca. Sin el candado, ambas podrían cambiar la marca si cargan
    /// antes de que la otra escriba.
    #[tokio::test]
    async fn dos_marcas_concurrentes_del_mismo_uid_no_se_pisan() {
        let dir = dir_de_prueba();
        let manager = AccountManager::default();
        let uid = 1000;

        // Crear una cuenta primero.
        let mut db = AccountDatabase::in_directory(dir.clone()).unwrap();
        db.load().unwrap();
        let id = db.add(Account::new("Uno", "imap", HashMap::new())).unwrap();
        drop(db);

        let cambios = Arc::new(std::sync::atomic::AtomicUsize::new(0));

        let m1 = manager.clone();
        let d1 = dir.clone();
        let c1 = cambios.clone();
        let m2 = manager.clone();
        let d2 = dir.clone();
        let c2 = cambios.clone();

        let id1 = id.clone();
        let id2 = id.clone();
        let t1 = tokio::spawn(async move {
            marcar_reauth_concurrente(m1, d1, uid, id1, true, c1, None).await
        });
        let t2 = tokio::spawn(async move {
            marcar_reauth_concurrente(m2, d2, uid, id2, true, c2, None).await
        });

        t1.await.unwrap();
        t2.await.unwrap();

        assert_eq!(
            cambios.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "exactamente una de las dos marcas tiene que cambiar la cuenta"
        );

        std::fs::remove_dir_all(dir).unwrap_or_default();
    }

    /// Simula la sección crítica de `SetProviderCredentials`: guardar las
    /// credenciales del proveedor.
    async fn guardar_credenciales(
        manager: AccountManager,
        dir: std::path::PathBuf,
        uid: u32,
        provider_id: &'static str,
        client_id: &'static str,
        pausa: Option<Arc<tokio::sync::Barrier>>,
    ) {
        manager
            .con_candado(uid, || async move {
                match pausa {
                    Some(b) => {
                        b.wait().await;
                    }
                    None => {
                        tokio::task::yield_now().await;
                    }
                }
                providers::UserCredentials::store_in(
                    &dir,
                    provider_id,
                    Some(providers::UserCredentials {
                        client_id: client_id.to_string(),
                        client_secret: None,
                    }),
                )
                .unwrap();
            })
            .await;
    }

    /// Dos `SetProviderCredentials` concurrentes del mismo uid para proveedores
    /// distintos: las dos credenciales tienen que estar.
    #[tokio::test]
    async fn dos_credenciales_concurrentes_del_mismo_uid_no_se_pisan() {
        let dir = dir_de_prueba();
        let manager = AccountManager::default();
        let uid = 1000;

        let m1 = manager.clone();
        let d1 = dir.clone();
        let m2 = manager.clone();
        let d2 = dir.clone();

        let t1 =
            tokio::spawn(
                async move { guardar_credenciales(m1, d1, uid, "google", "id-1", None).await },
            );
        let t2 = tokio::spawn(async move {
            guardar_credenciales(m2, d2, uid, "microsoft", "id-2", None).await
        });

        t1.await.unwrap();
        t2.await.unwrap();

        let credenciales =
            providers::UserCredentials::load_from(&dir.join("providers.json")).unwrap();
        assert_eq!(
            credenciales.len(),
            2,
            "las dos credenciales tienen que estar"
        );
        assert_eq!(credenciales["google"].client_id, "id-1");
        assert_eq!(credenciales["microsoft"].client_id, "id-2");

        std::fs::remove_dir_all(dir).unwrap_or_default();
    }

    // ---------------------------------------------------------------------------
    // Endurecimiento de LDAP (#113): secretos en la configuración y migración
    // ---------------------------------------------------------------------------

    /// **F2.** `GetAccountData` devuelve el config tal cual a cualquier app con
    /// permiso, así que una `ldap_password` ahí quedaría a la vista: el alta se
    /// rechaza con `InvalidArgs`, y como el guard corre antes de abrir la base no
    /// queda nada registrado ni nada que `GetAccountData` pueda devolver.
    #[test]
    fn una_ldap_password_en_la_configuracion_se_rechaza() {
        let capabilities = HashMap::from([(
            CapabilityType::Contacts,
            serde_json::json!({"ldap_url": "ldaps://ad.ejemplo.com", "ldap_password": "x"}),
        )]);

        let error = reject_secrets_in_config(&capabilities).unwrap_err();

        match error {
            FdoError::InvalidArgs(mensaje) => {
                assert!(mensaje.contains("ldap_password"), "{mensaje}");
                assert!(mensaje.contains("secrets_json"), "{mensaje}");
            }
            otro => panic!("tenía que ser InvalidArgs, fue {otro:?}"),
        }
    }

    /// El secreto se rechaza aunque venga en *otra* capacidad que la primera, y
    /// una configuración sin secretos pasa: el guard no frena altas legítimas.
    #[test]
    fn el_guard_de_secretos_mira_todas_las_capacidades_y_deja_pasar_lo_limpio() {
        let limpia = HashMap::from([
            (
                CapabilityType::Contacts,
                serde_json::json!({"ldap_url": "ldaps://ad.ejemplo.com"}),
            ),
            (CapabilityType::Email, serde_json::json!({})),
        ]);
        assert!(reject_secrets_in_config(&limpia).is_ok());

        let con_secreto = HashMap::from([
            (CapabilityType::Email, serde_json::json!({})),
            (
                CapabilityType::Contacts,
                serde_json::json!({"ldap_password": "x"}),
            ),
        ]);
        assert!(matches!(
            reject_secrets_in_config(&con_secreto),
            Err(FdoError::InvalidArgs(_))
        ));
    }

    fn proveedor_ldap(extra: &str) -> providers::Provider {
        toml::from_str(&format!(
            r#"
                id = "ad-corp"
                display_name = "AD corporativo"
                kind = "ldap"
                {extra}
            "#
        ))
        .unwrap()
    }

    /// **Migración.** Un LDAP pre-provisionado (catálogo con `ldap_password`) y
    /// un alta sin `access`: la contraseña del catálogo queda en el llavero bajo
    /// `access`, que es donde el sync la busca. Sin la migración la cuenta nunca
    /// sincronizaría («la contraseña guardada está vacía»).
    #[test]
    fn un_ldap_preprovisionado_sin_access_copia_la_clave_del_catalogo() {
        let dir = dir_de_prueba();
        let proveedor = proveedor_ldap(r#"ldap_password = "la-del-catalogo""#);

        let migro = migrate_ldap_secret(&dir, "cuenta-1", Some(&proveedor), false).unwrap();

        assert!(migro);
        assert_eq!(
            storage::SecretStore::get_secret_in(&dir, "cuenta-1", "access").unwrap(),
            "la-del-catalogo"
        );
        std::fs::remove_dir_all(dir).unwrap_or_default();
    }

    /// Control: un alta manual que **sí** trae `access` no se pisa con la del
    /// catálogo, aunque el proveedor la tenga.
    #[test]
    fn un_alta_con_access_no_se_pisa_con_la_clave_del_catalogo() {
        let dir = dir_de_prueba();
        let proveedor = proveedor_ldap(r#"ldap_password = "la-del-catalogo""#);
        storage::SecretStore::store_secret_in(&dir, "cuenta-1", "access", "la-que-escribio")
            .unwrap();

        let migro = migrate_ldap_secret(&dir, "cuenta-1", Some(&proveedor), true).unwrap();

        assert!(!migro);
        assert_eq!(
            storage::SecretStore::get_secret_in(&dir, "cuenta-1", "access").unwrap(),
            "la-que-escribio"
        );
        std::fs::remove_dir_all(dir).unwrap_or_default();
    }

    /// Sin nada que migrar no se escribe nada: ni proveedor, ni clave en el
    /// catálogo (ausente o en blanco), ni un proveedor que no es LDAP.
    #[test]
    fn sin_clave_ldap_en_el_catalogo_no_se_migra_nada() {
        let dir = dir_de_prueba();
        let casos = [
            None,
            Some(proveedor_ldap("")),
            Some(proveedor_ldap(r#"ldap_password = "  ""#)),
            Some(
                toml::from_str(
                    r#"
                        id = "otro"
                        display_name = "Otro"
                        kind = "carddav"
                        ldap_password = "no-es-ldap"
                    "#,
                )
                .unwrap(),
            ),
        ];

        for proveedor in &casos {
            let migro = migrate_ldap_secret(&dir, "cuenta-1", proveedor.as_ref(), false).unwrap();
            assert!(!migro, "{proveedor:?}");
        }
        assert!(storage::SecretStore::get_secret_in(&dir, "cuenta-1", "access").is_err());
        std::fs::remove_dir_all(dir).unwrap_or_default();
    }

    /// Un proveedor con tres capacidades: calendario y contactos piden alcances
    /// distintos; `drive` repite los de calendario.
    fn proveedor_con_alcances() -> providers::Provider {
        toml::from_str(
            r#"
                id = "p"
                display_name = "P"
                auth_url = "https://ejemplo.com/auth"
                token_url = "https://ejemplo.com/token"

                [scopes]
                calendar = ["cal"]
                contacts = ["con"]
                drive = ["cal"]
            "#,
        )
        .unwrap()
    }

    /// Alcances distintos: un grant por capacidad, en el orden pedido, para que
    /// cada refresh_token quede consentido sólo a lo suyo.
    #[test]
    fn alcances_distintos_dan_un_grant_por_capacidad() {
        let grants = plan_de_grants(
            &proveedor_con_alcances(),
            &[CapabilityType::Calendar, CapabilityType::Contacts],
        );
        assert_eq!(
            grants,
            vec![
                vec![CapabilityType::Calendar],
                vec![CapabilityType::Contacts]
            ]
        );
    }

    /// Alcances iguales —o una sola capacidad— alcanzan con una sola pantalla de
    /// consentimiento con todas: compartir no sobre-autoriza.
    #[test]
    fn alcances_iguales_o_una_sola_capacidad_dan_un_solo_grant() {
        let proveedor = proveedor_con_alcances();
        assert_eq!(
            plan_de_grants(
                &proveedor,
                &[CapabilityType::Calendar, CapabilityType::Drive]
            ),
            vec![vec![CapabilityType::Calendar, CapabilityType::Drive]]
        );
        assert_eq!(
            plan_de_grants(&proveedor, &[CapabilityType::Contacts]),
            vec![vec![CapabilityType::Contacts]]
        );
    }

    use crate::protocols::oauth2::FreshTokens;

    fn grant_de(cap: CapabilityType, horas: i64) -> pending::CollectedGrant {
        pending::CollectedGrant {
            capabilities: vec![cap],
            tokens: FreshTokens {
                access: format!("a-{horas}"),
                refresh: Some(format!("r-{horas}")),
                expires_at: Some(chrono::Utc::now() + chrono::Duration::hours(horas)),
            },
        }
    }

    /// Con grants pendientes la cuenta no se crea: se abre el primero de la cola y
    /// quedan los demás.
    #[test]
    fn con_grants_pendientes_se_pide_el_proximo_y_queda_el_resto() {
        let proveedor = proveedor_con_alcances();
        let (cal, con, dri) = (
            CapabilityType::Calendar,
            CapabilityType::Contacts,
            CapabilityType::Drive,
        );

        match tras_canjear_grant(&proveedor, vec![vec![con], vec![dri]], &[], None) {
            TrasGrant::ProximoGrant { capacidades, resto } => {
                assert_eq!(capacidades, vec![con]);
                assert_eq!(resto, vec![vec![dri]]);
            }
            TrasGrant::CrearCuenta(_) => panic!("faltaban grants y creó la cuenta"),
        }

        match tras_canjear_grant(&proveedor, vec![vec![cal]], &[], None) {
            TrasGrant::ProximoGrant { capacidades, resto } => {
                assert_eq!(capacidades, vec![cal]);
                assert!(resto.is_empty(), "{resto:?}");
            }
            TrasGrant::CrearCuenta(_) => panic!("faltaba un grant y creó la cuenta"),
        }
    }

    /// Sin grants pendientes se crea la cuenta: un config por capacidad de todos
    /// los grants, cada uno con el vencimiento y la identidad de SU grant.
    #[test]
    fn sin_grants_pendientes_cada_capacidad_lleva_los_tokens_de_su_grant() {
        let proveedor = proveedor_con_alcances();
        let (cal, con) = (CapabilityType::Calendar, CapabilityType::Contacts);
        let collected = [grant_de(cal, 1), grant_de(con, 5)];

        let TrasGrant::CrearCuenta(configs) =
            tras_canjear_grant(&proveedor, vec![], &collected, Some("pepe@x.com"))
        else {
            panic!("no faltaban grants y no creó la cuenta");
        };

        assert_eq!(configs.len(), 2, "{configs:?}");
        for (cap, grant) in [(cal, &collected[0]), (con, &collected[1])] {
            let config = configs.get(&cap).expect("falta la capacidad");
            assert_eq!(
                config["expires_at"],
                grant.tokens.expires_at.unwrap().to_rfc3339(),
                "{cap:?} no lleva el vencimiento de su grant"
            );
            assert_eq!(config["username"], "pepe@x.com");
        }
        assert_ne!(configs[&cal]["expires_at"], configs[&con]["expires_at"]);
        assert_eq!(configs[&cal]["scopes"], serde_json::json!(["cal"]));
        assert_eq!(configs[&con]["scopes"], serde_json::json!(["con"]));
    }
}
