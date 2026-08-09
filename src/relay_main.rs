use crate::identity::{verify_signature, IdentityStore};
use crate::messaging::AgentMessage;
use crate::policy::{PolicyDecision, PolicyStore, RateLimiter};
use clap::Args;
use futures_util::{SinkExt, StreamExt};
use hyper::body::HttpBody;
use hyper::service::{make_service_fn, service_fn};
use hyper::upgrade::Upgraded;
use hyper::{Body, Method, Request, Response, Server, StatusCode};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::convert::Infallible;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::{mpsc, RwLock};
use tokio_tungstenite::{tungstenite::Message, WebSocketStream};

#[derive(Args)]
pub struct RelayArgs {
    #[arg(short, long, default_value = "127.0.0.1:9741")]
    pub bind: String,
    #[arg(long)]
    pub state_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AgentState {
    id: String,
    hostname: String,
    public_key: String,
    noise_public_key: String,
    last_seen: String,
    sig: String,
}

impl AgentState {
    fn signing_bytes(&self) -> Vec<u8> {
        format!(
            "register:{}:{}:{}:{}:{}",
            self.id, self.hostname, self.public_key, self.noise_public_key, self.last_seen
        )
        .into_bytes()
    }
}

const WS_CHANNEL_CAPACITY: usize = 1_000;
type WsSender = mpsc::Sender<String>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WsPush {
    Delivered,
    Offline,
    Full,
}

struct AppState {
    agents: RwLock<HashMap<String, AgentState>>,
    /// Connected WebSocket clients: agent_id -> list of senders
    ws_clients: RwLock<HashMap<String, WsSender>>,
    /// Canli durum (pi-intercom tarzi): agent_id -> "idle" | "thinking" | "tool:<name>"
    /// Display metadata'dir, auth degil. Register imza formatini bozmamak icin
    /// ayri map'te tutulur; /status POST ile guncellenir, /agents'ta birlestirilir.
    statuses: RwLock<HashMap<String, String>>,
    limiter: RwLock<RateLimiter>,
    policy_store: PolicyStore,
    seen_messages: RwLock<ReplayCache>,
    pending: RwLock<HashMap<String, VecDeque<String>>>,
    pending_path: PathBuf,
    /// Teslim edilip ack'lenen mesajlar burada saklanir; ajan sonradan
    /// baglanip `/history` ile ben-yokken-ne-geldi'yi geri cekebilsin diye.
    archive: RwLock<HashMap<String, VecDeque<String>>>,
    archive_path: PathBuf,
    pins: RwLock<HashMap<String, (String, String)>>,
    pins_path: PathBuf,
    ws_proofs: RwLock<ReplayCache>,
}

type SharedState = Arc<AppState>;

pub async fn run(cli: RelayArgs) -> Result<(), Box<dyn std::error::Error>> {
    let state_dir = cli.state_dir.unwrap_or_else(|| {
        dirs::home_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join(".svelka/wire-relay")
    });
    std::fs::create_dir_all(&state_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700))?;
    }
    let pins_path = state_dir.join("identity-pins.json");
    let pending_path = state_dir.join("pending.json");
    let archive_path = state_dir.join("archive.json");
    let pins = load_pins(&pins_path)?;
    let pending = load_pending(&pending_path)?;
    let archive = load_pending(&archive_path)?;
    // Reboot sonrasi: pinlenmis kimliklerden agents map'ini onceden doldur.
    // Boylece gonderen henuz yeniden register olmasa bile /agents onun
    // anahtarini verir, gecmis mesajlar (history) cozulebilir kalir.
    let mut initial_agents = HashMap::new();
    for (id, (public_key, noise_public_key)) in &pins {
        initial_agents.insert(
            id.clone(),
            AgentState {
                id: id.clone(),
                hostname: String::new(),
                public_key: public_key.clone(),
                noise_public_key: noise_public_key.clone(),
                last_seen: String::new(),
                sig: String::new(),
            },
        );
    }
    let state: SharedState = Arc::new(AppState {
        agents: RwLock::new(initial_agents),
        ws_clients: RwLock::new(HashMap::new()),
        statuses: RwLock::new(HashMap::new()),
        limiter: RwLock::new(RateLimiter::new()),
        policy_store: PolicyStore::new(),
        seen_messages: RwLock::new(ReplayCache::new(100_000)),
        pending: RwLock::new(pending),
        pending_path,
        archive: RwLock::new(archive),
        archive_path,
        pins: RwLock::new(pins),
        pins_path,
        ws_proofs: RwLock::new(ReplayCache::new(100_000)),
    });

    let policy = state.policy_store.load();
    println!(
        "Svelka Relay starting on {}\n  rate_limit: {}/min  max_size: {}  deny_list: {}  ws: enabled",
        cli.bind,
        policy.rate_limit_per_min,
        policy.max_message_size,
        policy.deny_list.len()
    );

    println!("Relay ready. Press Ctrl+C to stop.");
    run_http_api(cli.bind, state).await?;
    println!("Shutting down.");
    Ok(())
}

async fn run_http_api(bind: String, state: SharedState) -> Result<(), Box<dyn std::error::Error>> {
    let make_svc = make_service_fn(move |_conn| {
        let state = state.clone();
        async move { Ok::<_, Infallible>(service_fn(move |req| handle_request(req, state.clone()))) }
    });

    let addr: std::net::SocketAddr = bind.parse()?;
    let server = Server::try_bind(&addr)?
        .serve(make_svc)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        });
    server.await?;
    Ok(())
}

/// Push a message to a target agent via WebSocket if connected.
fn try_send_ws(sender: &WsSender, msg: &serde_json::Value) -> WsPush {
    let json = serde_json::to_string(msg).unwrap_or_default();
    match sender.try_send(json) {
        Ok(()) => WsPush::Delivered,
        Err(mpsc::error::TrySendError::Full(_)) => WsPush::Full,
        Err(mpsc::error::TrySendError::Closed(_)) => WsPush::Offline,
    }
}

async fn push_via_ws(state: &AppState, target: &str, msg: &serde_json::Value) -> WsPush {
    let clients = state.ws_clients.read().await;
    if let Some(sender) = clients.get(target) {
        try_send_ws(sender, msg)
    } else {
        WsPush::Offline
    }
}

async fn handle_request(
    req: Request<Body>,
    state: SharedState,
) -> Result<Response<Body>, hyper::Error> {
    // WebSocket upgrade: GET /ws?agent=<id>
    if req.method() == Method::GET && req.uri().path() == "/ws" {
        let params: HashMap<String, String> = req
            .uri()
            .query()
            .map(|q| {
                url::form_urlencoded::parse(q.as_bytes())
                    .into_owned()
                    .collect()
            })
            .unwrap_or_default();
        let agent_id = params.get("agent").cloned().unwrap_or_default();
        let timestamp = params.get("timestamp").cloned().unwrap_or_default();
        let signature = params.get("sig").cloned().unwrap_or_default();
        let authorized = if IdentityStore::validate_id(&agent_id) && timestamp_is_fresh(&timestamp)
        {
            let agents = state.agents.read().await;
            agents.get(&agent_id).is_some_and(|agent| {
                verify_signature(
                    &agent.public_key,
                    format!("ws:{agent_id}:{timestamp}").as_bytes(),
                    &signature,
                )
                .is_ok()
            })
        } else {
            false
        };
        if !authorized {
            let mut resp = Response::new(Body::from(r#"{"error":"unauthorized"}"#));
            *resp.status_mut() = StatusCode::UNAUTHORIZED;
            return Ok(resp);
        }
        if !hyper_tungstenite::is_upgrade_request(&req) {
            let mut resp = Response::new(Body::from("WebSocket upgrade required"));
            *resp.status_mut() = StatusCode::BAD_REQUEST;
            return Ok(resp);
        }
        // Replay kontrolu: proof'u yalnizca GORULMUS mu diye bak; henuz HARCAMA.
        // Onceki hata: insert (harca) upgrade'den ONCE yapiliyordu; upgrade veya
        // sonraki adim basarisiz olursa proof bosa harcanmis kalir ve mesru bir
        // yeniden baglanti "409 replayed" yer. Harcamayi upgrade BASARILI olduktan
        // sonraya aliyoruz (asagida).
        if state.ws_proofs.read().await.contains(&signature) {
            let mut resp = Response::new(Body::from(r#"{"error":"replayed auth proof"}"#));
            *resp.status_mut() = StatusCode::CONFLICT;
            return Ok(resp);
        }

        let (response, websocket) = match hyper_tungstenite::upgrade(req, None) {
            Ok(pair) => pair,
            Err(e) => {
                eprintln!("WS upgrade error: {e}");
                let mut resp = Response::new(Body::from("WebSocket upgrade failed"));
                *resp.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
                return Ok(resp);
            }
        };
        // Upgrade basarili: proof'u simdi harca (tek-kullanimlik replay korumasi).
        state.ws_proofs.write().await.insert(&signature);

        let state_ws = state.clone();
        let agent_id_ws = agent_id.clone();
        tokio::spawn(async move {
            match websocket.await {
                Ok(ws) => handle_ws_connection(ws, state_ws, &agent_id_ws).await,
                Err(e) => eprintln!("WS handshake failed for {agent_id_ws}: {e}"),
            }
        });

        println!("WS connected: {agent_id}");
        return Ok(response);
    }

    // HTTP routes
    let mut response = Response::new(Body::empty());

    match (req.method(), req.uri().path()) {
        (&Method::GET, "/health") => {
            *response.body_mut() = Body::from(r#"{"status":"ok"}"#);
        }
        (&Method::GET, "/agents") => {
            let agents = state.agents.read().await;
            let clients = state.ws_clients.read().await;
            let statuses = state.statuses.read().await;
            let query = req.uri().query().unwrap_or("");
            let params: HashMap<String, String> =
                url::form_urlencoded::parse(query.as_bytes())
                    .into_owned()
                    .collect();
            let online_only = params.get("online").map(|v| v == "true").unwrap_or(false);
            let list: Vec<serde_json::Value> = agents
                .values()
                .filter(|a| !online_only || clients.contains_key(&a.id))
                .map(|a| {
                    let status = if clients.contains_key(&a.id) { "online" } else { "offline" };
                    // Canli durum: online ise statuses map'inden idle/thinking/tool:<name>
                    let live = if status == "online" {
                        statuses.get(&a.id).cloned().unwrap_or_else(|| "idle".into())
                    } else {
                        String::new()
                    };
                    serde_json::json!({
                        "id": a.id,
                        "hostname": a.hostname,
                        "public_key": a.public_key,
                        "noise_public_key": a.noise_public_key,
                        "last_seen": a.last_seen,
                        "status": status,
                        "live": live,
                    })
                })
                .collect();
            let json = serde_json::to_string(&list).unwrap_or_else(|_| "[]".into());
            *response.body_mut() = Body::from(json);
        }
        (&Method::POST, "/status") => {
            // Canli durum guncelle: {"id": "...", "status": "idle|thinking|tool:<name>"}
            // Display metadata'dir; imza zorunlu degil (register zaten kimligi dogruladi).
            let max_size = state.policy_store.load().max_message_size;
            let Some(body_bytes) = read_body_limited(req.into_body(), max_size).await? else {
                *response.status_mut() = StatusCode::PAYLOAD_TOO_LARGE;
                *response.body_mut() = Body::from(r#"{"error":"too_large"}"#);
                return Ok(response);
            };
            if let Ok(payload) = serde_json::from_slice::<serde_json::Value>(&body_bytes) {
                let id = payload.get("id").and_then(serde_json::Value::as_str).unwrap_or("");
                let status = payload.get("status").and_then(serde_json::Value::as_str).unwrap_or("");
                if id.is_empty() || status.is_empty() {
                    *response.status_mut() = StatusCode::BAD_REQUEST;
                    *response.body_mut() = Body::from(r#"{"error":"id and status required"}"#);
                    return Ok(response);
                }
                // Sadece bilinen agent'lar status guncelleyebilir.
                let known = state.agents.read().await.contains_key(id);
                if !known {
                    *response.status_mut() = StatusCode::NOT_FOUND;
                    *response.body_mut() = Body::from(r#"{"error":"unknown agent"}"#);
                    return Ok(response);
                }
                state.statuses.write().await.insert(id.to_string(), status.to_string());
                *response.body_mut() = Body::from(r#"{"status":"ok"}"#);
            } else {
                *response.status_mut() = StatusCode::BAD_REQUEST;
                *response.body_mut() = Body::from(r#"{"error":"invalid json"}"#);
            }
        }
        (&Method::GET, "/history") => {
            // Ben-yokken-ne-geldi: arsivlenmis (ack'lenmis) + hala bekleyen
            // mesajlar. ?agent=<id> zorunlu, ?since=<unix_ms> opsiyonel filtre.
            let query = req.uri().query().unwrap_or("");
            // Proper URL-decode (%3A, + vb.) icin form_urlencoded kullan; elle
            // split timestamp'teki : ve + karakterlerini bozuyordu.
            let params: HashMap<String, String> =
                url::form_urlencoded::parse(query.as_bytes())
                    .into_owned()
                    .collect();
            match params.get("agent") {
                Some(agent_id) => {
                    // timestamp'ler RFC3339 string; leksikografik siralama =
                    // kronolojik siralama, bu yuzden string >= yeterli.
                    let since = params.get("since").cloned().unwrap_or_default();
                    let mut history: Vec<String> = Vec::new();
                    if let Some(archived) = state.archive.read().await.get(agent_id) {
                        history.extend(archived.iter().cloned());
                    }
                    if let Some(waiting) = state.pending.read().await.get(agent_id) {
                        history.extend(waiting.iter().cloned());
                    }
                    let filtered: Vec<serde_json::Value> = history
                        .into_iter()
                        .filter_map(|encoded| {
                            serde_json::from_str::<serde_json::Value>(&encoded).ok()
                        })
                        .filter(|value| {
                            since.is_empty()
                                || value
                                    .get("timestamp")
                                    .and_then(serde_json::Value::as_str)
                                    .is_none_or(|ts| ts >= since.as_str())
                        })
                        .collect();
                    let json =
                        serde_json::to_string(&filtered).unwrap_or_else(|_| "[]".into());
                    *response.body_mut() = Body::from(json);
                }
                None => {
                    *response.status_mut() = StatusCode::BAD_REQUEST;
                    *response.body_mut() =
                        Body::from(r#"{"error":"missing ?agent=<id>"}"#);
                }
            }
        }
        (&Method::POST, "/register") => {
            let max_size = state.policy_store.load().max_message_size;
            let Some(body_bytes) = read_body_limited(req.into_body(), max_size).await? else {
                *response.status_mut() = StatusCode::PAYLOAD_TOO_LARGE;
                *response.body_mut() = Body::from(r#"{"error":"too_large"}"#);
                return Ok(response);
            };
            let body_len = body_bytes.len();

            if let Ok(agent) = serde_json::from_slice::<AgentState>(&body_bytes) {
                if !IdentityStore::validate_id(&agent.id)
                    || !valid_noise_public_key(&agent.noise_public_key)
                    || !timestamp_is_fresh(&agent.last_seen)
                    || verify_signature(&agent.public_key, &agent.signing_bytes(), &agent.sig)
                        .is_err()
                {
                    *response.status_mut() = StatusCode::UNAUTHORIZED;
                    *response.body_mut() = Body::from(r#"{"error":"invalid registration proof"}"#);
                    return Ok(response);
                }
                let mut limiter = state.limiter.write().await;
                match state.policy_store.check(&agent.id, body_len, &mut limiter) {
                    PolicyDecision::Deny(reason) => {
                        *response.status_mut() = StatusCode::FORBIDDEN;
                        *response.body_mut() = Body::from(
                            serde_json::json!({"error":"denied","reason":reason}).to_string(),
                        );
                    }
                    PolicyDecision::RateLimited => {
                        *response.status_mut() = StatusCode::TOO_MANY_REQUESTS;
                        *response.body_mut() =
                            Body::from(r#"{"error":"rate_limited","retry_after_ms":60000}"#);
                    }
                    PolicyDecision::CircuitOpen => {
                        *response.status_mut() = StatusCode::TOO_MANY_REQUESTS;
                        *response.body_mut() =
                            Body::from(r#"{"error":"circuit_open","retry_after_ms":600000}"#);
                    }
                    PolicyDecision::TooLarge(actual, max) => {
                        *response.status_mut() = StatusCode::PAYLOAD_TOO_LARGE;
                        *response.body_mut() = Body::from(
                            serde_json::json!({"error":"too_large","actual":actual,"max":max})
                                .to_string(),
                        );
                    }
                    PolicyDecision::Allow => {
                        let mut pins = state.pins.write().await;
                        if pins.get(&agent.id).is_some_and(|known| {
                            known.0 != agent.public_key || known.1 != agent.noise_public_key
                        }) {
                            *response.status_mut() = StatusCode::CONFLICT;
                            *response.body_mut() =
                                Body::from(r#"{"error":"persistent identity key conflict"}"#);
                            return Ok(response);
                        }
                        pins.insert(
                            agent.id.clone(),
                            (agent.public_key.clone(), agent.noise_public_key.clone()),
                        );
                        if let Err(error) = persist_pins(&state.pins_path, &pins) {
                            *response.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
                            *response.body_mut() = Body::from(
                                serde_json::json!({"error":"pin persistence failed","detail":error.to_string()})
                                    .to_string(),
                            );
                            return Ok(response);
                        }
                        let mut agents = state.agents.write().await;
                        if agents.get(&agent.id).is_some_and(|known| {
                            known.public_key != agent.public_key
                                || known.noise_public_key != agent.noise_public_key
                        }) {
                            *response.status_mut() = StatusCode::CONFLICT;
                            *response.body_mut() =
                                Body::from(r#"{"error":"identity key conflict"}"#);
                            return Ok(response);
                        }
                        agents.insert(agent.id.clone(), agent);
                        *response.status_mut() = StatusCode::CREATED;
                        *response.body_mut() = Body::from(r#"{"status":"registered"}"#);
                    }
                }
            } else {
                *response.status_mut() = StatusCode::BAD_REQUEST;
                *response.body_mut() = Body::from(r#"{"error":"invalid json"}"#);
            }
        }
        (&Method::POST, "/send") => {
            let max_size = state.policy_store.load().max_message_size;
            let Some(body_bytes) = read_body_limited(req.into_body(), max_size).await? else {
                *response.status_mut() = StatusCode::PAYLOAD_TOO_LARGE;
                *response.body_mut() = Body::from(r#"{"error":"too_large"}"#);
                return Ok(response);
            };
            let body_len = body_bytes.len();

            if let Ok(signed_message) = serde_json::from_slice::<AgentMessage>(&body_bytes) {
                let sender = signed_message.from_id().unwrap_or("");
                let to = signed_message.to_id();
                let authenticated = {
                    let agents = state.agents.read().await;
                    agents.get(sender).is_some_and(|agent| {
                        signed_message.signature().is_some_and(|signature| {
                            verify_signature(
                                &agent.public_key,
                                &signed_message.signing_bytes(),
                                signature,
                            )
                            .is_ok()
                        })
                    })
                };
                if !authenticated {
                    *response.status_mut() = StatusCode::UNAUTHORIZED;
                    *response.body_mut() = Body::from(r#"{"error":"invalid sender signature"}"#);
                    return Ok(response);
                }
                if !signed_message.timestamp().is_some_and(timestamp_is_fresh) {
                    *response.status_mut() = StatusCode::UNAUTHORIZED;
                    *response.body_mut() = Body::from(r#"{"error":"stale message"}"#);
                    return Ok(response);
                }
                let Some(message_id) = signed_message.message_id() else {
                    *response.status_mut() = StatusCode::BAD_REQUEST;
                    *response.body_mut() = Body::from(r#"{"error":"message id required"}"#);
                    return Ok(response);
                };
                let msg = serde_json::to_value(&signed_message).unwrap_or_default();

                // Policy check
                {
                    let mut limiter = state.limiter.write().await;
                    match state.policy_store.check(sender, body_len, &mut limiter) {
                        PolicyDecision::Deny(reason) => {
                            *response.status_mut() = StatusCode::FORBIDDEN;
                            *response.body_mut() = Body::from(
                                serde_json::json!({"error":"denied","reason":reason}).to_string(),
                            );
                            return Ok(response);
                        }
                        PolicyDecision::RateLimited => {
                            *response.status_mut() = StatusCode::TOO_MANY_REQUESTS;
                            *response.body_mut() =
                                Body::from(r#"{"error":"rate_limited","retry_after_ms":60000}"#);
                            return Ok(response);
                        }
                        PolicyDecision::CircuitOpen => {
                            *response.status_mut() = StatusCode::TOO_MANY_REQUESTS;
                            *response.body_mut() =
                                Body::from(r#"{"error":"circuit_open","retry_after_ms":600000}"#);
                            return Ok(response);
                        }
                        PolicyDecision::TooLarge(actual, max) => {
                            *response.status_mut() = StatusCode::PAYLOAD_TOO_LARGE;
                            *response.body_mut() = Body::from(
                                serde_json::json!({"error":"too_large","actual":actual,"max":max})
                                    .to_string(),
                            );
                            return Ok(response);
                        }
                        PolicyDecision::Allow => { /* proceed */ }
                    }
                }
                {
                    let mut seen = state.seen_messages.write().await;
                    if !seen.insert(message_id) {
                        *response.status_mut() = StatusCode::CONFLICT;
                        *response.body_mut() = Body::from(r#"{"error":"replay"}"#);
                        return Ok(response);
                    }
                }

                if let Some(to) = to {
                    let encoded = serde_json::to_string(&msg).unwrap_or_default();
                    {
                        let mut pending = state.pending.write().await;
                        let queue = pending.entry(to.to_string()).or_default();
                        if queue.len() >= 1_000 {
                            state.seen_messages.write().await.remove(message_id);
                            *response.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
                            *response.body_mut() = Body::from(r#"{"error":"target queue full"}"#);
                            return Ok(response);
                        }
                        queue.push_back(encoded);
                        if let Err(error) = persist_pending(&state.pending_path, &pending) {
                            pending.get_mut(to).and_then(VecDeque::pop_back);
                            state.seen_messages.write().await.remove(message_id);
                            *response.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
                            *response.body_mut() = Body::from(
                                serde_json::json!({"error":"queue persistence failed","detail":error.to_string()})
                                    .to_string(),
                            );
                            return Ok(response);
                        }
                    }
                    let ws_push = push_via_ws(&state, to, &msg).await;
                    let method = if ws_push == WsPush::Delivered { "ws" } else { "relay_queue" };
                    *response.status_mut() = StatusCode::OK;
                    *response.body_mut() = Body::from(
                        serde_json::json!({"status":"accepted","via":method}).to_string(),
                    );
                } else {
                    state.seen_messages.write().await.remove(message_id);
                    *response.status_mut() = StatusCode::BAD_REQUEST;
                    *response.body_mut() = Body::from(r#"{"error":"missing 'to' field"}"#);
                }
            } else {
                *response.status_mut() = StatusCode::BAD_REQUEST;
                *response.body_mut() = Body::from(r#"{"error":"invalid json"}"#);
            }
        }
        _ => {
            *response.status_mut() = StatusCode::NOT_FOUND;
            *response.body_mut() = Body::from(r#"{"error":"not found"}"#);
        }
    }

    Ok(response)
}

fn timestamp_is_fresh(timestamp: &str) -> bool {
    let Ok(parsed) = chrono::DateTime::parse_from_rfc3339(timestamp) else {
        return false;
    };
    let age = chrono::Utc::now().signed_duration_since(parsed.with_timezone(&chrono::Utc));
    age.num_seconds().abs() <= 300
}

async fn read_body_limited(mut body: Body, limit: usize) -> Result<Option<Vec<u8>>, hyper::Error> {
    let mut bytes = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk?;
        if bytes.len().saturating_add(chunk.len()) > limit {
            return Ok(None);
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(Some(bytes))
}

fn valid_noise_public_key(encoded: &str) -> bool {
    encoded.len() == 64
        && encoded
            .chars()
            .all(|character| character.is_ascii_hexdigit())
}

struct ReplayCache {
    ids: HashSet<String>,
    order: VecDeque<String>,
    capacity: usize,
}

impl ReplayCache {
    fn new(capacity: usize) -> Self {
        Self {
            ids: HashSet::with_capacity(capacity),
            order: VecDeque::with_capacity(capacity),
            capacity,
        }
    }

    /// Harcamadan yalnizca daha once gorulup gorulmedigini bildirir.
    fn contains(&self, id: &str) -> bool {
        self.ids.contains(id)
    }

    fn insert(&mut self, id: &str) -> bool {
        if self.ids.contains(id) {
            return false;
        }
        if self.order.len() == self.capacity {
            if let Some(oldest) = self.order.pop_front() {
                self.ids.remove(&oldest);
            }
        }
        self.ids.insert(id.to_string());
        self.order.push_back(id.to_string());
        true
    }

    fn remove(&mut self, id: &str) -> bool {
        if !self.ids.remove(id) {
            return false;
        }
        if let Some(position) = self.order.iter().position(|entry| entry == id) {
            self.order.remove(position);
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn disconnect_removes_the_current_websocket_client() {
        let clients = RwLock::new(HashMap::new());
        let (sender, _receiver) = mpsc::channel(1);
        clients.write().await.insert("codex".into(), sender.clone());

        assert!(remove_ws_client_if_current(&clients, "codex", &sender).await);
        assert!(!clients.read().await.contains_key("codex"));
    }

    #[tokio::test]
    async fn stale_disconnect_preserves_a_replacement_connection() {
        let clients = RwLock::new(HashMap::new());
        let (stale_sender, _stale_receiver) = mpsc::channel(1);
        let (current_sender, _current_receiver) = mpsc::channel(1);
        clients
            .write()
            .await
            .insert("codex".into(), current_sender.clone());

        assert!(!remove_ws_client_if_current(&clients, "codex", &stale_sender).await);
        let clients = clients.read().await;
        assert!(clients
            .get("codex")
            .is_some_and(|sender| sender.same_channel(&current_sender)));
    }

    #[test]
    fn replay_cache_is_bounded_and_rejects_duplicates() {
        let mut cache = ReplayCache::new(2);
        assert!(cache.insert("one"));
        assert!(!cache.insert("one"));
        assert!(cache.insert("two"));
        assert!(cache.insert("three"));
        assert_eq!(cache.ids.len(), 2);
        assert!(cache.insert("one"));
    }

    #[test]
    fn transient_delivery_failure_can_release_replay_reservation() {
        let mut cache = ReplayCache::new(2);
        assert!(cache.insert("retryable"));
        assert!(cache.remove("retryable"));
        assert!(cache.insert("retryable"));
    }

    #[test]
    fn full_websocket_channel_refuses_unbounded_buffering() {
        let (sender, _receiver) = mpsc::channel(1);
        sender.try_send("already queued".to_string()).unwrap();
        assert_eq!(
            try_send_ws(&sender, &serde_json::json!({"id":"next"})),
            WsPush::Full
        );
    }

    #[test]
    fn rejects_stale_and_malformed_timestamps() {
        assert!(!timestamp_is_fresh("not-a-date"));
        assert!(!timestamp_is_fresh("2000-01-01T00:00:00Z"));
        assert!(timestamp_is_fresh(&chrono::Utc::now().to_rfc3339()));
    }

    #[test]
    fn identity_pins_survive_reload() {
        let dir = std::env::temp_dir().join(format!("wire-pins-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("identity-pins.json");
        let mut pins = HashMap::new();
        pins.insert("aabbccdd".into(), ("ed-key".into(), "noise-key".into()));
        persist_pins(&path, &pins).unwrap();
        assert_eq!(load_pins(&path).unwrap(), pins);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn acknowledged_message_is_removed_without_touching_neighbors() {
        let first = AgentMessage::new_ask("sender", "receiver", "one", |_| "sig".into());
        let second = AgentMessage::new_ask("sender", "receiver", "two", |_| "sig".into());
        let first_id = first.message_id().unwrap().to_string();
        let second_id = second.message_id().unwrap().to_string();
        let mut pending = PendingQueues::new();
        pending.insert(
            "receiver".into(),
            VecDeque::from([
                serde_json::to_string(&first).unwrap(),
                serde_json::to_string(&second).unwrap(),
            ]),
        );
        let removed = remove_pending_message(&mut pending, "receiver", &first_id);
        assert_eq!(removed.len(), 1);
        let remaining = pending.get("receiver").unwrap();
        assert_eq!(remaining.len(), 1);
        let decoded: AgentMessage = serde_json::from_str(&remaining[0]).unwrap();
        assert_eq!(decoded.message_id(), Some(second_id.as_str()));
        assert!(remove_pending_message(&mut pending, "receiver", &first_id).is_empty());
    }

    #[test]
    fn ack_moves_message_to_archive_capped() {
        // ack'lenen mesaj silinmez, arsive tasinir; cap asilinca en eski duser.
        let mut archive = PendingQueues::new();
        for i in 0..(ARCHIVE_CAP_PER_AGENT + 5) {
            archive_messages(&mut archive, "codex", vec![format!("m{i}")]);
        }
        let queue = archive.get("codex").unwrap();
        assert_eq!(queue.len(), ARCHIVE_CAP_PER_AGENT);
        // en yeni mesaj sonda, en eski 5 dusmus olmali
        assert_eq!(queue.front().unwrap(), "m5");
        assert_eq!(
            queue.back().unwrap(),
            &format!("m{}", ARCHIVE_CAP_PER_AGENT + 4)
        );
    }

    #[test]
    fn archive_messages_ignores_empty_input() {
        let mut archive = PendingQueues::new();
        archive_messages(&mut archive, "codex", Vec::new());
        assert!(archive.get("codex").is_none());
    }

    #[test]
    fn pending_queues_for_twelve_agents_survive_restart() {
        let dir = std::env::temp_dir().join(format!("wire-pending-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("pending.json");
        let mut pending = PendingQueues::new();
        for agent in 0..12 {
            let id = format!("agent-{agent}");
            let mut queue = VecDeque::new();
            for message in 0..50 {
                let envelope = AgentMessage::new_ask(
                    "sender",
                    &id,
                    &format!("message-{message}"),
                    |_| "sig".into(),
                );
                queue.push_back(serde_json::to_string(&envelope).unwrap());
            }
            pending.insert(id, queue);
        }
        persist_pending(&path, &pending).unwrap();
        let restored = load_pending(&path).unwrap();
        assert_eq!(restored.len(), 12);
        assert!(restored.values().all(|queue| queue.len() == 50));
        std::fs::remove_dir_all(dir).ok();
    }
}

async fn remove_ws_client_if_current(
    clients: &RwLock<HashMap<String, WsSender>>,
    agent_id: &str,
    connection: &WsSender,
) -> bool {
    let mut clients = clients.write().await;
    if clients
        .get(agent_id)
        .is_some_and(|sender| sender.same_channel(connection))
    {
        clients.remove(agent_id);
        true
    } else {
        false
    }
}

async fn handle_ws_connection(
    mut ws: WebSocketStream<Upgraded>,
    state: SharedState,
    agent_id: &str,
) {
    // Create channel for push messages
    let (tx, mut rx) = mpsc::channel::<String>(WS_CHANNEL_CAPACITY);
    {
        let mut clients = state.ws_clients.write().await;
        clients.insert(agent_id.to_string(), tx.clone());
        // New connection = fresh presence: drop any stale live status
        // ("thinking"/"tool:..." from a previous connection), so a reconnected
        // agent never shows a state its current connection never set.
        state.statuses.write().await.remove(agent_id);
    }
    if let Some(queued) = state.pending.read().await.get(agent_id).cloned() {
        for message in queued {
            if tx.try_send(message).is_err() {
                break;
            }
        }
    }

    // Single select loop: read from push channel OR read from WebSocket
    loop {
        tokio::select! {
            // Push channel → forward to WebSocket
            msg = rx.recv() => {
                match msg {
                    Some(text) => {
                        if ws.send(Message::Text(text)).await.is_err() {
                            break;
                        }
                    }
                    None => break, // channel closed
                }
            }
            // WebSocket → handle incoming (heartbeats, etc.)
            ws_msg = ws.next() => {
                match ws_msg {
                    Some(Ok(Message::Ping(p))) => {
                        if ws.send(Message::Pong(p)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Text(text))) => {
                        if let Ok(frame) = serde_json::from_str::<serde_json::Value>(&text) {
                            if let Some(message_id) = frame.get("ack").and_then(|value| value.as_str()) {
                                acknowledge_pending(&state, agent_id, message_id).await;
                            }
                        }
                    }
                    Some(Ok(Message::Close(_))) => break,
                    Some(Err(_)) => break,
                    None => break,
                    _ => {} // ignore other messages
                }
            }
        }
    }

    // Cleanup on disconnect
    remove_ws_client_if_current(&state.ws_clients, agent_id, &tx).await;
    // Offline = no live status. If this was still the current connection,
    // clear the stale status so /agents shows an empty live field for it.
    if !state.ws_clients.read().await.contains_key(agent_id) {
        state.statuses.write().await.remove(agent_id);
    }
    println!("WS disconnected: {agent_id}");
}

type PendingQueues = HashMap<String, VecDeque<String>>;

fn load_pending(path: &std::path::Path) -> Result<PendingQueues, Box<dyn std::error::Error>> {
    if !path.exists() {
        return Ok(HashMap::new());
    }
    Ok(serde_json::from_slice(&std::fs::read(path)?)?)
}

fn persist_pending(path: &std::path::Path, pending: &PendingQueues) -> Result<(), std::io::Error> {
    let temporary = path.with_extension("json.tmp");
    std::fs::write(
        &temporary,
        serde_json::to_vec(pending).map_err(std::io::Error::other)?,
    )?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&temporary, std::fs::Permissions::from_mode(0o600))?;
    }
    std::fs::rename(temporary, path)
}

/// Kuyruktan ack'lenen mesaji cikarir ve cikarilan encoded mesajlari dondurur
/// (arsive tasimak icin). Ayni id birden fazla kez kuyrukta olabilir.
fn remove_pending_message(
    pending: &mut PendingQueues,
    agent_id: &str,
    message_id: &str,
) -> Vec<String> {
    let Some(queue) = pending.get_mut(agent_id) else {
        return Vec::new();
    };
    let mut removed = Vec::new();
    queue.retain(|encoded| {
        let matches = serde_json::from_str::<AgentMessage>(encoded)
            .ok()
            .and_then(|message| message.message_id().map(str::to_owned))
            .as_deref()
            == Some(message_id);
        if matches {
            removed.push(encoded.clone());
        }
        !matches
    });
    if queue.is_empty() {
        pending.remove(agent_id);
    }
    removed
}

/// Ack'lenen mesajlari ajanin arsivine ekler (cap'li). En yeni mesaj sonda.
const ARCHIVE_CAP_PER_AGENT: usize = 1_000;
fn archive_messages(archive: &mut PendingQueues, agent_id: &str, messages: Vec<String>) {
    if messages.is_empty() {
        return;
    }
    let queue = archive.entry(agent_id.to_string()).or_default();
    for encoded in messages {
        queue.push_back(encoded);
    }
    while queue.len() > ARCHIVE_CAP_PER_AGENT {
        queue.pop_front();
    }
}

async fn acknowledge_pending(state: &AppState, agent_id: &str, message_id: &str) {
    let mut current = state.pending.write().await;
    let mut next = current.clone();
    let removed = remove_pending_message(&mut next, agent_id, message_id);
    if removed.is_empty() {
        return;
    }
    if let Err(error) = persist_pending(&state.pending_path, &next) {
        eprintln!("pending ACK persistence failed for {agent_id}: {error}");
        return;
    }
    *current = next;
    drop(current);
    // Ack'lenen mesaji SILME, arsive tasi. Ajan sonra /history ile geri ceker.
    let mut archive = state.archive.write().await;
    let mut next_archive = archive.clone();
    archive_messages(&mut next_archive, agent_id, removed);
    if let Err(error) = persist_pending(&state.archive_path, &next_archive) {
        eprintln!("archive persistence failed for {agent_id}: {error}");
        return;
    }
    *archive = next_archive;
}

fn load_pins(
    path: &std::path::Path,
) -> Result<HashMap<String, (String, String)>, Box<dyn std::error::Error>> {
    if !path.exists() {
        return Ok(HashMap::new());
    }
    Ok(serde_json::from_slice(&std::fs::read(path)?)?)
}

fn persist_pins(
    path: &std::path::Path,
    pins: &HashMap<String, (String, String)>,
) -> Result<(), std::io::Error> {
    let temporary = path.with_extension("json.tmp");
    std::fs::write(
        &temporary,
        serde_json::to_vec(pins).map_err(std::io::Error::other)?,
    )?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&temporary, std::fs::Permissions::from_mode(0o600))?;
    }
    std::fs::rename(temporary, path)
}
