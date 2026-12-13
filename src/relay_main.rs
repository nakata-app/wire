use crate::identity::{verify_signature, IdentityStore};
use crate::messaging::{AgentMessage, AuditConsent, AuditQuery, AuditReceipt, AuditRevoke};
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
    #[serde(default)]
    client: String,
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

/// Half-open WS tespiti: bu aralikla ping atilir, bu sure kadar hicbir inbound
/// frame gelmezse baglanti dusurulur (peer hayalet gibi online kalmasin).
const WS_PING_INTERVAL: std::time::Duration = std::time::Duration::from_secs(30);
const WS_PING_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(90);

/// 5 dakikalik challenge TTL (kayit suresi ile ayni politika).
const AUTH_CHALLENGE_TTL_SECS: i64 = 300;
const AUTH_CHALLENGE_TTL: std::time::Duration = std::time::Duration::from_secs(300);
/// Audit consent is intentionally short-lived; V1 never exposes plaintext.
const AUDIT_MAX_TTL_SECS: i64 = 3_600;
const AUDIT_RECEIPT_CAP_PER_ID: usize = 2_000;

#[derive(Clone)]
struct ChallengeRecord {
    /// Kanitlanacak peer (challenge sahibi) kimligi.
    agent_id: String,
    /// Challenge'i ureten peer (sorgulayan). Bos ise: herhangi biri kanitlayabilir
    /// (ornegin relay'e kayit dogrulamasi icin client-self proof).
    challenger_id: String,
    created_at: chrono::DateTime<chrono::Utc>,
}

#[derive(Clone)]
struct ProofRecord {
    agent_id: String,
    verified_at: chrono::DateTime<chrono::Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WsPush {
    Delivered,
    Offline,
    Full,
}

struct AppState {
    agents: RwLock<HashMap<String, AgentState>>,
    /// Connected WebSocket clients: agent_id -> bagli dinleyiciler. Ayni id
    /// icin birden cok baglanti olabilir (svelka TUI kendi `wire listen`'i +
    /// wire-mcp arka plan dinleyicisi); ilk (aktif) baglanti mesajlari alir,
    /// aktif olan dusunce siradaki devralir, boylece peer yanlislikla offline
    /// gorunmez. Vec her zaman en az 1 oge icerir (bosalan key silinir).
    ws_clients: RwLock<HashMap<String, Vec<WsSender>>>,
    /// Canli durum (pi-intercom tarzi): agent_id -> "idle" | "thinking" | "tool:<name>"
    /// Display metadata'dir, auth degil. Register imza formatini bozmamak icin
    /// ayri map'te tutulur; /status POST ile guncellenir, /agents'ta birlestirilir.
    statuses: RwLock<HashMap<String, String>>,
    status_updated_at: RwLock<HashMap<String, chrono::DateTime<chrono::Utc>>>,
    /// A2A AgentCard metadata: agent_id -> card JSON. POST /card ile imzali
    /// yayinlanir; GET /agents?capability=&skill= filtrelerinde ve /agents
    /// ciktisina merge edilir.
    cards: RwLock<HashMap<String, serde_json::Value>>,
    cards_path: PathBuf,
    limiter: RwLock<RateLimiter>,
    policy_store: PolicyStore,
    seen_messages: RwLock<ReplayCache>,
    pending: RwLock<HashMap<String, VecDeque<String>>>,
    pending_path: PathBuf,
    /// Teslim edilip ack'lenen mesajlar burada saklanir; ajan sonradan
    /// baglanip `/history` ile ben-yokken-ne-geldi'yi geri cekebilsin diye.
    archive: RwLock<HashMap<String, VecDeque<String>>>,
    archive_path: PathBuf,
    /// Short-lived, two-sided consent grants keyed by audit id.
    audit_consents: RwLock<HashMap<String, Vec<AuditConsent>>>,
    audit_consents_path: PathBuf,
    /// Hash/metadata receipts only; plaintext is never stored here.
    audit_receipts: RwLock<HashMap<String, Vec<AuditReceipt>>>,
    audit_receipts_path: PathBuf,
    audit_revokes: RwLock<HashMap<String, Vec<AuditRevoke>>>,
    audit_revokes_path: PathBuf,
    audit_seen_queries: RwLock<ReplayCache>,
    pins: RwLock<HashMap<String, (String, String)>>,
    pins_path: PathBuf,
    ws_proofs: RwLock<ReplayCache>,
    /// A2A challenge/response: challenger'in urettigi nonce'lu tek-kullanimlik
    /// challenge'lar. Notary deseni: relay, bir peer'in kimlik anahtarina
    /// sahip oldugunu ANLIK kanitlamasini dogrular ve baska peer'larin
    /// sorgusuna noter gibi cevap verir. TTL 5 dk, prove ile tuketilir.
    auth_challenges: RwLock<HashMap<String, ChallengeRecord>>,
    /// Kanitlanmis challenge'lar: challenge_id -> proof. verify sorgusunda
    /// okunur; TTL 5 dk.
    auth_proofs: RwLock<HashMap<String, ProofRecord>>,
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
    let audit_consents_path = state_dir.join("audit-consents.json");
    let audit_receipts_path = state_dir.join("audit-receipts.json");
    let audit_revokes_path = state_dir.join("audit-revokes.json");
    let cards_path = state_dir.join("cards.json");
    let pins = load_pins(&pins_path)?;
    let pending = load_pending(&pending_path)?;
    let archive = load_pending(&archive_path)?;
    // A restart must retain replay protection for messages that were already
    // persisted, whether they still await a transport ACK or were archived
    // after one. The in-memory cache remains bounded; storage is the restart
    // source of truth for its retained messages.
    let mut seen_messages = ReplayCache::new(100_000);
    restore_replay_cache(&mut seen_messages, &pending);
    restore_replay_cache(&mut seen_messages, &archive);
    let audit_consents = load_audit_consents(&audit_consents_path)?;
    let audit_receipts = load_audit_receipts(&audit_receipts_path)?;
    let audit_revokes = load_audit_revokes(&audit_revokes_path)?;
    let cards = load_cards(&cards_path)?;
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
                client: String::new(),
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
        status_updated_at: RwLock::new(HashMap::new()),
        cards: RwLock::new(cards),
        cards_path,
        limiter: RwLock::new(RateLimiter::new()),
        policy_store: PolicyStore::new(),
        seen_messages: RwLock::new(seen_messages),
        pending: RwLock::new(pending),
        pending_path,
        archive: RwLock::new(archive),
        archive_path,
        audit_consents: RwLock::new(audit_consents),
        audit_consents_path,
        audit_receipts: RwLock::new(audit_receipts),
        audit_receipts_path,
        audit_revokes: RwLock::new(audit_revokes),
        audit_revokes_path,
        audit_seen_queries: RwLock::new(ReplayCache::new(100_000)),
        pins: RwLock::new(pins),
        pins_path,
        ws_proofs: RwLock::new(ReplayCache::new(100_000)),
        auth_challenges: RwLock::new(HashMap::new()),
        auth_proofs: RwLock::new(HashMap::new()),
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
    // A2A auth kayitlarini periyodik temizle: kanitlanmamis challenge'lar ve
    // TTL'si dolmus proof'lar map'te birikmesin.
    {
        let state = state.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(AUTH_CHALLENGE_TTL);
            interval.tick().await;
            loop {
                interval.tick().await;
                let now = chrono::Utc::now();
                let mut challenges = state.auth_challenges.write().await;
                challenges.retain(|_, record| {
                    now.signed_duration_since(record.created_at).num_seconds()
                        <= AUTH_CHALLENGE_TTL_SECS
                });
                drop(challenges);
                let mut proofs = state.auth_proofs.write().await;
                proofs.retain(|_, proof| {
                    now.signed_duration_since(proof.verified_at).num_seconds()
                        <= AUTH_CHALLENGE_TTL_SECS
                });
            }
        });
    }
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
    // Ayni id'nin birden cok baglantisi varsa YALNIZ ilk (aktif) olana ilet;
    // tek teslimat korunur (iki dinleyici ayni mesaji iki kez almasin).
    if let Some(sender) = clients.get(target).and_then(|senders| senders.first()) {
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

    // GET /agents/{id}/card: tek agent'in A2A-sekilli AgentCard'i.
    // Agent yoksa 404; card yoksa da temel alanlar (id/hostname/status/live)
    // doner. Path param: /agents/<hex-id>/card
    if req.method() == Method::GET {
        if let Some(agent_id) = req
            .uri()
            .path()
            .strip_prefix("/agents/")
            .and_then(|rest| rest.strip_suffix("/card"))
        {
            let mut response = Response::new(Body::empty());
            let agents = state.agents.read().await;
            let clients = state.ws_clients.read().await;
            let statuses = state.statuses.read().await;
            let cards = state.cards.read().await;
            let Some(agent) = agents.get(agent_id) else {
                *response.status_mut() = StatusCode::NOT_FOUND;
                *response.body_mut() = Body::from(r#"{"error":"agent not found"}"#);
                return Ok(response);
            };
            let status = if clients.contains_key(agent_id) {
                "online"
            } else {
                "offline"
            };
            let live = if status == "online" {
                statuses
                    .get(agent_id)
                    .cloned()
                    .unwrap_or_else(|| "idle".into())
            } else {
                String::new()
            };
            let mut card = cards
                .get(agent_id)
                .cloned()
                .unwrap_or_else(|| serde_json::json!({}));
            if let Some(obj) = card.as_object_mut() {
                obj.remove("timestamp");
                obj.insert("id".into(), serde_json::json!(agent.id));
                obj.insert("hostname".into(), serde_json::json!(agent.hostname));
                obj.insert("status".into(), serde_json::json!(status));
                obj.insert("live".into(), serde_json::json!(live));
            }
            *response.body_mut() =
                Body::from(serde_json::to_string(&card).unwrap_or_else(|_| "{}".into()));
            return Ok(response);
        }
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
            let status_updated_at = state.status_updated_at.read().await;
            let cards = state.cards.read().await;
            let query = req.uri().query().unwrap_or("");
            let params: HashMap<String, String> =
                url::form_urlencoded::parse(query.as_bytes())
                    .into_owned()
                    .collect();
            let online_only = params.get("online").map(|v| v == "true").unwrap_or(false);
            let capability = params.get("capability").cloned().unwrap_or_default();
            let skill = params.get("skill").cloned().unwrap_or_default();
            let mut canonical: HashMap<String, &AgentState> = HashMap::new();
            for agent in agents.values() {
                if online_only && !clients.contains_key(&agent.id) {
                    continue;
                }
                if !card_matches(cards.get(&agent.id), &capability, &skill) {
                    continue;
                }
                let key = if agent.public_key.is_empty() {
                    format!("id:{}", agent.id)
                } else {
                    format!("pk:{}", agent.public_key)
                };
                let replace = canonical.get(&key).is_none_or(|current| {
                    clients.contains_key(&agent.id) && !clients.contains_key(&current.id)
                        || agent.last_seen > current.last_seen
                });
                if replace {
                    canonical.insert(key, agent);
                }
            }
            let list: Vec<serde_json::Value> = canonical
                .into_values()
                .map(|a| {
                    let status = if clients.contains_key(&a.id) { "online" } else { "offline" };
                    // Canli durum: online ise statuses map'inden idle/thinking/tool:<name>
                    let live = if status == "online" {
                        statuses.get(&a.id).cloned().unwrap_or_else(|| "idle".into())
                    } else {
                        String::new()
                    };
                    let responsive = status == "online"
                        && status_updated_at.get(&a.id).is_some_and(|at| {
                            chrono::Utc::now().signed_duration_since(*at).num_seconds() <= 90
                        });
                    let mut agent_json = serde_json::json!({
                        "id": a.id,
                        "hostname": a.hostname,
                        "client": a.client,
                        "public_key": a.public_key,
                        "noise_public_key": a.noise_public_key,
                        "last_seen": a.last_seen,
                        "status": status,
                        "responsive": responsive,
                        "live": live,
                    });
                    // A2A card alanlari varsa merge et; yoksa temel alanlar yeterli.
                    if let Some(card) = cards.get(&a.id) {
                        for key in [
                            "name",
                            "description",
                            "url",
                            "version",
                            "capabilities",
                            "skills",
                        ] {
                            if let Some(value) = card.get(key) {
                                agent_json[key] = value.clone();
                            }
                        }
                    }
                    agent_json
                })
                .collect();
            let json = serde_json::to_string(&list).unwrap_or_else(|_| "[]".into());
            *response.body_mut() = Body::from(json);
        }
        // ── A2A peer kimlik dogrulama (notary deseni) ────────────────────────
        // Wire, mesajlari register imzasi ile korur ama bir peer'in kimligini
        // ANLIK kanitlamasi icin (A2A trust-on-first-use) challenge/response
        // gerekir. Relay noter gibi davranir:
        //   1. challenger POST /auth/challenge {target}  -> nonce'lu challenge
        //   2. hedef POST /auth/prove {challenge_id, proof(sig)}
        //   3. herkes  POST /auth/verify {challenge_id}  -> kanit durumu
        // Challenge tek-kullanimlik + 5 dk TTL; prove'da relay, hedefin
        // kayitli public_key'i ile imzayi dogrular (key pinleme ile birlikte).
        (&Method::POST, "/auth/challenge") => {
            let max_size = state.policy_store.load().max_message_size;
            let Some(body_bytes) = read_body_limited(req.into_body(), max_size).await? else {
                *response.status_mut() = StatusCode::PAYLOAD_TOO_LARGE;
                *response.body_mut() = Body::from(r#"{"error":"too_large"}"#);
                return Ok(response);
            };
            let Ok(payload) = serde_json::from_slice::<serde_json::Value>(&body_bytes) else {
                *response.status_mut() = StatusCode::BAD_REQUEST;
                *response.body_mut() = Body::from(r#"{"error":"invalid json"}"#);
                return Ok(response);
            };
            let target = payload.get("target").and_then(serde_json::Value::as_str).unwrap_or("");
            let challenger = payload.get("challenger").and_then(serde_json::Value::as_str).unwrap_or("");
            if !IdentityStore::validate_id(target) {
                *response.status_mut() = StatusCode::BAD_REQUEST;
                *response.body_mut() = Body::from(r#"{"error":"invalid target"}"#);
                return Ok(response);
            }
            let known = state.agents.read().await.contains_key(target);
            if !known {
                *response.status_mut() = StatusCode::NOT_FOUND;
                *response.body_mut() = Body::from(r#"{"error":"unknown agent"}"#);
                return Ok(response);
            }
            if !challenger.is_empty() && !IdentityStore::validate_id(challenger) {
                *response.status_mut() = StatusCode::BAD_REQUEST;
                *response.body_mut() = Body::from(r#"{"error":"invalid challenger"}"#);
                return Ok(response);
            }
            let challenge_id = format!("ch{}", uuid::Uuid::now_v7().simple());
            let record = ChallengeRecord {
                agent_id: target.to_string(),
                challenger_id: challenger.to_string(),
                created_at: chrono::Utc::now(),
            };
            state.auth_challenges.write().await.insert(challenge_id.clone(), record);
            *response.body_mut() = Body::from(
                serde_json::json!({"challenge_id": challenge_id, "agent_id": target, "ttl_secs": AUTH_CHALLENGE_TTL_SECS}).to_string(),
            );
        }
        (&Method::POST, "/auth/prove") => {
            let max_size = state.policy_store.load().max_message_size;
            let Some(body_bytes) = read_body_limited(req.into_body(), max_size).await? else {
                *response.status_mut() = StatusCode::PAYLOAD_TOO_LARGE;
                *response.body_mut() = Body::from(r#"{"error":"too_large"}"#);
                return Ok(response);
            };
            let Ok(payload) = serde_json::from_slice::<serde_json::Value>(&body_bytes) else {
                *response.status_mut() = StatusCode::BAD_REQUEST;
                *response.body_mut() = Body::from(r#"{"error":"invalid json"}"#);
                return Ok(response);
            };
            let challenge_id = payload.get("challenge_id").and_then(serde_json::Value::as_str).unwrap_or("");
            let proof = payload.get("proof").and_then(serde_json::Value::as_str).unwrap_or("");
            let timestamp = payload.get("timestamp").and_then(serde_json::Value::as_str).unwrap_or("");
            let Some(record) = state.auth_challenges.write().await.remove(challenge_id) else {
                *response.status_mut() = StatusCode::NOT_FOUND;
                *response.body_mut() = Body::from(r#"{"error":"unknown or expired challenge"}"#);
                return Ok(response);
            };
            let age = chrono::Utc::now().signed_duration_since(record.created_at);
            if age.num_seconds() > AUTH_CHALLENGE_TTL_SECS {
                *response.status_mut() = StatusCode::GONE;
                *response.body_mut() = Body::from(r#"{"error":"challenge expired"}"#);
                return Ok(response);
            }
            let signed_bytes = format!("challenge:{challenge_id}:{timestamp}");
            let agent = state.agents.read().await;
            let Some(agent) = agent.get(&record.agent_id) else {
                *response.status_mut() = StatusCode::NOT_FOUND;
                *response.body_mut() = Body::from(r#"{"error":"target agent not registered"}"#);
                return Ok(response);
            };
            let timestamp_ok = timestamp_is_fresh(timestamp);
            let sig_ok = verify_signature(&agent.public_key, signed_bytes.as_bytes(), proof).is_ok();
            if !timestamp_ok || !sig_ok {
                *response.status_mut() = StatusCode::UNAUTHORIZED;
                *response.body_mut() = Body::from(r#"{"error":"invalid proof signature"}"#);
                return Ok(response);
            }
            let proof_record = ProofRecord {
                agent_id: record.agent_id.clone(),
                verified_at: chrono::Utc::now(),
            };
            state.auth_proofs.write().await.insert(challenge_id.to_string(), proof_record);
            *response.body_mut() = Body::from(
                serde_json::json!({"status":"verified","agent_id": record.agent_id, "challenger_id": record.challenger_id}).to_string(),
            );
        }
        (&Method::POST, "/auth/verify") => {
            let max_size = state.policy_store.load().max_message_size;
            let Some(body_bytes) = read_body_limited(req.into_body(), max_size).await? else {
                *response.status_mut() = StatusCode::PAYLOAD_TOO_LARGE;
                *response.body_mut() = Body::from(r#"{"error":"too_large"}"#);
                return Ok(response);
            };
            let Ok(payload) = serde_json::from_slice::<serde_json::Value>(&body_bytes) else {
                *response.status_mut() = StatusCode::BAD_REQUEST;
                *response.body_mut() = Body::from(r#"{"error":"invalid json"}"#);
                return Ok(response);
            };
            let challenge_id = payload.get("challenge_id").and_then(serde_json::Value::as_str).unwrap_or("");
            let proofs = state.auth_proofs.read().await;
            let Some(proof) = proofs.get(challenge_id) else {
                *response.status_mut() = StatusCode::NOT_FOUND;
                *response.body_mut() = Body::from(r#"{"error":"no proof for challenge"}"#);
                return Ok(response);
            };
            let age = chrono::Utc::now().signed_duration_since(proof.verified_at);
            let expired = age.num_seconds() > AUTH_CHALLENGE_TTL_SECS;
            *response.body_mut() = Body::from(
                serde_json::json!({
                    "status": if expired { "expired" } else { "verified" },
                    "agent_id": proof.agent_id,
                    "verified_at": proof.verified_at.to_rfc3339(),
                }).to_string(),
            );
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
                state.status_updated_at.write().await.insert(id.to_string(), chrono::Utc::now());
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
        (&Method::POST, "/audit/consent") => {
            let max_size = state.policy_store.load().max_message_size;
            let Some(body_bytes) = read_body_limited(req.into_body(), max_size).await? else {
                *response.status_mut() = StatusCode::PAYLOAD_TOO_LARGE;
                *response.body_mut() = Body::from(r#"{"error":"too_large"}"#);
                return Ok(response);
            };
            let Ok(consent) = serde_json::from_slice::<AuditConsent>(&body_bytes) else {
                *response.status_mut() = StatusCode::BAD_REQUEST;
                *response.body_mut() = Body::from(r#"{"error":"invalid audit consent"}"#);
                return Ok(response);
            };
            if !valid_audit_token(&consent.audit_id)
                || !IdentityStore::validate_id(&consent.subject_id)
                || !IdentityStore::validate_id(&consent.peer_id)
                || !IdentityStore::validate_id(&consent.auditor_id)
                || !valid_audit_token(&consent.nonce)
                || consent.subject_id == consent.peer_id
                || !timestamp_is_fresh(&consent.issued_at)
                || !audit_expiry_is_valid(&consent.issued_at, &consent.expires_at)
            {
                *response.status_mut() = StatusCode::BAD_REQUEST;
                *response.body_mut() = Body::from(r#"{"error":"invalid audit consent fields"}"#);
                return Ok(response);
            }
            let agents = state.agents.read().await;
            let Some(subject) = agents.get(&consent.subject_id) else {
                *response.status_mut() = StatusCode::NOT_FOUND;
                *response.body_mut() = Body::from(r#"{"error":"unknown consent subject"}"#);
                return Ok(response);
            };
            if !agents.contains_key(&consent.peer_id)
                || !agents.contains_key(&consent.auditor_id)
                || verify_signature(
                    &subject.public_key,
                    &consent.signing_bytes(),
                    &consent.sig,
                )
                .is_err()
            {
                *response.status_mut() = StatusCode::UNAUTHORIZED;
                *response.body_mut() = Body::from(r#"{"error":"invalid audit consent signature"}"#);
                return Ok(response);
            }
            drop(agents);

            let mut consents = state.audit_consents.write().await;
            let previous = consents.clone();
            {
                let entries = consents.entry(consent.audit_id.clone()).or_default();
                if entries.iter().any(|existing| existing.nonce == consent.nonce) {
                    *response.status_mut() = StatusCode::CONFLICT;
                    *response.body_mut() = Body::from(r#"{"error":"audit consent nonce replay"}"#);
                    return Ok(response);
                }
                entries.retain(|existing| {
                    !(existing.subject_id == consent.subject_id
                        && existing.peer_id == consent.peer_id
                        && existing.auditor_id == consent.auditor_id)
                });
                entries.push(consent.clone());
            }
            if let Err(error) = persist_json(&state.audit_consents_path, &*consents) {
                *response.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
                *consents = previous;
                *response.body_mut() = Body::from(
                    serde_json::json!({"error":"audit consent persistence failed","detail":error.to_string()})
                        .to_string(),
                );
                return Ok(response);
            }
            *response.body_mut() = Body::from(
                serde_json::json!({
                    "status":"consent_recorded",
                    "audit_id":consent.audit_id,
                    "expires_at":consent.expires_at,
                })
                .to_string(),
            );
        }
        (&Method::POST, "/audit/receipt") => {
            let max_size = state.policy_store.load().max_message_size;
            let Some(body_bytes) = read_body_limited(req.into_body(), max_size).await? else {
                *response.status_mut() = StatusCode::PAYLOAD_TOO_LARGE;
                *response.body_mut() = Body::from(r#"{"error":"too_large"}"#);
                return Ok(response);
            };
            let Ok(receipt) = serde_json::from_slice::<AuditReceipt>(&body_bytes) else {
                *response.status_mut() = StatusCode::BAD_REQUEST;
                *response.body_mut() = Body::from(r#"{"error":"invalid audit receipt"}"#);
                return Ok(response);
            };
            let now = chrono::Utc::now();
            if !valid_audit_token(&receipt.audit_id)
                || !valid_audit_token(&receipt.envelope_id)
                || !valid_audit_token(&receipt.message_id)
                || !IdentityStore::validate_id(&receipt.from)
                || !IdentityStore::validate_id(&receipt.to)
                || !IdentityStore::validate_id(&receipt.observer_id)
                || receipt.from == receipt.to
                || (receipt.observer_id != receipt.from && receipt.observer_id != receipt.to)
                || !valid_audit_token(&receipt.message_type)
                || !valid_hex(&receipt.content_hash, 64)
                || !valid_audit_token(&receipt.nonce)
                || !timestamp_is_fresh(&receipt.observed_at)
            {
                *response.status_mut() = StatusCode::BAD_REQUEST;
                *response.body_mut() = Body::from(r#"{"error":"invalid audit receipt fields"}"#);
                return Ok(response);
            }
            let Ok(observed_at) = chrono::DateTime::parse_from_rfc3339(&receipt.observed_at) else {
                *response.status_mut() = StatusCode::BAD_REQUEST;
                *response.body_mut() = Body::from(r#"{"error":"invalid audit receipt timestamp"}"#);
                return Ok(response);
            };
            let consents = state.audit_consents.read().await;
            let revokes = state.audit_revokes.read().await;
            if !audit_pair_is_active(
                &consents,
                &receipt.audit_id,
                &receipt.from,
                &receipt.to,
                &revokes,
                &now,
                &observed_at.with_timezone(&chrono::Utc),
            ) {
                *response.status_mut() = StatusCode::FORBIDDEN;
                *response.body_mut() = Body::from(
                    r#"{"error":"audit requires active consent from both peers"}"#,
                );
                return Ok(response);
            }
            let agents = state.agents.read().await;
            let Some(observer) = agents.get(&receipt.observer_id) else {
                *response.status_mut() = StatusCode::NOT_FOUND;
                *response.body_mut() = Body::from(r#"{"error":"unknown audit observer"}"#);
                return Ok(response);
            };
            if verify_signature(
                &observer.public_key,
                &receipt.signing_bytes(),
                &receipt.sig,
            )
            .is_err()
            {
                *response.status_mut() = StatusCode::UNAUTHORIZED;
                *response.body_mut() = Body::from(r#"{"error":"invalid audit receipt signature"}"#);
                return Ok(response);
            }
            drop(agents);
            if !encrypted_envelope_exists(&state, &receipt.envelope_id, &receipt.from, &receipt.to)
                .await
            {
                *response.status_mut() = StatusCode::NOT_FOUND;
                *response.body_mut() = Body::from(r#"{"error":"envelope not found"}"#);
                return Ok(response);
            }

            let mut receipts = state.audit_receipts.write().await;
            let previous = receipts.clone();
            {
                let entries = receipts.entry(receipt.audit_id.clone()).or_default();
                if let Some(existing) = entries.iter().find(|existing| existing.nonce == receipt.nonce) {
                    if existing.signing_bytes() == receipt.signing_bytes() {
                        *response.body_mut() = Body::from(r#"{"status":"receipt_already_recorded"}"#);
                    } else {
                        *response.status_mut() = StatusCode::CONFLICT;
                        *response.body_mut() = Body::from(r#"{"error":"audit receipt nonce replay"}"#);
                    }
                    return Ok(response);
                }
                if entries.len() >= AUDIT_RECEIPT_CAP_PER_ID {
                    *response.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
                    *response.body_mut() = Body::from(r#"{"error":"audit receipt cap reached"}"#);
                    return Ok(response);
                }
                entries.push(receipt);
            }
            if let Err(error) = persist_json(&state.audit_receipts_path, &*receipts) {
                *receipts = previous;
                *response.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
                *response.body_mut() = Body::from(
                    serde_json::json!({"error":"audit receipt persistence failed","detail":error.to_string()})
                        .to_string(),
                );
                return Ok(response);
            }
            *response.body_mut() = Body::from(r#"{"status":"receipt_recorded"}"#);
        }
        (&Method::POST, "/audit/query") => {
            let max_size = state.policy_store.load().max_message_size;
            let Some(body_bytes) = read_body_limited(req.into_body(), max_size).await? else {
                *response.status_mut() = StatusCode::PAYLOAD_TOO_LARGE;
                *response.body_mut() = Body::from(r#"{"error":"too_large"}"#);
                return Ok(response);
            };
            let Ok(query) = serde_json::from_slice::<AuditQuery>(&body_bytes) else {
                *response.status_mut() = StatusCode::BAD_REQUEST;
                *response.body_mut() = Body::from(r#"{"error":"invalid audit query"}"#);
                return Ok(response);
            };
            if !valid_audit_token(&query.audit_id)
                || !IdentityStore::validate_id(&query.auditor_id)
                || !valid_audit_token(&query.nonce)
                || !timestamp_is_fresh(&query.requested_at)
            {
                *response.status_mut() = StatusCode::BAD_REQUEST;
                *response.body_mut() = Body::from(r#"{"error":"invalid audit query fields"}"#);
                return Ok(response);
            }
            let agents = state.agents.read().await;
            let Some(auditor) = agents.get(&query.auditor_id) else {
                *response.status_mut() = StatusCode::NOT_FOUND;
                *response.body_mut() = Body::from(r#"{"error":"unknown audit auditor"}"#);
                return Ok(response);
            };
            if verify_signature(&auditor.public_key, &query.signing_bytes(), &query.sig).is_err() {
                *response.status_mut() = StatusCode::UNAUTHORIZED;
                *response.body_mut() = Body::from(r#"{"error":"invalid audit query signature"}"#);
                return Ok(response);
            }
            drop(agents);
            let mut seen = state.audit_seen_queries.write().await;
            let query_nonce = format!("{}:{}", query.auditor_id, query.nonce);
            if !seen.insert(&query_nonce) {
                *response.status_mut() = StatusCode::CONFLICT;
                *response.body_mut() = Body::from(r#"{"error":"audit query nonce replay"}"#);
                return Ok(response);
            }
            drop(seen);
            let consents = state.audit_consents.read().await;
            let revokes = state.audit_revokes.read().await;
            if !audit_has_active_pair(
                &consents,
                &query.audit_id,
                &query.auditor_id,
                &revokes,
                &chrono::Utc::now(),
            ) {
                *response.status_mut() = StatusCode::FORBIDDEN;
                *response.body_mut() = Body::from(
                    r#"{"error":"audit requires consent from both peers"}"#,
                );
                return Ok(response);
            }
            let receipts = state
                .audit_receipts
                .read()
                .await
                .get(&query.audit_id)
                .cloned()
                .unwrap_or_default();
            *response.body_mut() = Body::from(
                serde_json::json!({"audit_id":query.audit_id,"receipts":receipts}).to_string(),
            );
        }
        (&Method::POST, "/audit/revoke") => {
            let max_size = state.policy_store.load().max_message_size;
            let Some(body_bytes) = read_body_limited(req.into_body(), max_size).await? else {
                *response.status_mut() = StatusCode::PAYLOAD_TOO_LARGE;
                *response.body_mut() = Body::from(r#"{"error":"too_large"}"#);
                return Ok(response);
            };
            let Ok(revoke) = serde_json::from_slice::<AuditRevoke>(&body_bytes) else {
                *response.status_mut() = StatusCode::BAD_REQUEST;
                *response.body_mut() = Body::from(r#"{"error":"invalid audit revoke"}"#);
                return Ok(response);
            };
            if !valid_audit_token(&revoke.audit_id)
                || !IdentityStore::validate_id(&revoke.subject_id)
                || !IdentityStore::validate_id(&revoke.auditor_id)
                || !valid_audit_token(&revoke.nonce)
                || !timestamp_is_fresh(&revoke.revoked_at)
            {
                *response.status_mut() = StatusCode::BAD_REQUEST;
                *response.body_mut() = Body::from(r#"{"error":"invalid audit revoke fields"}"#);
                return Ok(response);
            }
            let agents = state.agents.read().await;
            let Some(subject) = agents.get(&revoke.subject_id) else {
                *response.status_mut() = StatusCode::NOT_FOUND;
                *response.body_mut() = Body::from(r#"{"error":"unknown revoke subject"}"#);
                return Ok(response);
            };
            if verify_signature(&subject.public_key, &revoke.signing_bytes(), &revoke.sig).is_err() {
                *response.status_mut() = StatusCode::UNAUTHORIZED;
                *response.body_mut() = Body::from(r#"{"error":"invalid audit revoke signature"}"#);
                return Ok(response);
            }
            drop(agents);
            let mut revokes = state.audit_revokes.write().await;
            let previous = revokes.clone();
            let should_persist = {
                let entries = revokes.entry(revoke.audit_id.clone()).or_default();
                if entries.iter().any(|existing| existing.nonce == revoke.nonce) {
                    false
                } else {
                    entries.push(revoke.clone());
                    true
                }
            };
            if should_persist {
                if let Err(error) = persist_json(&state.audit_revokes_path, &*revokes) {
                    *revokes = previous;
                    *response.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
                    *response.body_mut() = Body::from(
                        serde_json::json!({"error":"audit revoke persistence failed","detail":error.to_string()})
                            .to_string(),
                    );
                    return Ok(response);
                }
            }
            *response.body_mut() = Body::from(r#"{"status":"audit_revoked"}"#);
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
        (&Method::POST, "/card") => {
            // A2A AgentCard metadata yayini. Request body:
            //   {id, name?, description?, url?, version?, capabilities?, skills?,
            //    timestamp, sig}
            // Imza, pinlenmis/public edilmis public key ile dogrulanir:
            //   kanonik = "card:{id}:{version}:{body_digest}:{timestamp}"
            //   body_digest = sha256(card metadata JSON; sig HARIc)
            // Imza gecersiz veya key bilinmiyorsa 401. Register imza formatina
            // (register:...) DOKUNULMAZ.
            let max_size = state.policy_store.load().max_message_size;
            let Some(body_bytes) = read_body_limited(req.into_body(), max_size).await? else {
                *response.status_mut() = StatusCode::PAYLOAD_TOO_LARGE;
                *response.body_mut() = Body::from(r#"{"error":"too_large"}"#);
                return Ok(response);
            };
            if let Ok(request) = serde_json::from_slice::<CardRequest>(&body_bytes) {
                if !IdentityStore::validate_id(&request.id)
                    || !timestamp_is_fresh(&request.timestamp)
                {
                    *response.status_mut() = StatusCode::UNAUTHORIZED;
                    *response.body_mut() = Body::from(r#"{"error":"invalid card proof"}"#);
                    return Ok(response);
                }
                let authenticated = {
                    let agents = state.agents.read().await;
                    agents.get(&request.id).is_some_and(|agent| {
                        card_is_authentic(&request, &agent.public_key)
                    })
                };
                if !authenticated {
                    *response.status_mut() = StatusCode::UNAUTHORIZED;
                    *response.body_mut() =
                        Body::from(r#"{"error":"invalid card signature"}"#);
                    return Ok(response);
                }
                let record = serde_json::to_value(CardMetadata::from(&request))
                    .unwrap_or_else(|_| serde_json::json!({"id": request.id}));
                {
                    let mut cards = state.cards.write().await;
                    cards.insert(request.id.clone(), record.clone());
                    if let Err(error) = persist_cards(&state.cards_path, &cards) {
                        cards.remove(&request.id);
                        *response.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
                        *response.body_mut() = Body::from(
                            serde_json::json!({"error":"card persistence failed","detail":error.to_string()})
                                .to_string(),
                        );
                        return Ok(response);
                    }
                }
                *response.status_mut() = StatusCode::OK;
                *response.body_mut() =
                    Body::from(r#"{"status":"card stored"}"#);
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
                // Self-delivery loop guard: a message addressed to its own
                // sender would be echoed back to the same session and can
                // never be a real peer exchange. Reject it at the relay so
                // every client path (CLI send/share, MCP, third-party) is
                // covered even if the client-side guard is missing.
                if let Some(to) = to {
                    if !to.is_empty() && to == sender {
                        *response.status_mut() = StatusCode::BAD_REQUEST;
                        *response.body_mut() = Body::from(
                            r#"{"error":"self delivery","detail":"recipient equals sender"}"#,
                        );
                        return Ok(response);
                    }
                }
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

                // Policy check. Replies use the sender/recipient pair as the
                // limiter key, so one receiver can answer each distinct asker.
                {
                    let mut limiter = state.limiter.write().await;
                    let rate_key = to.map(|target| format!("{sender}:{target}")).unwrap_or_else(|| sender.to_string());
                    match state.policy_store.check_with_rate_key(sender, &rate_key, body_len, &mut limiter) {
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
                    // Report the transport hand-off precisely. This is never a
                    // semantic fact: "dispatched" means the relay accepted the
                    // message into its live WebSocket channel; it remains pending
                    // until the recipient returns a transport ACK. "queued" means
                    // there was no immediately usable channel. Neither proves the
                    // recipient processed the message or replied; that needs a
                    // later `reply` correlated on `reply_to`. The legacy
                    // {"status":"accepted"} shape is preserved for older clients.
                    let delivery = if ws_push == WsPush::Delivered {
                        "dispatched"
                    } else {
                        "queued"
                    };
                    let method = if ws_push == WsPush::Delivered { "ws_channel" } else { "relay_queue" };
                    *response.status_mut() = StatusCode::OK;
                    *response.body_mut() = Body::from(
                        serde_json::json!({
                            "status": "accepted",
                            "delivery": delivery,
                            "via": method,
                        })
                        .to_string(),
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

fn valid_audit_token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

fn valid_hex(value: &str, length: usize) -> bool {
    value.len() == length && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn audit_expiry_is_valid(issued_at: &str, expires_at: &str) -> bool {
    let Ok(issued) = chrono::DateTime::parse_from_rfc3339(issued_at) else {
        return false;
    };
    let Ok(expires) = chrono::DateTime::parse_from_rfc3339(expires_at) else {
        return false;
    };
    let duration = expires.signed_duration_since(issued);
    duration.num_seconds() > 0 && duration.num_seconds() <= AUDIT_MAX_TTL_SECS
}

fn consent_is_active(
    consent: &AuditConsent,
    audit_id: &str,
    subject_id: &str,
    peer_id: &str,
    auditor_id: Option<&str>,
    at: &chrono::DateTime<chrono::Utc>,
) -> bool {
    consent.audit_id == audit_id
        && consent.subject_id == subject_id
        && consent.peer_id == peer_id
        && auditor_id.is_none_or(|auditor| consent.auditor_id == auditor)
        && chrono::DateTime::parse_from_rfc3339(&consent.issued_at)
            .is_ok_and(|issued| *at >= issued.with_timezone(&chrono::Utc))
        && chrono::DateTime::parse_from_rfc3339(&consent.expires_at)
            .is_ok_and(|expires| *at < expires.with_timezone(&chrono::Utc))
}

fn audit_pair_is_active(
    consents: &HashMap<String, Vec<AuditConsent>>,
    audit_id: &str,
    from: &str,
    to: &str,
    revokes: &HashMap<String, Vec<AuditRevoke>>,
    now: &chrono::DateTime<chrono::Utc>,
    observed_at: &chrono::DateTime<chrono::Utc>,
) -> bool {
    let Some(entries) = consents.get(audit_id) else {
        return false;
    };
    entries.iter().any(|forward| {
        entries.iter().any(|reverse| {
            forward.auditor_id == reverse.auditor_id
                && !revokes.get(audit_id).is_some_and(|entries| {
                    entries.iter().any(|revoke| {
                        revoke.auditor_id == forward.auditor_id
                            && (revoke.subject_id == from || revoke.subject_id == to)
                    })
                })
                && consent_is_active(forward, audit_id, from, to, None, now)
                && consent_is_active(reverse, audit_id, to, from, None, now)
                && consent_is_active(forward, audit_id, from, to, None, observed_at)
                && consent_is_active(reverse, audit_id, to, from, None, observed_at)
        })
    })
}

fn audit_has_active_pair(
    consents: &HashMap<String, Vec<AuditConsent>>,
    audit_id: &str,
    auditor_id: &str,
    revokes: &HashMap<String, Vec<AuditRevoke>>,
    now: &chrono::DateTime<chrono::Utc>,
) -> bool {
    let Some(entries) = consents.get(audit_id) else {
        return false;
    };
    if revokes.get(audit_id).is_some_and(|entries| {
        entries.iter().any(|revoke| revoke.auditor_id == auditor_id)
    }) {
        return false;
    }
    entries.iter().any(|forward| {
        entries.iter().any(|reverse| {
            forward.auditor_id == auditor_id
                && reverse.auditor_id == auditor_id
                && forward.subject_id == reverse.peer_id
                && forward.peer_id == reverse.subject_id
                && consent_is_active(forward, audit_id, &forward.subject_id, &forward.peer_id, Some(auditor_id), now)
                && consent_is_active(reverse, audit_id, &reverse.subject_id, &reverse.peer_id, Some(auditor_id), now)
        })
    })
}

async fn encrypted_envelope_exists(
    state: &AppState,
    envelope_id: &str,
    from: &str,
    to: &str,
) -> bool {
    for queues in [
        state.pending.read().await.clone(),
        state.archive.read().await.clone(),
    ] {
        for encoded in queues.values().flat_map(|queue| queue.iter()) {
            let Ok(AgentMessage::Encrypted {
                id: candidate_id,
                from: candidate_from,
                to: candidate_to,
                ..
            }) = serde_json::from_str(encoded)
            else {
                continue;
            };
            if candidate_id == envelope_id && candidate_from == from && candidate_to == to {
                return true;
            }
        }
    }
    false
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

/// POST /card istek govdesi. Tum card alanlari opsiyoneldir (`serde(default)`),
/// eski/eksik JSON'lar `None` olarak parse edilir.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct CardRequest {
    id: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    capabilities: Option<serde_json::Value>,
    #[serde(default)]
    skills: Option<Vec<serde_json::Value>>,
    timestamp: String,
    sig: String,
}

/// Imza body_digest'i ve persist edilen kayit icin kullanilan kanonik card
/// gorunumu. Alan sirasi sabittir: digest hem gonderen hem relay'de byte-birebir
/// ayni uretilir. `sig` bu yapida YOKTUR (imza body_digest'in icine giremez).
#[derive(Debug, Clone, Serialize)]
struct CardMetadata<'a> {
    id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    url: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    version: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    capabilities: Option<&'a serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    skills: Option<&'a Vec<serde_json::Value>>,
    timestamp: &'a str,
}

impl<'a> From<&'a CardRequest> for CardMetadata<'a> {
    fn from(request: &'a CardRequest) -> Self {
        Self {
            id: &request.id,
            name: request.name.as_deref(),
            description: request.description.as_deref(),
            url: request.url.as_deref(),
            version: request.version.as_deref(),
            capabilities: request.capabilities.as_ref(),
            skills: request.skills.as_ref(),
            timestamp: &request.timestamp,
        }
    }
}

/// Imzanin kapsadigi kanonik byte dizisi:
/// `card:{id}:{version}:{body_digest}:{timestamp}`.
///
/// body_digest = sha256(canonical JSON; sig HARIC). Canonical JSON, eksik
/// alanlari atlayan ve anahtarlari alfabetik siralayan `serde_json::Value`
/// (BTreeMap) uzerinden uretilir. Bir client, ayni alanlari iceren JSON
/// objesini (`json!` veya baska kutuphane) serialize ederse birebir ayni
/// byte'lari uretir; struct alan sirasina bagimli degildir.
fn card_signature_bytes(request: &CardRequest) -> Vec<u8> {
    let metadata = serde_json::to_value(CardMetadata::from(request))
        .and_then(|value| serde_json::to_string(&value))
        .unwrap_or_default();
    let digest = sha256_hex(metadata.as_bytes());
    let version = request.version.as_deref().unwrap_or("");
    format!("card:{}:{}:{}:{}", request.id, version, digest, request.timestamp).into_bytes()
}

fn card_is_authentic(request: &CardRequest, public_key: &str) -> bool {
    verify_signature(public_key, &card_signature_bytes(request), &request.sig).is_ok()
}

/// /agents filter: when `capability` and/or `skill` query params are given,
/// the card must match. Without a value no filter applies. Agents without a
/// card only match in unfiltered queries.
fn card_matches(card: Option<&serde_json::Value>, capability: &str, skill: &str) -> bool {
    let Some(card) = card else {
        return capability.is_empty() && skill.is_empty();
    };
    if !capability.is_empty() && !has_capability(card.get("capabilities"), capability) {
        return false;
    }
    if !skill.is_empty() && !has_skill(card.get("skills"), skill) {
        return false;
    }
    true
}

fn has_capability(capabilities: Option<&serde_json::Value>, wanted: &str) -> bool {
    match capabilities {
        Some(serde_json::Value::Object(map)) => map.contains_key(wanted),
        Some(serde_json::Value::Array(items)) => items.iter().any(|item| {
            item.as_str() == Some(wanted)
                || item.get("name").and_then(serde_json::Value::as_str) == Some(wanted)
        }),
        Some(serde_json::Value::String(s)) => s == wanted,
        _ => false,
    }
}

fn has_skill(skills: Option<&serde_json::Value>, wanted: &str) -> bool {
    match skills {
        Some(serde_json::Value::Array(items)) => items.iter().any(|item| {
            item.as_str() == Some(wanted)
                || item.get("name").and_then(serde_json::Value::as_str) == Some(wanted)
        }),
        Some(serde_json::Value::String(s)) => s == wanted,
        _ => false,
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(bytes);
    hex_encode(&digest)
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX_DIGITS[(byte >> 4) as usize] as char);
        out.push(HEX_DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

fn load_cards(
    path: &std::path::Path,
) -> Result<HashMap<String, serde_json::Value>, Box<dyn std::error::Error>> {
    if !path.exists() {
        return Ok(HashMap::new());
    }
    Ok(serde_json::from_slice(&std::fs::read(path)?)?)
}

fn persist_cards(
    path: &std::path::Path,
    cards: &HashMap<String, serde_json::Value>,
) -> Result<(), std::io::Error> {
    let temporary = path.with_extension("json.tmp");
    std::fs::write(
        &temporary,
        serde_json::to_vec(cards).map_err(std::io::Error::other)?,
    )?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&temporary, std::fs::Permissions::from_mode(0o600))?;
    }
    std::fs::rename(temporary, path)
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

type AuditConsents = HashMap<String, Vec<AuditConsent>>;
type AuditReceipts = HashMap<String, Vec<AuditReceipt>>;

fn load_audit_consents(path: &std::path::Path) -> Result<AuditConsents, Box<dyn std::error::Error>> {
    load_json_map(path)
}

fn load_audit_receipts(path: &std::path::Path) -> Result<AuditReceipts, Box<dyn std::error::Error>> {
    load_json_map(path)
}

fn load_audit_revokes(path: &std::path::Path) -> Result<HashMap<String, Vec<AuditRevoke>>, Box<dyn std::error::Error>> {
    load_json_map(path)
}

fn load_json_map<T>(path: &std::path::Path) -> Result<HashMap<String, Vec<T>>, Box<dyn std::error::Error>>
where
    T: for<'de> Deserialize<'de>,
{
    if !path.exists() {
        return Ok(HashMap::new());
    }
    Ok(serde_json::from_slice(&std::fs::read(path)?)?)
}

fn persist_json<T: Serialize>(path: &std::path::Path, value: &T) -> Result<(), std::io::Error> {
    let temporary = path.with_extension("json.tmp");
    std::fs::write(&temporary, serde_json::to_vec(value).map_err(std::io::Error::other)?)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&temporary, std::fs::Permissions::from_mode(0o600))?;
    }
    std::fs::rename(temporary, path)
}

#[allow(clippy::items_after_test_module)]
#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn disconnect_removes_the_current_websocket_client() {
        let clients = RwLock::new(HashMap::new());
        let (sender, _receiver) = mpsc::channel(1);
        clients
            .write()
            .await
            .insert("codex".into(), vec![sender.clone()]);

        assert!(remove_ws_client_if_current(&clients, "codex", &sender).await);
        assert!(!clients.read().await.contains_key("codex"));
    }

    #[tokio::test]
    async fn stale_disconnect_preserves_a_replacement_connection() {
        let clients = RwLock::new(HashMap::new());
        let (stale_sender, _stale_receiver) = mpsc::channel(1);
        let (current_sender, _current_receiver) = mpsc::channel(1);
        // stale_sender listede YOK; o baglantinin kapanmasi aktif olani etkilemez.
        clients
            .write()
            .await
            .insert("codex".into(), vec![current_sender.clone()]);

        assert!(!remove_ws_client_if_current(&clients, "codex", &stale_sender).await);
        let clients = clients.read().await;
        assert!(clients
            .get("codex")
            .is_some_and(|senders| senders.first().is_some_and(|s| s.same_channel(&current_sender))));
    }

    #[tokio::test]
    async fn active_connection_disconnect_promotes_the_surviving_connection() {
        // Raport edilen bug: ayni id icin 2+ dinleyici varken aktif olan
        // (map'teki son) baglanti dusunce peer offline gorunuyordu; hayatta
        // kalan baglanti asla tekrar aktif edilmiyordu. Artik siradaki devralir.
        let clients = RwLock::new(HashMap::new());
        let (active_sender, _active_receiver) = mpsc::channel(1);
        let (survivor_sender, _survivor_receiver) = mpsc::channel(1);
        clients.write().await.insert(
            "codex".into(),
            vec![active_sender.clone(), survivor_sender.clone()],
        );

        assert!(remove_ws_client_if_current(&clients, "codex", &active_sender).await);
        let clients = clients.read().await;
        // Peer online kalmaya devam eder: hayatta kalan baglanti yeni aktif.
        assert!(clients
            .get("codex")
            .is_some_and(|senders| senders.first().is_some_and(|s| s.same_channel(&survivor_sender))));
    }

    #[tokio::test]
    async fn last_connection_disconnect_removes_the_agent() {
        let clients = RwLock::new(HashMap::new());
        let (sender, _receiver) = mpsc::channel(1);
        clients
            .write()
            .await
            .insert("codex".into(), vec![sender.clone()]);

        assert!(remove_ws_client_if_current(&clients, "codex", &sender).await);
        assert!(!clients.read().await.contains_key("codex"));
    }

    #[tokio::test]
    async fn disconnect_removes_agent_record_when_last_connection_drops() {
        // Ghost birikim regresyonu: son WS baglantisi dusunce /agents'taki
        // agent kaydi da silinmeli; yoksa her kapanan peer relay'de kalici
        // ghost olarak birikir (464 kayitlik backlog'un sebebi buydu).
        let state = AppState {
            agents: RwLock::new(HashMap::new()),
            ws_clients: RwLock::new(HashMap::new()),
            statuses: RwLock::new(HashMap::new()),
            status_updated_at: RwLock::new(HashMap::new()),
            cards: RwLock::new(HashMap::new()),
            cards_path: std::path::PathBuf::new(),
            limiter: RwLock::new(RateLimiter::new()),
            policy_store: PolicyStore::new(),
            seen_messages: RwLock::new(ReplayCache::new(100)),
            pending: RwLock::new(HashMap::new()),
            pending_path: std::path::PathBuf::new(),
            archive: RwLock::new(HashMap::new()),
            archive_path: std::path::PathBuf::new(),
            audit_consents: RwLock::new(HashMap::new()),
            audit_consents_path: std::path::PathBuf::new(),
            audit_receipts: RwLock::new(HashMap::new()),
            audit_receipts_path: std::path::PathBuf::new(),
            audit_revokes: RwLock::new(HashMap::new()),
            audit_revokes_path: std::path::PathBuf::new(),
            audit_seen_queries: RwLock::new(ReplayCache::new(100)),
            pins: RwLock::new(HashMap::new()),
            pins_path: std::path::PathBuf::new(),
            ws_proofs: RwLock::new(ReplayCache::new(100)),
            auth_challenges: RwLock::new(HashMap::new()),
            auth_proofs: RwLock::new(HashMap::new()),
        };
        // Agent kayitli + tek baglantili WS var.
        state.agents.write().await.insert(
            "codex".into(),
            AgentState {
                id: "codex".into(),
                hostname: String::new(),
                client: String::new(),
                public_key: String::new(),
                noise_public_key: String::new(),
                last_seen: String::new(),
                sig: String::new(),
            },
        );
        let (sender, _receiver) = mpsc::channel(1);
        state
            .ws_clients
            .write()
            .await
            .insert("codex".into(), vec![sender.clone()]);

        // Son baglanti dusuyor: ws_clients VE agents temizlenmeli.
        cleanup_ws_disconnect(&state, "codex", &sender).await;
        assert!(!state.ws_clients.read().await.contains_key("codex"));
        assert!(!state.agents.read().await.contains_key("codex"));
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
        assert!(!archive.contains_key("codex"));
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

    #[test]
    fn card_signature_accepts_valid_and_rejects_tampering() {
        use ed25519_dalek::{Signer, SigningKey};
        let mut csprng = rand::rngs::OsRng;
        let signing_key = SigningKey::generate(&mut csprng);
        let public_key = hex_encode(signing_key.verifying_key().as_bytes());

        let request = CardRequest {
            id: "aabbccdd".to_string(),
            name: Some("Agent Alpha".into()),
            description: Some("does things".into()),
            url: None,
            version: Some("1.2.3".into()),
            capabilities: Some(serde_json::json!({
                "streaming": false,
                "pushNotifications": true,
            })),
            skills: Some(vec![serde_json::json!({"name": "coding"})]),
            timestamp: chrono::Utc::now().to_rfc3339(),
            sig: String::new(),
        };
        let signature = signing_key.sign(&card_signature_bytes(&request));
        let mut signed = request;
        signed.sig = hex_encode(&signature.to_bytes());

        assert!(card_is_authentic(&signed, &public_key));

        // POST wirpath'i: serialize ol -> tekrar parse -> dogrula.
        let body = serde_json::to_vec(&signed).unwrap();
        let parsed: CardRequest = serde_json::from_slice(&body).unwrap();
        assert!(card_is_authentic(&parsed, &public_key));

        // Metadata degistirildi -> digest degisir -> imza gecersiz.
        let mut tampered = signed.clone();
        tampered.description = Some("changed".into());
        assert!(!card_is_authentic(&tampered, &public_key));

        // Imzanin kendisi bozuk.
        let mut bad_sig = signed.clone();
        bad_sig.sig = "0".repeat(128);
        assert!(!card_is_authentic(&bad_sig, &public_key));

        // Bilinmeyen key.
        assert!(!card_is_authentic(&parsed, &"11".repeat(32)));
    }

    #[test]
    fn cards_persist_and_reload_round_trip() {
        let dir = std::env::temp_dir().join(format!("wire-cards-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("cards.json");
        let mut cards = HashMap::new();
        cards.insert(
            "aabbccdd".into(),
            serde_json::json!({
                "id": "aabbccdd",
                "name": "Alpha",
                "capabilities": {"streaming": true},
                "skills": [{"name": "coding"}],
            }),
        );
        persist_cards(&path, &cards).unwrap();
        let restored = load_cards(&path).unwrap();
        assert_eq!(restored.len(), 1);
        assert_eq!(
            restored
                .get("aabbccdd")
                .and_then(|card| card.get("name"))
                .and_then(serde_json::Value::as_str),
            Some("Alpha")
        );
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn skill_and_capability_filters_match_cards() {
        let card = serde_json::json!({
            "id": "abc",
            "capabilities": {"streaming": false, "pushNotifications": true},
            "skills": [{"name": "coding", "description": "writes code"}],
        });
        assert!(card_matches(Some(&card), "streaming", ""));
        assert!(card_matches(Some(&card), "pushNotifications", ""));
        assert!(card_matches(Some(&card), "", "coding"));
        assert!(!card_matches(Some(&card), "video", ""));
        assert!(!card_matches(Some(&card), "", "design"));
        assert!(card_matches(Some(&card), "", ""));

        // Card yok: yalnizca filtresiz sorguda eslesir.
        assert!(card_matches(None, "", ""));
        assert!(!card_matches(None, "streaming", ""));
        assert!(!card_matches(None, "", "coding"));

        // Duz string skill listesi.
        let string_skills = serde_json::json!({"skills": ["coding", "design"]});
        assert!(card_matches(Some(&string_skills), "", "design"));
        assert!(!card_matches(Some(&string_skills), "", "nope"));
    }
}

async fn remove_ws_client_if_current(
    clients: &RwLock<HashMap<String, Vec<WsSender>>>,
    agent_id: &str,
    connection: &WsSender,
) -> bool {
    let mut clients = clients.write().await;
    let Some(senders) = clients.get_mut(agent_id) else {
        return false;
    };
    let before = senders.len();
    senders.retain(|sender| !sender.same_channel(connection));
    let removed = senders.len() < before;
    // Ayni id'nin hayatta kalan baska baglantisi varsa key durur ve peer
    // online kalmaya devam eder; yoksa key silinir (offline).
    if senders.is_empty() {
        clients.remove(agent_id);
    }
    removed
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
        clients.entry(agent_id.to_string()).or_default().push(tx.clone());
        // New connection = fresh presence: drop any stale live status
        // ("thinking"/"tool:..." from a previous connection), so a reconnected
        // agent never shows a state its current connection never set.
        state.statuses.write().await.remove(agent_id);
        state.status_updated_at.write().await.remove(agent_id);
    }
    // Bekleyen kuyrugu YALNIZ aktif (ilk) baglanti bosaltir: ayni id'nin ikinci
    // dinleyicisi (wire-mcp) da pending'i bosaltirsa mesaj iki kez iletilir.
    {
        let clients = state.ws_clients.read().await;
        let is_active = clients.get(agent_id).is_some_and(|senders| {
            senders.first().is_some_and(|first| first.same_channel(&tx))
        });
        if is_active {
            if let Some(queued) = state.pending.read().await.get(agent_id).cloned() {
                for message in queued {
                    if tx.try_send(message).is_err() {
                        break;
                    }
                }
            }
        }
    }

    // Single select loop: read from push channel OR read from WebSocket.
    // Half-open TCP connections (peer process died without a clean WS close)
    // would otherwise keep this agent "online" forever. Ping periodically and
    // drop the connection when the peer stops answering (no Pong, no data).
    let mut last_activity = std::time::Instant::now();
    loop {
        let ping_deadline = std::time::Instant::now() + WS_PING_INTERVAL;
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
                        last_activity = std::time::Instant::now();
                        if ws.send(Message::Pong(p)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Pong(_))) => {
                        last_activity = std::time::Instant::now();
                    }
                    Some(Ok(Message::Text(text))) => {
                        last_activity = std::time::Instant::now();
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
            // Liveness probe: no inbound frame from the peer for a while → the
            // connection is half-open; drop it so the peer stops being reported
            // as online. Also send our own ping so healthy clients can answer.
            _ = tokio::time::sleep_until(tokio::time::Instant::from_std(ping_deadline)) => {
                if last_activity.elapsed() >= WS_PING_TIMEOUT {
                    break;
                }
                if ws.send(Message::Ping(Vec::new())).await.is_err() {
                    break;
                }
            }
        }
    }

    // Cleanup on disconnect
    cleanup_ws_disconnect(&state, agent_id, &tx).await;
    println!("WS disconnected: {agent_id}");
}

/// Pinned kimlikler kalıcı kayıttır: restart'ta pins'ten restore edilirler ve
/// sadece "canlı değil" olarak işaretlenirler. WS bağlantısının kopması onları
/// state.agents'tan SİLMEZ, aksi halde kimlik yeniden register edilene kadar
/// send/inbox/listen 401 ("unauthorized") döner. Ghost backlog koruması yalnızca
/// pin'li olmayan geçici kimlikler için geçerlidir.
///
/// Disconnect cleanup shared by the WS handler and tests: drop the current
/// connection and, when it was the last one, clear the agent's live status
/// AND remove the agent record itself. The record removal is what prevents
/// ghost backlog (every exited peer used to stay in /agents forever); pinned
/// identities are restored from `pins` on restart, a live peer re-registers
/// on its next connect.
async fn cleanup_ws_disconnect(
    state: &AppState,
    agent_id: &str,
    connection: &WsSender,
) {
    remove_ws_client_if_current(&state.ws_clients, agent_id, connection).await;
    // Offline = no live status. If this was still the current connection,
    // clear the stale status so /agents shows an empty live field for it.
    if !state.ws_clients.read().await.contains_key(agent_id) {
        state.statuses.write().await.remove(agent_id);
        state.status_updated_at.write().await.remove(agent_id);
        // Pinned kimlik kalicidir: WS kopusu agent kaydini SİLMEZ, sadece
        // canlilik durumunu temizler. Silinirse kimlik re-register edilene
        // kadar send/inbox/listen 401 doner (relay calismaya devam ederken
        // pin'den geri yuklenmez, yalnizca restart'ta yuklenir). Ghost
        // backlog korumasi pin'siz gecici kimlikler icin gecerlidir.
        let pinned = state.pins.read().await.contains_key(agent_id);
        if !pinned {
            state.agents.write().await.remove(agent_id);
        }
    }
}

type PendingQueues = HashMap<String, VecDeque<String>>;

fn restore_replay_cache(cache: &mut ReplayCache, queues: &PendingQueues) {
    for encoded in queues.values().flatten() {
        if let Ok(message) = serde_json::from_str::<AgentMessage>(encoded) {
            if let Some(id) = message.message_id() {
                cache.insert(id);
            }
        }
    }
}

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
