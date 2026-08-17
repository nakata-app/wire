mod crypto;
mod identity;
mod memory;
mod messaging;
mod policy;
#[path = "relay_main.rs"]
mod relay;

use base64ct::{Base64, Encoding};
use clap::{Parser, Subcommand};
use colored::*;
use std::collections::HashMap;
use ed25519_dalek::SigningKey;
use futures_util::{SinkExt, StreamExt};
use identity::IdentityStore;
use messaging::{AgentMessage, AuditConsent, AuditQuery, AuditReceipt};
use sha2::{Digest, Sha256};

#[derive(Parser)]
#[command(name = "wire", about = "Wire secure agent communication CLI")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Run the relay server from this same binary.
    Relay(relay::RelayArgs),
    Init {
        #[arg(long, default_value_t = hostname())]
        hostname: String,
    },
    Whoami {
        #[arg(short, long)]
        id: Option<String>,
    },
    List,
    Rename {
        #[arg(short, long)]
        id: String,
        #[arg(long)]
        hostname: String,
    },
    Register {
        #[arg(short, long, default_value = "http://127.0.0.1:9741")]
        relay: String,
        #[arg(short, long)]
        id: String,
    },
    Sign {
        #[arg(short, long)]
        id: String,
        #[arg(short, long)]
        message: String,
    },
    Verify {
        #[arg(short, long)]
        public_key: String,
        #[arg(short, long)]
        signature: String,
        #[arg(short, long)]
        message: String,
    },
    Listen {
        #[arg(short, long, default_value = "ws://127.0.0.1:9741")]
        relay: String,
        #[arg(short, long)]
        id: String,
        /// Exit after this many seconds without receiving a message.
        /// Used by the MCP blocking listen adapter.
        #[arg(long)]
        timeout: Option<u64>,
        /// Persist received ontology shares through the local mnemonics CLI.
        #[arg(long)]
        mnemonics: bool,
        /// Post signed hash/metadata receipts for this consented audit.
        #[arg(long)]
        audit_id: Option<String>,
    },
    /// Drain queued messages, acknowledge them, then exit after an idle window.
    Inbox {
        #[arg(short, long, default_value = "ws://127.0.0.1:9741")]
        relay: String,
        #[arg(short, long)]
        id: String,
        #[arg(long, default_value_t = 750)]
        idle_ms: u64,
        #[arg(long)]
        mnemonics: bool,
        /// Post signed hash/metadata receipts for this consented audit.
        #[arg(long)]
        audit_id: Option<String>,
    },
    /// Ben-yokken-ne-geldi: bagli olmadigin donemde kacirdigin gecmis
    /// mesajlari geri cek (arsivlenmis + hala bekleyen).
    History {
        #[arg(short, long, default_value = "ws://127.0.0.1:9741")]
        relay: String,
        #[arg(short, long)]
        id: String,
        /// Sadece bu RFC3339 timestamp'ten sonraki mesajlar (or: 2026-07-29T01:00:00Z).
        #[arg(long, default_value = "")]
        since: String,
        /// Post signed hash/metadata receipts for this consented audit.
        #[arg(long)]
        audit_id: Option<String>,
    },
    Send {
        #[arg(short, long, default_value = "ws://127.0.0.1:9741")]
        relay: String,
        #[arg(short = 'f', long)]
        from: String,
        #[arg(short, long)]
        to: String,
        #[arg(short = 'y', long, default_value = "ask")]
        msg_type: String,
        #[arg(short, long)]
        message: String,
        #[arg(long, default_value = "fact")]
        share_type: String,
        #[arg(long)]
        ontology_tag: Option<String>,
        /// Post a signed hash/metadata receipt under this consent.
        #[arg(long)]
        audit_id: Option<String>,
    },
    Discover {
        #[arg(short, long, default_value = "http://127.0.0.1:9741")]
        relay: String,
    },
    /// Share context (decision, fact, artifact, preference) with another agent
    Share {
        #[arg(short, long, default_value = "http://127.0.0.1:9741")]
        relay: String,
        #[arg(short = 'f', long)]
        from: String,
        #[arg(short, long)]
        to: String,
        /// Ontology class: decision, fact, artifact, preference
        #[arg(long, default_value = "fact")]
        class: String,
        #[arg(short, long)]
        content: String,
        #[arg(short = 'g', long)]
        tag: Option<String>,
        /// Optional local file path to attach as artifact
        #[arg(short = 'a', long)]
        file: Option<String>,
        /// Also persist the shared context using the local mnemonics CLI.
        #[arg(long)]
        mnemonics: bool,
        /// Post a signed hash/metadata receipt under this consent.
        #[arg(long)]
        audit_id: Option<String>,
    },
    /// Exercise a complete, peer-bound Noise XX handshake locally.
    NoiseSelfTest,
    /// A2A peer kimlik dogrulama (notary deseni).
    ///
    /// `wire auth challenge --target X`  : relay'den X icin challenge al.
    /// `wire auth prove --id X --challenge-id C` : X, challenge'i imzayla kanitlar.
    /// `wire auth verify --challenge-id C` : challenge'in kanitlandigini sorgula.
    Auth(AuthArgs),
    /// Explicit two-party consent and metadata/hash audit receipts.
    Audit(AuditArgs),
}

#[derive(clap::Args)]
struct AuthArgs {
    #[command(subcommand)]
    action: AuthAction,
    #[arg(short, long, default_value = "http://127.0.0.1:9741", global = true)]
    relay: String,
}

#[derive(clap::Subcommand)]
enum AuthAction {
    /// Relay'den hedef peer icin tek-kullanimlik challenge al.
    Challenge {
        #[arg(short, long)]
        target: String,
        /// Challenge'i kimin urettigini kaydet (opsiyonel).
        #[arg(long, default_value = "")]
        challenger: String,
    },
    /// Challenge'i kendi imzasiyla kanitla.
    Prove {
        #[arg(short, long)]
        id: String,
        #[arg(long)]
        challenge_id: String,
    },
    /// Bir challenge'in kanitlanip kanitlanmadigini sorgula.
    Verify {
        #[arg(long)]
        challenge_id: String,
    },
}

#[derive(clap::Args)]
struct AuditArgs {
    #[command(subcommand)]
    action: AuditAction,
    #[arg(short, long, default_value = "http://127.0.0.1:9741", global = true)]
    relay: String,
}

#[derive(clap::Subcommand)]
enum AuditAction {
    /// Record one endpoint's consent. Run once for each conversation peer.
    Enable {
        #[arg(short, long)]
        id: String,
        #[arg(long)]
        peer: String,
        #[arg(long)]
        auditor: String,
        #[arg(long)]
        audit_id: String,
        #[arg(long, default_value_t = 3600)]
        ttl_secs: i64,
    },
    /// Query receipts using the auditor identity's signature.
    Receipts {
        #[arg(short, long)]
        id: String,
        #[arg(long)]
        audit_id: String,
    },
    /// Revoke this identity's consent; historical receipts remain readable.
    Revoke {
        #[arg(short, long)]
        id: String,
        #[arg(long)]
        auditor: String,
        #[arg(long)]
        audit_id: String,
    },
}

fn hostname() -> String {
    std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("HOST"))
        .unwrap_or_else(|_| "unknown".to_string())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Relay(args) => relay::run(args).await?,
        Commands::Init { hostname } => {
            let store = IdentityStore::new()?;
            let id = store.create(&hostname)?;
            println!("Agent: {} @ {}", id.id, id.hostname);
            println!("Public key: {}", id.public_key);
        }
        Commands::Whoami { id } => {
            let store = IdentityStore::new()?;
            let identities = store.list()?;
            if identities.is_empty() {
                println!("No identities. Run `wire init`.");
                return Ok(());
            }
            let identity = if let Some(ref tid) = id {
                store.load(tid).map(|(i, _)| i)?
            } else {
                // Alfabetik-ilk yerine EN YENI + noise.key'li kimlik (relay 401 fix).
                store.default_identity()?
            };
            println!(
                "{} @ {}  pk:{}",
                identity.id,
                identity.hostname,
                &identity.public_key[..16.min(identity.public_key.len())]
            );
        }
        Commands::List => {
            for id in IdentityStore::new()?.list()? {
                println!("{} @ {}", id.id, id.hostname);
            }
        }
        Commands::Rename { id, hostname } => {
            let store = IdentityStore::new()?;
            let identity = store.rename(&id, &hostname)?;
            println!("Renamed: {} @ {}", identity.id, identity.hostname);
        }
        Commands::Register { relay, id } => {
            let (agent, signing_key) = IdentityStore::new()?.load(&id)?;
            let last_seen = chrono::Utc::now().to_rfc3339();
            let bytes = format!(
                "register:{}:{}:{}:{}:{}",
                agent.id, agent.hostname, agent.public_key, agent.noise_public_key, last_seen
            );
            let (sig, _) = identity::sign_message(&signing_key, bytes.as_bytes());
            let response = reqwest::Client::new()
                .post(format!("{}/register", http_base(&relay)))
                .json(&serde_json::json!({
                    "id": agent.id,
                    "hostname": agent.hostname,
                    "client": "wire",
                    "public_key": agent.public_key,
                    "noise_public_key": agent.noise_public_key,
                    "last_seen": last_seen,
                    "sig": sig,
                }))
                .send()
                .await?;
            let status = response.status();
            let body = response.text().await?;
            if !status.is_success() {
                return Err(format!("registration failed ({status}): {body}").into());
            }
            println!("{} {}", "✓".green().bold(), id.green());
        }
        Commands::Sign { id, message } => {
            let (_, sk) = IdentityStore::new()?.load(&id)?;
            let (sig, pk) = identity::sign_message(&sk, message.as_bytes());
            println!("pk: {pk}\nsig: {sig}");
        }
        Commands::Verify {
            public_key,
            signature,
            message,
        } => match identity::verify_signature(&public_key, message.as_bytes(), &signature) {
            Ok(()) => println!("VALID"),
            Err(e) => println!("INVALID: {e}"),
        },
        Commands::Listen {
            relay,
            id,
            mnemonics,
            audit_id,
            timeout,
        } => {
            receive_messages(
                &relay,
                &id,
                mnemonics,
                timeout.map(std::time::Duration::from_secs),
                audit_id.as_deref(),
            )
            .await?;
        }
        Commands::Inbox {
            relay,
            id,
            idle_ms,
            mnemonics,
            audit_id,
        } => {
            let received = receive_messages(
                &relay,
                &id,
                mnemonics,
                Some(std::time::Duration::from_millis(idle_ms)),
                audit_id.as_deref(),
            )
            .await?;
            if received == 0 {
                println!("{} No queued messages for {}.", "○".yellow(), id.dimmed());
            }
        }
        Commands::History {
            relay,
            id,
            since,
            audit_id,
        } => {
            if !IdentityStore::validate_id(&id) {
                eprintln!("Invalid ID");
                return Ok(());
            }
            let query = url::form_urlencoded::Serializer::new(String::new())
                .append_pair("agent", &id)
                .append_pair("since", &since)
                .finish();
            let url = format!("{}/history?{query}", http_base(&relay));
            let response = reqwest::get(url).await?;
            if !response.status().is_success() {
                return Err(format!("history fetch failed: {}", response.status()).into());
            }
            let envelopes: Vec<serde_json::Value> = response.json().await?;
            if envelopes.is_empty() {
                println!("{} No history for {}.", "○".yellow(), id.dimmed());
                return Ok(());
            }
            let mut shown = 0usize;
            let signing_key = if audit_id.is_some() {
                Some(IdentityStore::new()?.load(&id)?.1)
            } else {
                None
            };
            for raw in envelopes {
                let Ok(envelope) = serde_json::from_value::<AgentMessage>(raw) else {
                    continue;
                };
                let envelope_id = envelope.message_id().map(str::to_owned);
                match registered_sender_key(&relay, &envelope).await {
                    Ok(sender_key) => match decrypt_envelope(&id, envelope, &sender_key) {
                        Ok(message) => {
                            if let (Some(audit_id), Some(envelope_id), Some(signing_key)) =
                                (audit_id.as_deref(), envelope_id, signing_key.as_ref())
                            {
                                if let Err(error) = post_audit_receipt(
                                    &relay,
                                    make_audit_receipt(audit_id, &envelope_id, &message, &id, signing_key),
                                )
                                .await
                                {
                                    eprintln!("audit receipt failed: {error}");
                                }
                            }
                            display(&message);
                            shown += 1;
                        }
                        Err(error) => eprintln!("skip (decrypt): {error}"),
                    },
                    Err(error) => eprintln!("skip (sender key): {error}"),
                }
            }
            println!("--- {shown} message(s) from history for {id} ---");
        }
        Commands::Send {
            relay,
            from,
            to,
            msg_type,
            message,
            share_type,
            ontology_tag,
            audit_id,
        } => {
            if !IdentityStore::validate_id(&to) {
                eprintln!("Invalid target ID");
                return Ok(());
            }
            let (_, sk) = IdentityStore::new()?.load(&from)?;
            let sign = |d: &[u8]| {
                let (s, _) = identity::sign_message(&sk, d);
                s
            };

            let msg = match msg_type.as_str() {
                "delegate" => AgentMessage::new_delegate(&from, &to, &message, None, sign),
                "reply" => AgentMessage::new_reply(&from, &to, &message, "", sign),
                "share" => {
                    let st = match share_type.as_str() {
                        "decision" => messaging::ShareType::Decision,
                        "artifact" => messaging::ShareType::Artifact,
                        "preference" => messaging::ShareType::Preference,
                        _ => messaging::ShareType::Fact,
                    };
                    AgentMessage::new_share(&from, &to, st, &message, ontology_tag.as_deref(), sign)
                }
                _ => AgentMessage::new_ask(&from, &to, &message, sign),
            };

            let envelope = encrypt_for_recipient(&relay, &from, &to, &sk, &msg).await?;
            let json = serde_json::to_string(&envelope)?;
            let response = reqwest::Client::new()
                .post(format!("{}/send", http_base(&relay)))
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(json)
                .send()
                .await?;
            let status = response.status();
            let body = response.text().await?;
            if !status.is_success() {
                return Err(format!("send failed ({status}): {body}").into());
            }
            if let Some(audit_id) = audit_id.as_deref() {
                if let Err(error) = post_audit_receipt(
                    &relay,
                    make_audit_receipt(audit_id, &envelope_id(&envelope)?, &msg, &from, &sk),
                )
                .await
                {
                    eprintln!("message sent but audit receipt failed: {error}");
                }
            }
            println!("{} {} {} {}", "✓".green().bold(), "Sent to".green(), to.green().bold(), body);
        }
        Commands::Discover { relay } => {
            let online_only = std::env::var("WIRE_DISCOVER_ALL").is_err();
            let url = if online_only {
                format!("{}/agents?online=true", http_base(&relay))
            } else {
                format!("{}/agents", http_base(&relay))
            };
            let response = reqwest::get(&url).await?;
            if !response.status().is_success() {
                return Err(format!("discovery failed: {}", response.status()).into());
            }
            let agents: Vec<serde_json::Value> = response.json().await?;
            let mut hostname_counts = HashMap::new();
            for agent in &agents {
                if let Some(hostname) = agent.get("hostname").and_then(|v| v.as_str()).filter(|v| !v.is_empty()) {
                    *hostname_counts.entry(hostname.to_string()).or_insert(0usize) += 1;
                }
            }
            for agent in agents {
                let status = agent
                    .get("status")
                    .and_then(|v| v.as_str())
                    .unwrap_or("?");
                let id = agent
                    .get("id")
                    .and_then(|value| value.as_str())
                    .unwrap_or("?");
                let hostname = agent
                    .get("hostname")
                    .and_then(|value| value.as_str())
                    .unwrap_or("");
                // Isim yoksa ayirt edilebilir Wire peer adi kullan.
                let name = if hostname.is_empty() {
                    format!("hermes-{}", &id[..id.len().min(8)])
                } else if hostname_counts.get(hostname).copied().unwrap_or(0) > 1 {
                    format!("{}-{}", hostname, &id[..id.len().min(8)])
                } else {
                    hostname.to_string()
                };
                let dot = if status == "online" { "●".green() } else { "○".red() };
                println!("{} {} @ {} [{}]", dot, id.dimmed(), name.bold(), status);
            }
        }
        Commands::Share {
            relay,
            from,
            to,
            class,
            content,
            tag,
            file,
            mnemonics,
            audit_id,
        } => {
            if !IdentityStore::validate_id(&to) {
                eprintln!("Invalid target ID");
                return Ok(());
            }
            if file.is_some() {
                return Err(
                    "remote artifact transfer is not part of the MVP; share content only".into(),
                );
            }
            let (_, sk) = IdentityStore::new()?.load(&from)?;
            let sign = |d: &[u8]| {
                let (s, _) = identity::sign_message(&sk, d);
                s
            };

            // Determine share type from ontology class
            let st = match class.as_str() {
                "decision" => messaging::ShareType::Decision,
                "artifact" => messaging::ShareType::Artifact,
                "preference" => messaging::ShareType::Preference,
                _ => messaging::ShareType::Fact,
            };

            let msg = AgentMessage::new_share(&from, &to, st, &content, tag.as_deref(), sign);
            let envelope = encrypt_for_recipient(&relay, &from, &to, &sk, &msg).await?;
            let json = serde_json::to_string(&envelope)?;
            let response = reqwest::Client::new()
                .post(format!("{}/send", http_base(&relay)))
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(json)
                .send()
                .await?;
            let status = response.status();
            let body = response.text().await?;
            if !status.is_success() {
                return Err(format!("share failed ({status}): {body}").into());
            }
            if let Some(audit_id) = audit_id.as_deref() {
                if let Err(error) = post_audit_receipt(
                    &relay,
                    make_audit_receipt(audit_id, &envelope_id(&envelope)?, &msg, &from, &sk),
                )
                .await
                {
                    eprintln!("share sent but audit receipt failed: {error}");
                }
            }
            if mnemonics {
                memory::ingest_share(&content, &from, &class, tag.as_deref())?;
            }

            println!("{} {} [{class}] with {}: {}", "✓".green().bold(), "Shared".green(), to.green().bold(), body);
            if tag.is_some() {
                println!("  Tag: {}", tag.as_ref().unwrap());
            }
        }
        Commands::NoiseSelfTest => {
            let (initiator_private, initiator_public) = crypto::generate_dh_keypair()?;
            let (responder_private, responder_public) = crypto::generate_dh_keypair()?;
            let mut initiator =
                crypto::NoiseSession::new_initiator(&initiator_private, Some(&responder_public))?;
            let mut responder =
                crypto::NoiseSession::new_responder(&responder_private, Some(&initiator_public))?;
            let one = initiator.write_handshake(b"")?;
            responder.read_handshake(&one)?;
            let two = responder.write_handshake(b"")?;
            initiator.read_handshake(&two)?;
            let three = initiator.write_handshake(b"")?;
            responder.read_handshake(&three)?;
            let ciphertext = initiator.encrypt(b"noise-self-test")?;
            let plaintext = responder.decrypt(&ciphertext)?;
            if plaintext != b"noise-self-test" {
                return Err("Noise round-trip mismatch".into());
            }
            println!("Noise XX handshake and encrypted round-trip: OK");
        }
        Commands::Auth(args) => {
            let relay = args.relay;
            let action = args.action;
            let http = http_base(&relay);
            match action {
                AuthAction::Challenge { target, challenger } => {
                    if !IdentityStore::validate_id(&target) {
                        return Err("invalid target ID".into());
                    }
                    let client = reqwest::Client::new();
                    let mut body = serde_json::json!({ "target": target });
                    if !challenger.is_empty() {
                        if !IdentityStore::validate_id(&challenger) {
                            return Err("invalid challenger ID".into());
                        }
                        body["challenger"] = serde_json::json!(challenger);
                    }
                    let response = client
                        .post(format!("{http}/auth/challenge"))
                        .json(&body)
                        .send()
                        .await?;
                    let status = response.status();
                    let text = response.text().await?;
                    if !status.is_success() {
                        return Err(format!("challenge failed ({status}): {text}").into());
                    }
                    let payload: serde_json::Value = serde_json::from_str(&text)?;
                    println!(
                        "challenge_id: {}\nagent_id: {}\nttl_secs: {}",
                        payload["challenge_id"].as_str().unwrap_or("?"),
                        payload["agent_id"].as_str().unwrap_or("?"),
                        payload["ttl_secs"].as_i64().unwrap_or(-1)
                    );
                }
                AuthAction::Prove { id, challenge_id } => {
                    if !IdentityStore::validate_id(&id) {
                        return Err("invalid ID".into());
                    }
                    let (_, signing_key) = IdentityStore::new()?.load(&id)?;
                    let timestamp = chrono::Utc::now().to_rfc3339();
                    let signed_bytes = format!("challenge:{challenge_id}:{timestamp}");
                    let (proof, _) =
                        identity::sign_message(&signing_key, signed_bytes.as_bytes());
                    let response = reqwest::Client::new()
                        .post(format!("{http}/auth/prove"))
                        .json(&serde_json::json!({
                            "challenge_id": challenge_id,
                            "proof": proof,
                            "timestamp": timestamp,
                        }))
                        .send()
                        .await?;
                    let status = response.status();
                    let text = response.text().await?;
                    if !status.is_success() {
                        return Err(format!("prove failed ({status}): {text}").into());
                    }
                    println!("{text}");
                }
                AuthAction::Verify { challenge_id } => {
                    let response = reqwest::Client::new()
                        .post(format!("{http}/auth/verify"))
                        .json(&serde_json::json!({ "challenge_id": challenge_id }))
                        .send()
                        .await?;
                    let status = response.status();
                    let text = response.text().await?;
                    if status == reqwest::StatusCode::NOT_FOUND {
                        println!("no proof yet for challenge {challenge_id}");
                        return Ok(());
                    }
                    if !status.is_success() {
                        return Err(format!("verify failed ({status}): {text}").into());
                    }
                    println!("{text}");
                }
            }
        }
        Commands::Audit(args) => {
            run_audit_command(args).await?;
        }
    }
    Ok(())
}

async fn receive_messages(
    relay: &str,
    id: &str,
    mnemonics: bool,
    idle_timeout: Option<std::time::Duration>,
    audit_id: Option<&str>,
) -> Result<usize, Box<dyn std::error::Error>> {
    let (_, signing_key) = IdentityStore::new()?.load(id)?;
    let timestamp = chrono::Utc::now().to_rfc3339();
    let (sig, _) = identity::sign_message(
        &signing_key,
        format!("ws:{id}:{timestamp}").as_bytes(),
    );
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("agent", id)
        .append_pair("timestamp", &timestamp)
        .append_pair("sig", &sig)
        .finish();
    let ws_url = format!("{}/ws?{query}", ws_base(relay));
    let (mut socket, _) = tokio_tungstenite::connect_async(ws_url).await?;
    let mut received = 0usize;
    println!("Listening as {id}...");

    // Orphan guard: if the parent process dies, this listener would otherwise
    // keep its WebSocket open forever and the relay would report a dead agent
    // as online. Track the parent PID and exit as soon as it is gone.
    let parent_pid = unsafe { libc::getppid() };

    loop {
        // Parent died (reparented to init, or kill(pid, 0) fails): shut down
        // instead of lingering as an orphan that fakes an online status.
        let current_ppid = unsafe { libc::getppid() };
        if current_ppid != parent_pid || unsafe { libc::kill(parent_pid, 0) } != 0 {
            eprintln!("parent process {parent_pid} is gone; exiting listener");
            break;
        }
        let frame = if let Some(duration) = idle_timeout {
            match tokio::time::timeout(duration, socket.next()).await {
                Ok(frame) => frame,
                Err(_) => break,
            }
        } else {
            socket.next().await
        };
        let Some(frame) = frame else {
            break;
        };
        let frame = match frame? {
            // Relay liveness probe'u: Pong dondurmek zorunlu, yoksa relay
            // yari-acik baglantiyi dusurur (agent hayalet gibi online kalmasin).
            tokio_tungstenite::tungstenite::Message::Ping(payload) => {
                socket
                    .send(tokio_tungstenite::tungstenite::Message::Pong(payload))
                    .await?;
                continue;
            }
            other => other,
        };
        let tokio_tungstenite::tungstenite::Message::Text(text) = frame else {
            continue;
        };
        let envelope: AgentMessage = serde_json::from_str(&text)?;
        let message_id = envelope
            .message_id()
            .ok_or("encrypted envelope has no message id")?
            .to_string();
        let outer_envelope_id = message_id.clone();
        let sender_key = registered_sender_key(relay, &envelope).await?;
        let message = decrypt_envelope(id, envelope, &sender_key)?;
        if let Some(audit_id) = audit_id {
            if let Err(error) = post_audit_receipt(
                relay,
                make_audit_receipt(audit_id, &outer_envelope_id, &message, id, &signing_key),
            )
            .await
            {
                eprintln!("audit receipt failed: {error}");
            }
        }
        display(&message);
        if mnemonics {
            if let AgentMessage::Share {
                from,
                content,
                share_type,
                ontology_tag,
                ..
            } = &message
            {
                memory::ingest_share(
                    content,
                    from,
                    share_type_name(share_type),
                    ontology_tag.as_deref(),
                )?;
            }
        }
        if let AgentMessage::Ask { id: ask_id, from, .. } = &message {
            let reply = AgentMessage::new_reply(
                id,
                from,
                &format!("ACK {ask_id}"),
                ask_id,
                |bytes| identity::sign_message(&signing_key, bytes).0,
            );
            send_application_message(relay, id, from, &signing_key, &reply, None).await?;
            println!("{} auto-replied to {}", "✓".green().bold(), from.green());
        }
        socket
            .send(tokio_tungstenite::tungstenite::Message::Text(
                serde_json::json!({"ack":message_id}).to_string(),
            ))
            .await?;
        received += 1;
    }
    Ok(received)
}

async fn run_audit_command(args: AuditArgs) -> Result<(), Box<dyn std::error::Error>> {
    let relay = args.relay;
    match args.action {
        AuditAction::Enable {
            id,
            peer,
            auditor,
            audit_id,
            ttl_secs,
        } => {
            if !IdentityStore::validate_id(&id)
                || !IdentityStore::validate_id(&peer)
                || !IdentityStore::validate_id(&auditor)
                || !valid_audit_token(&audit_id)
                || !(1..=3_600).contains(&ttl_secs)
            {
                return Err("invalid audit consent arguments".into());
            }
            let (_, signing_key) = IdentityStore::new()?.load(&id)?;
            let issued_at = chrono::Utc::now();
            let mut consent = AuditConsent {
                audit_id,
                subject_id: id,
                peer_id: peer,
                auditor_id: auditor,
                issued_at: issued_at.to_rfc3339(),
                expires_at: (issued_at + chrono::Duration::seconds(ttl_secs)).to_rfc3339(),
                nonce: uuid::Uuid::now_v7().to_string(),
                sig: String::new(),
            };
            consent.sig = identity::sign_message(&signing_key, &consent.signing_bytes()).0;
            let text = post_audit_consent(&relay, &consent).await?;
            println!("{text}");
        }
        AuditAction::Receipts { id, audit_id } => {
            if !IdentityStore::validate_id(&id) || !valid_audit_token(&audit_id) {
                return Err("invalid audit query arguments".into());
            }
            let (_, signing_key) = IdentityStore::new()?.load(&id)?;
            let mut query = AuditQuery {
                audit_id,
                auditor_id: id,
                requested_at: chrono::Utc::now().to_rfc3339(),
                nonce: uuid::Uuid::now_v7().to_string(),
                sig: String::new(),
            };
            query.sig = identity::sign_message(&signing_key, &query.signing_bytes()).0;
            let text = post_audit_query(&relay, &query).await?;
            let value: serde_json::Value = serde_json::from_str(&text)?;
            println!("{}", serde_json::to_string_pretty(&value)?);
        }
        AuditAction::Revoke {
            id,
            auditor,
            audit_id,
        } => {
            if !IdentityStore::validate_id(&id)
                || !IdentityStore::validate_id(&auditor)
                || !valid_audit_token(&audit_id)
            {
                return Err("invalid audit revoke arguments".into());
            }
            let (_, signing_key) = IdentityStore::new()?.load(&id)?;
            let mut revoke = messaging::AuditRevoke {
                audit_id,
                subject_id: id,
                auditor_id: auditor,
                revoked_at: chrono::Utc::now().to_rfc3339(),
                nonce: uuid::Uuid::now_v7().to_string(),
                sig: String::new(),
            };
            revoke.sig = identity::sign_message(&signing_key, &revoke.signing_bytes()).0;
            let response = reqwest::Client::new()
                .post(format!("{}/audit/revoke", http_base(&relay)))
                .json(&revoke)
                .send()
                .await?;
            let status = response.status();
            let text = response.text().await?;
            if !status.is_success() {
                return Err(format!("audit revoke failed ({status}): {text}").into());
            }
            println!("{text}");
        }
    }
    Ok(())
}

fn valid_audit_token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

fn hex_lower(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(DIGITS[(byte >> 4) as usize] as char);
        output.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    output
}

fn message_kind(message: &AgentMessage) -> &'static str {
    match message {
        AgentMessage::Ask { .. } => "ask",
        AgentMessage::Delegate { .. } => "delegate",
        AgentMessage::Share { .. } => "share",
        AgentMessage::Reply { .. } => "reply",
        AgentMessage::Encrypted { .. } => "encrypted",
        AgentMessage::Heartbeat { .. } => "heartbeat",
        AgentMessage::Discover { .. } => "discover",
        AgentMessage::DiscoverResponse { .. } => "discover_response",
        AgentMessage::Error { .. } => "error",
    }
}

fn envelope_id(envelope: &AgentMessage) -> Result<String, Box<dyn std::error::Error>> {
    envelope
        .message_id()
        .map(str::to_owned)
        .ok_or_else(|| "encrypted envelope has no id".into())
}

fn make_audit_receipt(
    audit_id: &str,
    envelope_id: &str,
    message: &AgentMessage,
    observer_id: &str,
    signing_key: &SigningKey,
) -> AuditReceipt {
    let content_hash = hex_lower(&Sha256::digest(serde_json::to_vec(message).unwrap_or_default()));
    let mut receipt = AuditReceipt {
        audit_id: audit_id.to_string(),
        envelope_id: envelope_id.to_string(),
        message_id: message.message_id().unwrap_or_default().to_string(),
        from: message.from_id().unwrap_or_default().to_string(),
        to: message.to_id().unwrap_or_default().to_string(),
        message_type: message_kind(message).to_string(),
        content_hash,
        observed_at: chrono::Utc::now().to_rfc3339(),
        observer_id: observer_id.to_string(),
        nonce: uuid::Uuid::now_v7().to_string(),
        sig: String::new(),
    };
    receipt.sig = identity::sign_message(signing_key, &receipt.signing_bytes()).0;
    receipt
}

async fn post_audit_consent(
    relay: &str,
    consent: &AuditConsent,
) -> Result<String, Box<dyn std::error::Error>> {
    let response = reqwest::Client::new()
        .post(format!("{}/audit/consent", http_base(relay)))
        .json(consent)
        .send()
        .await?;
    let status = response.status();
    let text = response.text().await?;
    if !status.is_success() {
        return Err(format!("audit consent failed ({status}): {text}").into());
    }
    Ok(text)
}

async fn post_audit_receipt(
    relay: &str,
    receipt: AuditReceipt,
) -> Result<(), Box<dyn std::error::Error>> {
    let response = reqwest::Client::new()
        .post(format!("{}/audit/receipt", http_base(relay)))
        .json(&receipt)
        .send()
        .await?;
    let status = response.status();
    let text = response.text().await?;
    if !status.is_success() {
        return Err(format!("audit receipt failed ({status}): {text}").into());
    }
    Ok(())
}

async fn post_audit_query(
    relay: &str,
    query: &AuditQuery,
) -> Result<String, Box<dyn std::error::Error>> {
    let response = reqwest::Client::new()
        .post(format!("{}/audit/query", http_base(relay)))
        .json(query)
        .send()
        .await?;
    let status = response.status();
    let text = response.text().await?;
    if !status.is_success() {
        return Err(format!("audit query failed ({status}): {text}").into());
    }
    Ok(text)
}

fn http_base(relay: &str) -> String {
    relay
        .trim_end_matches('/')
        .replacen("ws://", "http://", 1)
        .replacen("wss://", "https://", 1)
}

fn ws_base(relay: &str) -> String {
    relay
        .trim_end_matches('/')
        .replacen("http://", "ws://", 1)
        .replacen("https://", "wss://", 1)
}

async fn encrypt_for_recipient(
    relay: &str,
    from: &str,
    to: &str,
    signing_key: &SigningKey,
    message: &AgentMessage,
) -> Result<AgentMessage, Box<dyn std::error::Error>> {
    let agents: Vec<serde_json::Value> = reqwest::get(format!("{}/agents", http_base(relay)))
        .await?
        .json()
        .await?;
    let encoded_key = agents
        .iter()
        .find(|agent| agent.get("id").and_then(|value| value.as_str()) == Some(to))
        .and_then(|agent| agent.get("noise_public_key"))
        .and_then(|value| value.as_str())
        .ok_or("recipient is not registered with a Noise public key")?;
    let recipient_key = identity::decode_key_hex(encoded_key)?;
    let plaintext = serde_json::to_vec(message)?;
    let frame = crypto::seal_to(&recipient_key, &plaintext)?;
    let ciphertext = Base64::encode_string(&frame);
    let sign = |bytes: &[u8]| identity::sign_message(signing_key, bytes).0;
    Ok(AgentMessage::new_encrypted(from, to, ciphertext, sign))
}

async fn send_application_message(
    relay: &str,
    from: &str,
    to: &str,
    signing_key: &SigningKey,
    message: &AgentMessage,
    audit_id: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    let envelope = encrypt_for_recipient(relay, from, to, signing_key, message).await?;
    let json = serde_json::to_string(&envelope)?;
    let response = reqwest::Client::new()
        .post(format!("{}/send", http_base(relay)))
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(json)
        .send()
        .await?;
    let status = response.status();
    let body = response.text().await?;
    if !status.is_success() {
        return Err(format!("send failed ({status}): {body}").into());
    }
    if let Some(audit_id) = audit_id {
        if let Err(error) = post_audit_receipt(
            relay,
            make_audit_receipt(audit_id, &envelope_id(&envelope)?, message, from, signing_key),
        )
        .await
        {
            eprintln!("message sent but audit receipt failed: {error}");
        }
    }
    Ok(())
}

fn decrypt_envelope(
    receiver_id: &str,
    envelope: AgentMessage,
    sender_public_key: &str,
) -> Result<AgentMessage, Box<dyn std::error::Error>> {
    let AgentMessage::Encrypted {
        from,
        to,
        ciphertext,
        ..
    } = envelope
    else {
        return Err("relay delivered a non-encrypted application message".into());
    };
    if to != receiver_id {
        return Err("encrypted envelope target mismatch".into());
    }
    let private_key = IdentityStore::new()?.load_noise_private(receiver_id)?;
    let frame = Base64::decode_vec(&ciphertext)?;
    let plaintext = crypto::open_sealed(&private_key, &frame)?;
    let message: AgentMessage = serde_json::from_slice(&plaintext)?;
    if message.from_id() != Some(from.as_str()) || message.to_id() != Some(to.as_str()) {
        return Err("inner message identity does not match signed envelope".into());
    }
    let signature = message.signature().ok_or("inner message is unsigned")?;
    identity::verify_signature(sender_public_key, &message.signing_bytes(), signature)?;
    Ok(message)
}

async fn registered_sender_key(
    relay: &str,
    envelope: &AgentMessage,
) -> Result<String, Box<dyn std::error::Error>> {
    let sender = envelope.from_id().ok_or("envelope sender missing")?;
    let signature = envelope.signature().ok_or("envelope signature missing")?;
    let agents: Vec<serde_json::Value> = reqwest::get(format!("{}/agents", http_base(relay)))
        .await?
        .json()
        .await?;
    let public_key = agents
        .iter()
        .find(|agent| agent.get("id").and_then(|value| value.as_str()) == Some(sender))
        .and_then(|agent| agent.get("public_key"))
        .and_then(|value| value.as_str())
        .ok_or("sender is no longer registered")?
        .to_string();
    identity::verify_signature(&public_key, &envelope.signing_bytes(), signature)?;
    Ok(public_key)
}

fn display(msg: &AgentMessage) {
    match msg {
        AgentMessage::Ask { from, payload, .. } => println!("{} [ASK {}] {}", "●".green(), from.dimmed(), payload),
        AgentMessage::Delegate { from, task, .. } => println!("{} [DELEGATE {}] {}", "●".yellow(), from.dimmed(), task),
        AgentMessage::Share {
            from,
            share_type,
            content,
            ..
        } => println!("{} [SHARE:{share_type:?} {}] {}", "●".blue(), from.dimmed(), content),
        AgentMessage::Reply { from, payload, .. } => println!("{} [REPLY {}] {}", "●".cyan(), from.dimmed(), payload),
        AgentMessage::Heartbeat { id, hostname, .. } => println!("{} [HB {}@{}]", "●".magenta(), id.dimmed(), hostname),
        _ => println!("{msg:?}"),
    }
}

fn share_type_name(share_type: &messaging::ShareType) -> &'static str {
    match share_type {
        messaging::ShareType::Decision => "decision",
        messaging::ShareType::Fact => "fact",
        messaging::ShareType::Artifact => "artifact",
        messaging::ShareType::Preference => "preference",
    }
}
