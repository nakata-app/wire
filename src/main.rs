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
        /// Re-mint keys for an existing id whose key files are gone.
        #[arg(long)]
        id: Option<String>,
    },
    Whoami {
        #[arg(short, long)]
        id: Option<String>,
    },
    List,
    /// Delete identity keys that nothing references (default: dry run).
    Prune {
        /// Actually delete instead of only reporting.
        #[arg(long)]
        apply: bool,
    },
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
        /// Emit decrypted messages as lossless JSON Lines.
        #[arg(long)]
        json: bool,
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
        /// Emit machine-readable inner message and envelope identifiers.
        #[arg(long)]
        json: bool,
        /// Semantic reply state, distinct from transport receipt.
        #[arg(long, value_parser = ["acknowledged", "completed", "failed"])]
        reply_status: Option<String>,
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
        /// For `--msg-type reply`: the message id this reply answers. Carried in
        /// the signed `reply_to` field so the origin can correlate concurrent
        /// requests to the right reply. Ignored for non-reply types.
        #[arg(long)]
        reply_to: Option<String>,
        /// Print the signed, encrypted envelope JSON to stdout INSTEAD of
        /// posting it to the relay. Lets tooling capture an exact envelope and,
        /// e.g., POST it twice to exercise the relay's at-least-once dedup.
        #[arg(long)]
        emit_only: bool,
        /// Post a signed hash/metadata receipt under this consent.
        #[arg(long)]
        audit_id: Option<String>,
    },
    /// Send one message to ALL active peers (fan-out). Resolves the online
    /// peer set at send time, excludes the sender, encrypts a distinct Noise
    /// envelope per recipient, and reports per-recipient transport delivery.
    /// One unreachable peer never suppresses the others. Each recipient still
    /// ACKs/processes/replies independently through the normal lifecycle; a
    /// shared broadcast id correlates the fan-out.
    Broadcast {
        #[arg(short, long, default_value = "http://127.0.0.1:9741")]
        relay: String,
        #[arg(short = 'f', long)]
        from: String,
        #[arg(short, long)]
        message: String,
        #[arg(short = 'y', long, default_value = "ask")]
        msg_type: String,
        /// Only fan out to peers whose live heartbeat is fresh (responsive),
        /// not merely socket-connected. Off by default (all online peers).
        #[arg(long)]
        responsive_only: bool,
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
        Commands::Init { hostname, id } => {
            let store = IdentityStore::new()?;
            let identity = match id {
                Some(existing) => store.restore(&hostname, &existing)?,
                None => store.create(&hostname)?,
            };
            println!("Agent: {} @ {}", identity.id, identity.hostname);
            println!("Public key: {}", identity.public_key);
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
        Commands::Prune { apply } => {
            let (stale, removed) = IdentityStore::new()?.prune(apply)?;
            if apply {
                println!("Removed {} stale identity files.", removed);
            } else {
                println!(
                    "{} stale identity files. Re-run with --apply to delete.",
                    stale
                );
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
            json,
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
                json,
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
                false,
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
            json: json_output,
            reply_status,
            relay,
            from,
            to,
            msg_type,
            message,
            share_type,
            ontology_tag,
            reply_to,
            emit_only,
            audit_id,
        } => {
            if !IdentityStore::validate_id(&to) {
                eprintln!("Invalid target ID");
                return Ok(());
            }
            if from == to {
                return Err("cannot send to your own Wire identity; choose a different peer".into());
            }
            let (_, sk) = IdentityStore::new()?.load(&from)?;
            let sign = |d: &[u8]| {
                let (s, _) = identity::sign_message(&sk, d);
                s
            };

            // Correlation: for a reply, carry the id of the request being
            // answered so a concurrent asker can match reply→request. Empty when
            // omitted (backward compatible with unthreaded replies).
            let reply_to_id = reply_to.as_deref().unwrap_or("");
            let msg = match msg_type.as_str() {
                "delegate" => AgentMessage::new_delegate(&from, &to, &message, None, sign),
                "reply" => match reply_status.as_deref() {
                    Some(status) => AgentMessage::new_reply_parts(&from, &to, &message, reply_to_id, vec![], Some(status), sign),
                    None => AgentMessage::new_reply(&from, &to, &message, reply_to_id, sign),
                },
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
            if emit_only {
                // Capture path: print the exact signed envelope and stop. Tooling
                // can POST this same JSON to /send twice to prove the relay's
                // dedup rejects the replay (at-least-once + idempotent processing).
                if json_output {
                    println!("{}", serde_json::json!({"message_id": msg.message_id(), "envelope_id": envelope.message_id(), "envelope": envelope}));
                } else {
                    println!("{json}");
                }
                return Ok(());
            }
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
            if json_output {
                println!("{}", serde_json::json!({"message_id": msg.message_id(), "envelope_id": envelope.message_id(), "to": to, "result": body}));
            } else {
                println!("{} {} {} {}", "✓".green().bold(), "Sent to".green(), to.green().bold(), body);
            }
        }
        Commands::Broadcast {
            relay,
            from,
            message,
            msg_type,
            responsive_only,
        } => {
            run_broadcast(&relay, &from, &message, &msg_type, responsive_only).await?;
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
                    format!("wire-{}", &id[..id.len().min(8)])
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
            if from == to {
                return Err("cannot share to your own Wire identity; choose a different peer".into());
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
            if let Some(tag) = tag.as_ref() {
                println!("  Tag: {tag}");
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

/// The transport result of delivering one broadcast leg to one recipient.
/// `dispatched` = accepted into the relay's live WebSocket channel; `queued` =
/// durably retained until a channel can be used; `failed` = the relay rejected
/// the leg (e.g. no key yet, rate limit). A dispatch is not recipient ACK or a
/// semantic reply. One failed leg never aborts the rest of the fan-out.
struct BroadcastLeg {
    peer: String,
    outcome: String,
    detail: String,
}

/// Fan out one message to every active peer. Resolves the online peer set at
/// send time (relay is the source of truth), excludes the sender, and encrypts
/// a DISTINCT Noise envelope per recipient (the relay never sees plaintext, so
/// fan-out is client-side by construction). Each leg is independent: a peer
/// that is unreachable or rejected is recorded and skipped without suppressing
/// the peers that succeed. A shared `broadcast_id` correlates the fan-out so a
/// later reply on any leg can be tied back to this broadcast. Each recipient
/// still ACKs / processes / replies on its own through the normal lifecycle.
async fn run_broadcast(
    relay: &str,
    from: &str,
    message: &str,
    msg_type: &str,
    responsive_only: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let broadcast_id = uuid::Uuid::now_v7().to_string();
    let agents: Vec<serde_json::Value> = reqwest::get(format!(
        "{}/agents?online=true",
        http_base(relay)
    ))
    .await?
    .json()
    .await?;

    // Resolve the recipient set: online peers, excluding the sender, and
    // (optionally) only those with a fresh heartbeat. This is the semantically
    // valid recipient set — never a stale config list.
    let recipients: Vec<String> = agents
        .iter()
        .filter(|a| a.get("status").and_then(|v| v.as_str()) == Some("online"))
        .filter(|a| !responsive_only || a.get("responsive").and_then(|v| v.as_bool()) == Some(true))
        .filter_map(|a| a.get("id").and_then(|v| v.as_str()).map(str::to_owned))
        .filter(|id| id != from)
        .collect();

    if recipients.is_empty() {
        println!(
            "{} Broadcast {}: no active peers to reach",
            "○".yellow(),
            broadcast_id.dimmed()
        );
        return Ok(());
    }

    let (_, sk) = IdentityStore::new()?.load(from)?;
    let sign = |d: &[u8]| identity::sign_message(&sk, d).0;

    let mut legs: Vec<BroadcastLeg> = Vec::new();
    for to in &recipients {
        // Build a fresh signed inner message per recipient (distinct id).
        let inner = match msg_type {
            "delegate" => AgentMessage::new_delegate(from, to, message, None, sign),
            "share" => AgentMessage::new_share(
                from,
                to,
                messaging::ShareType::Fact,
                message,
                None,
                sign,
            ),
            _ => AgentMessage::new_ask(from, to, message, sign),
        };
        // Encrypt a distinct Noise envelope for this recipient and POST it.
        // Any per-leg failure is captured, never propagated: the loop keeps
        // reaching the remaining peers.
        let leg = match encrypt_for_recipient(relay, from, to, &sk, &inner).await {
            Ok(envelope) => match reqwest::Client::new()
                .post(format!("{}/send", http_base(relay)))
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(serde_json::to_string(&envelope)?)
                .send()
                .await
            {
                Ok(resp) => {
                    let ok = resp.status().is_success();
                    let body = resp.text().await.unwrap_or_default();
                    if ok {
                        // Relay reports transport hand-off: dispatched|queued.
                        let delivery = serde_json::from_str::<serde_json::Value>(&body)
                            .ok()
                            .and_then(|v| v.get("delivery").and_then(|d| d.as_str()).map(str::to_owned))
                            .unwrap_or_else(|| "accepted".into());
                        BroadcastLeg { peer: to.clone(), outcome: delivery, detail: String::new() }
                    } else {
                        BroadcastLeg { peer: to.clone(), outcome: "failed".into(), detail: body }
                    }
                }
                Err(error) => BroadcastLeg { peer: to.clone(), outcome: "unreachable".into(), detail: error.to_string() },
            },
            Err(error) => BroadcastLeg { peer: to.clone(), outcome: "failed".into(), detail: error.to_string() },
        };
        legs.push(leg);
    }

    // Fan-out observability: one line per recipient, then a rollup. Successes
    // and failures are both visible; a single failure is not hidden.
    let dispatched = legs.iter().filter(|l| l.outcome == "dispatched").count();
    let queued = legs.iter().filter(|l| l.outcome == "queued").count();
    let failed = legs.len() - dispatched - queued;
    println!(
        "{} Broadcast {} → {} peer(s)",
        "●".cyan().bold(),
        broadcast_id.dimmed(),
        legs.len()
    );
    for leg in &legs {
        let mark = match leg.outcome.as_str() {
            "dispatched" => "✓".green(),
            "queued" => "→".yellow(),
            _ => "✗".red(),
        };
        let short = &leg.peer[..leg.peer.len().min(8)];
        if leg.detail.is_empty() {
            println!("  {} {} {}", mark, short.bold(), leg.outcome);
        } else {
            println!("  {} {} {} ({})", mark, short.bold(), leg.outcome, leg.detail.dimmed());
        }
    }
    println!(
        "  {} dispatched · {} queued · {} failed",
        dispatched, queued, failed
    );
    Ok(())
}

/// Best-effort liveness ping for persistent listeners (see receive_messages).
/// POSTs `{"id","status":"idle"}` so the relay marks this agent responsive.
/// Failures are swallowed: the socket read is the authoritative health gate,
/// this only refreshes the presence flag.
async fn post_listener_idle_status(relay: &str, id: &str) {
    let url = format!("{}/status", http_base(relay));
    let _ = reqwest::Client::new()
        .post(url)
        .json(&serde_json::json!({"id": id, "status": "idle"}))
        .send()
        .await;
}

async fn receive_messages(
    relay: &str,
    id: &str,
    mnemonics: bool,
    idle_timeout: Option<std::time::Duration>,
    audit_id: Option<&str>,
    json_output: bool,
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
    if json_output {
        println!("{}", serde_json::json!({"type": "ready", "id": id}));
    } else {
        println!("Listening as {id}...");
    }

    // Orphan guard: if the parent process dies, this listener would otherwise
    // keep its WebSocket open forever and the relay would report a dead agent
    // as online. Track the parent PID and exit as soon as it is gone.
    let parent_pid = unsafe { libc::getppid() };

    // Liveness heartbeat: a long-running `listen` never posts /status on its
    // own (only interactive sessions publish thinking/idle), so the relay's
    // `responsive` flag stayed false forever for every headless bridge and
    // `discover` could not tell a live listener from a stale socket. While in
    // persistent-listen mode (no idle timeout, i.e. NOT a short `inbox` poll),
    // prove liveness with an `idle` status post every tick. The relay's
    // responsive window is 90s; 60s keeps it fresh with margin. Best-effort:
    // a failed post is ignored, the socket read below is the real health gate.
    let mut status_tick = if idle_timeout.is_none() {
        Some(tokio::time::interval(std::time::Duration::from_secs(60)))
    } else {
        None
    };

    // Idle timeout is measured from the last *real* message, not the last
    // socket frame. The relay pings every 30s and we answer with Pong; if the
    // timer reset on every frame, a short `inbox --idle-ms` poll would never
    // exit because pings keep arriving. Track the last message timestamp and
    // sleep until the deadline instead of re-arming a per-frame timeout.
    let mut last_message_at = std::time::Instant::now();

    loop {
        // Parent died (reparented to init, or kill(pid, 0) fails): shut down
        // instead of lingering as an orphan that fakes an online status.
        let current_ppid = unsafe { libc::getppid() };
        if current_ppid != parent_pid || unsafe { libc::kill(parent_pid, 0) } != 0 {
            eprintln!("parent process {parent_pid} is gone; exiting listener");
            break;
        }
        let frame = if let Some(duration) = idle_timeout {
            // Sleep until the idle deadline, but wake early if a frame arrives
            // so we can still answer pings. Only a real message resets the
            // deadline; pings/other frames do not.
            let deadline = last_message_at + duration;
            tokio::select! {
                _ = tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)) => break,
                frame = socket.next() => frame,
            }
        } else if let Some(tick) = status_tick.as_mut() {
            tokio::select! {
                _ = tick.tick() => {
                    post_listener_idle_status(relay, id).await;
                    continue;
                }
                frame = socket.next() => frame,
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
        if json_output {
            println!("{}", serde_json::to_string(&message)?);
        } else {
            display(&message);
        }
        last_message_at = std::time::Instant::now();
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
        // Transport ACK ONLY. This frame proves the runtime received and
        // decrypted the message so the relay can move it out of `pending` into
        // the durable archive; it is NOT a semantic reply and must never be
        // mistaken for one.
        //
        // A previous version auto-emitted a `reply` carrying "ACK <id>" here.
        // That was a FAKE semantic success: it answered on the peer's behalf
        // before any model/agent ever saw the message, short-circuiting the
        // real request/response lifecycle and racing the genuine turn reply.
        // The real semantic response is now the responsibility of the SVELKA
        // runtime turn (svelka-work: run-turn.ts drains the message into a turn
        // and, at the turn boundary, sends the model's actual answer back via
        // `wire send --msg-type reply`). Wire's job at this layer is durable
        // transport + transport-ack only.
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

/// Encrypt+sign+POST one application message to a peer. Retained as the shared
/// helper for sending a semantic message from Rust; the former in-loop caller
/// (the fake auto-ACK reply) was removed because semantic replies now come from
/// the real SVELKA turn, not from the transport listener.
#[allow(dead_code)]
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
    // The tag carries the message id as `#<id>` after the sender so the SVELKA
    // stdout bridge can lift it into WireMessage.id and thread a correlated
    // reply (`reply_to = <id>`). The `#<id>` suffix is backward compatible: the
    // TS parser splits the sender token on the first space and treats a leading
    // `#` token as the id, and older parsers that ignore it still read the
    // sender and payload unchanged.
    match msg {
        AgentMessage::Ask { id, from, payload, .. } => {
            println!("{} [ASK {} #{}] {}", "●".green(), from.dimmed(), id.dimmed(), payload)
        }
        AgentMessage::Delegate { id, from, task, .. } => {
            println!("{} [DELEGATE {} #{}] {}", "●".yellow(), from.dimmed(), id.dimmed(), task)
        }
        AgentMessage::Share {
            id,
            from,
            share_type,
            content,
            ..
        } => println!(
            "{} [SHARE:{share_type:?} {} #{}] {}",
            "●".blue(),
            from.dimmed(),
            id.dimmed(),
            content
        ),
        AgentMessage::Reply { id, from, payload, reply_to, status, .. } => {
            // Carry both this reply's own id (`#<id>`) and, when present, the
            // correlation target (`re:<reply_to>`) so a concurrent asker can
            // match this reply to the exact request it answers.
            let correlation = if reply_to.is_empty() { String::new() } else { format!(" re:{reply_to}") };
            let state = status.as_ref().map(|s| format!(" status:{s}")).unwrap_or_default();
            println!("{} [REPLY {} #{}{}{}] {}", "●".cyan(), from.dimmed(), id.dimmed(), correlation, state, payload);
        }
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


#[cfg(test)]
mod cli_contract_tests {
    use super::{Cli, Commands};
    use clap::Parser;

    #[test]
    fn listen_json_flag_is_part_of_the_cli_contract() {
        let cli = Cli::try_parse_from(["wire", "listen", "--id", "deadbeef", "--json"]).unwrap();
        match cli.command {
            Commands::Listen { json, .. } => assert!(json),
            _ => panic!("expected listen command"),
        }
    }

    #[test]
    fn send_json_and_reply_status_are_part_of_the_cli_contract() {
        let cli = Cli::try_parse_from([
            "wire", "send", "--from", "aaaa", "--to", "bbbb", "--message", "done",
            "--msg-type", "reply", "--reply-to", "req-1", "--reply-status", "completed", "--json",
        ]).unwrap();
        match cli.command {
            Commands::Send { json, reply_status, .. } => {
                assert!(json);
                assert_eq!(reply_status.as_deref(), Some("completed"));
            }
            _ => panic!("expected send command"),
        }
    }

    #[test]
    fn invalid_reply_status_is_rejected() {
        let parsed = Cli::try_parse_from([
            "wire", "send", "--from", "aaaa", "--to", "bbbb", "--message", "done",
            "--reply-status", "maybe",
        ]);
        assert!(parsed.is_err());
    }
}
