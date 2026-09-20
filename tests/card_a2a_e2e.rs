use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};
use std::fs;
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_wire")
}

fn temp_home() -> PathBuf {
    let path = std::env::temp_dir().join(format!("wire-card-e2e-{}", uuid::Uuid::now_v7()));
    fs::create_dir_all(&path).unwrap();
    path
}

fn free_addr() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().to_string()
}

fn run(home: &Path, args: &[&str]) -> Output {
    let output = Command::new(binary())
        .args(args)
        .env("HOME", home)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "wire {:?} failed\nstdout: {}\nstderr: {}",
        args,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

// The returned Child is explicitly killed and waited by the test that owns it.
#[allow(clippy::zombie_processes)]
fn start_relay(home: &Path, state: &Path, addr: &str) -> Child {
    let child = Command::new(binary())
        .args([
            "relay",
            "--bind",
            addr,
            "--state-dir",
            state.to_str().unwrap(),
        ])
        .env("HOME", home)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if TcpStream::connect(addr).is_ok() {
            return child;
        }
        sleep(Duration::from_millis(25));
    }
    panic!("relay did not listen on {addr}");
}

fn create_identity(home: &Path) -> String {
    let output = run(home, &["init", "--hostname", "card-agent"]);
    let stdout = String::from_utf8(output.stdout).unwrap();
    stdout
        .lines()
        .find_map(|line| line.strip_prefix("Agent: "))
        .and_then(|line| line.split(" @ ").next())
        .unwrap()
        .to_string()
}

fn load_signing_key(home: &Path, id: &str) -> SigningKey {
    let key_path = home.join(format!(".svelka/identities/{id}.key"));
    let encoded = fs::read_to_string(&key_path).unwrap();
    let bytes = hex_decode(encoded.trim());
    let secret: [u8; 32] = bytes.try_into().unwrap();
    SigningKey::from_bytes(&secret)
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn hex_decode(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// Relay'in card_signature_bytes ile birebir ayni kanonik digest:
/// eksik alanlar yok, anahtarlar alfabetik (serde_json BTreeMap).
fn body_digest(card_body: &serde_json::Value) -> String {
    let canonical = serde_json::to_string(card_body).unwrap();
    hex_encode(&Sha256::digest(canonical.as_bytes()))
}

/// `card` (sig YOK, timestamp/id MEVCUT) uzerinden imzayi uretir. Bu, relay'in
/// card_signature_bytes kuralinin birebir kopyasidir.
fn sign_card(id: &str, sk: &SigningKey, card: &serde_json::Value) -> String {
    let timestamp = card.get("timestamp").and_then(serde_json::Value::as_str).unwrap();
    let digest = body_digest(card);
    let version = card.get("version").and_then(serde_json::Value::as_str).unwrap_or("");
    let canonical = format!("card:{id}:{version}:{digest}:{timestamp}");
    hex_encode(&sk.sign(canonical.as_bytes()).to_bytes())
}

async fn post_card(relay: &str, body: &serde_json::Value) -> reqwest::StatusCode {
    reqwest::Client::new()
        .post(format!("{relay}/card"))
        .json(body)
        .send()
        .await
        .unwrap()
        .status()
}

/// Imzali, gecerli bir card body uretir (id, timestamp, sig dahil).
fn signed_card(id: &str, sk: &SigningKey, mut card: serde_json::Value) -> serde_json::Value {
    card["id"] = serde_json::json!(id);
    card["timestamp"] = serde_json::json!(chrono::Utc::now().to_rfc3339());
    let sig = sign_card(id, sk, &card);
    card["sig"] = serde_json::json!(sig);
    card
}

#[tokio::test]
async fn card_publish_filter_and_get_flow() {
    let home = temp_home();
    let state = home.join("relay-state");
    let id = create_identity(&home);

    let addr = free_addr();
    let relay = format!("http://{addr}");
    let mut server = start_relay(&home, &state, &addr);
    let original = run(&home, &["register", "--relay", &relay, "--id", &id]);

    // register basarili olmali (genel e2e iskeleti).
    assert!(original.status.success());

    let sk = load_signing_key(&home, &id);

    // --- P0: POST /card gecerli imza -> card store edilir.
    let card = serde_json::json!({
        "name": "Card Agent",
        "description": "publishes an A2A card",
        "url": "https://example.invalid/card-agent",
        "version": "1.0.0",
        "capabilities": {"streaming": false, "pushNotifications": true},
        "skills": [{"name": "coding"}, {"name": "research"}],
    });
    let signed = signed_card(&id, &sk, card);
    assert_eq!(post_card(&relay, &signed).await, reqwest::StatusCode::OK);

    // --- P0: /agents?skill=coding filtresi agent'i gostermeli.
    let matched: Vec<serde_json::Value> =
        reqwest::get(format!("{relay}/agents?skill=coding")).await.unwrap().json().await.unwrap();
    assert_eq!(matched.len(), 1, "skill=coding should match exactly one agent");
    assert_eq!(matched[0]["id"].as_str(), Some(id.as_str()));
    assert_eq!(matched[0]["name"].as_str(), Some("Card Agent"));
    assert_eq!(matched[0]["version"].as_str(), Some("1.0.0"));

    // --- P0: eslesmeyen skill filtresi bos sonuc donmeli.
    let none: Vec<serde_json::Value> =
        reqwest::get(format!("{relay}/agents?skill=no-such-skill")).await.unwrap().json().await.unwrap();
    assert!(none.is_empty(), "no agent should match skill=no-such-skill");

    // --- P0: capability filter.
    let caps: Vec<serde_json::Value> = reqwest::get(format!("{relay}/agents?capability=pushNotifications"))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(caps.len(), 1);
    let no_caps: Vec<serde_json::Value> = reqwest::get(format!("{relay}/agents?capability=video"))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(no_caps.is_empty());

    // --- P0: GET /agents/{id}/card -> A2A-sekilli card + temel alanlar.
    let card_response = reqwest::get(format!("{relay}/agents/{id}/card"))
        .await
        .unwrap()
        .json::<serde_json::Value>()
        .await
        .unwrap();
    assert_eq!(card_response["id"].as_str(), Some(id.as_str()));
    assert_eq!(card_response["name"].as_str(), Some("Card Agent"));
    assert_eq!(card_response["hostname"].as_str(), Some("card-agent"));
    assert!(card_response.get("status").is_some());
    assert!(card_response.get("capabilities").is_some());
    assert_eq!(card_response["skills"].as_array().map(Vec::len), Some(2));

    // --- P0: bilinmeyen agent icin 404.
    let missing = reqwest::get(format!("{relay}/agents/deadbeef00/card")).await.unwrap();
    assert_eq!(missing.status(), reqwest::StatusCode::NOT_FOUND);

    // --- P0/P1: imzasi bozuk (imzadan SONRA metadata degistirilmis) card -> 401.
    let tampered_body = serde_json::json!({
        "name": "Card Agent",
        "description": "publishes an A2A card",
        "url": "https://example.invalid/card-agent",
        "version": "1.0.0",
        "capabilities": {"streaming": false, "pushNotifications": true},
        "skills": [{"name": "coding"}, {"name": "research"}],
    });
    let mut tampered = signed_card(&id, &sk, tampered_body);
    // Imzadan sonra alan degistir: relay digest'i yeniden urettiginde uyusmaz.
    tampered["name"] = serde_json::json!("Card Agent EVIL");
    tampered["version"] = serde_json::json!("9.9.9");
    assert_eq!(post_card(&relay, &tampered).await, reqwest::StatusCode::UNAUTHORIZED);

    // --- P0: bilinmeyen/register olmamis agent imzasi -> 401.
    let foreign = signed_card("deadbeef00", &sk, serde_json::json!({"name": "Ghost"}));
    assert_eq!(post_card(&relay, &foreign).await, reqwest::StatusCode::UNAUTHORIZED);

    server.kill().ok();
    server.wait().ok();
    fs::remove_dir_all(home).ok();
}