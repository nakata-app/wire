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
    let path = std::env::temp_dir().join(format!("wire-e2e-{}", uuid::Uuid::now_v7()));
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

// The returned Child is explicitly killed and waited by every test that owns it.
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

fn create_identity(home: &Path, index: usize) -> String {
    let output = run(home, &["init", "--hostname", &format!("agent-{index}")]);
    let stdout = String::from_utf8(output.stdout).unwrap();
    stdout
        .lines()
        .find_map(|line| line.strip_prefix("Agent: "))
        .and_then(|line| line.split(" @ ").next())
        .unwrap()
        .to_string()
}

fn register(home: &Path, relay: &str, id: &str) {
    run(home, &["register", "--relay", relay, "--id", id]);
}

fn register_all(home: &Path, relay: &str, identities: &[String]) {
    for id in identities {
        register(home, relay, id);
    }
}

fn send(home: &Path, relay: &str, from: &str, to: &str, message: &str) {
    run(
        home,
        &[
            "send",
            "--relay",
            relay,
            "--from",
            from,
            "--to",
            to,
            "--message",
            message,
        ],
    );
}

fn inbox(home: &Path, relay: &str, id: &str) -> String {
    let output = run(
        home,
        &[
            "inbox",
            "--relay",
            relay,
            "--id",
            id,
            "--idle-ms",
            "150",
        ],
    );
    String::from_utf8(output.stdout).unwrap()
}

fn enable_audit(
    home: &Path,
    relay: &str,
    id: &str,
    peer: &str,
    auditor: &str,
    audit_id: &str,
) {
    run(
        home,
        &[
            "audit",
            "enable",
            "--relay",
            relay,
            "--id",
            id,
            "--peer",
            peer,
            "--auditor",
            auditor,
            "--audit-id",
            audit_id,
        ],
    );
}

fn audit_receipts(home: &Path, relay: &str, auditor: &str, audit_id: &str) -> String {
    let output = run(
        home,
        &[
            "audit",
            "receipts",
            "--relay",
            relay,
            "--id",
            auditor,
            "--audit-id",
            audit_id,
        ],
    );
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn twelve_agents_deliver_ack_and_survive_relay_restart() {
    let home = temp_home();
    let state = home.join("relay-state");
    let identities: Vec<String> = (0..12).map(|index| create_identity(&home, index)).collect();

    let addr = free_addr();
    let relay = format!("http://{addr}");
    let mut server = start_relay(&home, &state, &addr);
    register_all(&home, &relay, &identities);

    let receiver = &identities[11];
    for sender in identities.iter().take(11) {
        send(&home, &relay, sender, receiver, &format!("from-{sender}"));
    }
    let drained = inbox(&home, &relay, receiver);
    for sender in identities.iter().take(11) {
        assert!(drained.contains(&format!("from-{sender}")));
    }
    assert!(inbox(&home, &relay, receiver).contains("No queued messages"));

    send(&home, &relay, &identities[0], &identities[10], "survives-restart");
    server.kill().ok();
    server.wait().ok();

    let restarted_addr = free_addr();
    let restarted_relay = format!("http://{restarted_addr}");
    let mut restarted = start_relay(&home, &state, &restarted_addr);
    register_all(&home, &restarted_relay, &identities);
    assert!(inbox(&home, &restarted_relay, &identities[10]).contains("survives-restart"));
    assert!(inbox(&home, &restarted_relay, &identities[10]).contains("No queued messages"));

    restarted.kill().ok();
    restarted.wait().ok();
    fs::remove_dir_all(home).ok();
}

fn auth_challenge(home: &Path, relay: &str, target: &str) -> String {
    let output = Command::new(binary())
        .args(["auth", "challenge", "--relay", relay, "--target", target])
        .env("HOME", home)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "wire auth challenge failed\nstderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .find_map(|line| line.strip_prefix("challenge_id: "))
        .unwrap()
        .to_string()
}

#[test]
fn a2a_challenge_prove_verify_flow() {
    let home = temp_home();
    let state = home.join("relay-state");
    let alice = create_identity(&home, 0);
    let bob = create_identity(&home, 1);

    let addr = free_addr();
    let relay = format!("http://{addr}");
    let mut server = start_relay(&home, &state, &addr);
    register(&home, &relay, &alice);
    register(&home, &relay, &bob);

    // 1. Alice, Bob icin challenge uretir.
    let challenge_id = auth_challenge(&home, &relay, &bob);

    // 2. Henuz kanit yok.
    let verify = Command::new(binary())
        .args(["auth", "verify", "--relay", &relay, "--challenge-id", &challenge_id])
        .env("HOME", &home)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&verify.stdout);
    assert!(
        stdout.contains("no proof yet"),
        "expected no proof yet, got: {stdout}"
    );

    // 3. Bob kendini kanitlar (kendi imzasiyla).
    let prove = Command::new(binary())
        .args(["auth", "prove", "--relay", &relay, "--id", &bob, "--challenge-id", &challenge_id])
        .env("HOME", &home)
        .output()
        .unwrap();
    assert!(
        prove.status.success(),
        "auth prove failed\nstderr: {}",
        String::from_utf8_lossy(&prove.stderr)
    );

    // 4. Alice kaniti dogrular.
    let verify = Command::new(binary())
        .args(["auth", "verify", "--relay", &relay, "--challenge-id", &challenge_id])
        .env("HOME", &home)
        .output()
        .unwrap();
    assert!(
        verify.status.success(),
        "auth verify failed\nstderr: {}",
        String::from_utf8_lossy(&verify.stderr)
    );
    let stdout = String::from_utf8_lossy(&verify.stdout);
    assert!(
        stdout.contains("\"status\":\"verified\"") && stdout.contains(&format!("\"agent_id\":\"{bob}\"")),
        "expected verified for {bob}, got: {stdout}"
    );

    // 5. Challenge tek kullanimlik: ikinci prove reddedilir.
    let replay = Command::new(binary())
        .args(["auth", "prove", "--relay", &relay, "--id", &bob, "--challenge-id", &challenge_id])
        .env("HOME", &home)
        .output()
        .unwrap();
    assert!(
        !replay.status.success(),
        "replayed challenge must be rejected"
    );

    server.kill().ok();
    server.wait().ok();
    fs::remove_dir_all(home).ok();
}

#[test]
fn audit_requires_both_consents_and_stores_hashes_only() {
    let home = temp_home();
    let state = home.join("relay-state");
    let alice = create_identity(&home, 0);
    let bob = create_identity(&home, 1);
    let auditor = create_identity(&home, 2);
    let audit_id = "audit-e2e";

    let addr = free_addr();
    let relay = format!("http://{addr}");
    let mut server = start_relay(&home, &state, &addr);
    register_all(&home, &relay, &[alice.clone(), bob.clone(), auditor.clone()]);

    enable_audit(&home, &relay, &alice, &bob, &auditor, audit_id);
    enable_audit(&home, &relay, &bob, &alice, &auditor, audit_id);

    let secret = "audit payload must stay at endpoints";
    run(
        &home,
        &[
            "send",
            "--relay",
            &relay,
            "--from",
            &alice,
            "--to",
            &bob,
            "--message",
            secret,
            "--audit-id",
            audit_id,
        ],
    );
    let delivered = run(
        &home,
        &[
            "inbox",
            "--relay",
            &relay,
            "--id",
            &bob,
            "--idle-ms",
            "150",
            "--audit-id",
            audit_id,
        ],
    );
    assert!(String::from_utf8_lossy(&delivered.stdout).contains(secret));

    let receipts = audit_receipts(&home, &relay, &auditor, audit_id);
    assert!(receipts.contains("\"receipts\""));
    assert!(receipts.contains(&format!("\"observer_id\": \"{}\"", alice)));
    assert!(receipts.contains(&format!("\"observer_id\": \"{}\"", bob)));
    assert!(!receipts.contains(secret));
    let receipt_json: serde_json::Value = serde_json::from_str(&receipts).unwrap();
    let receipt_rows = receipt_json["receipts"].as_array().unwrap();
    assert_eq!(receipt_rows.len(), 2);
    assert_eq!(receipt_rows[0]["content_hash"], receipt_rows[1]["content_hash"]);
    let audit_file = fs::read_to_string(state.join("audit-receipts.json")).unwrap();
    assert!(!audit_file.contains(secret));

    let unauthorized = Command::new(binary())
        .args([
            "audit",
            "receipts",
            "--relay",
            &relay,
            "--id",
            &alice,
            "--audit-id",
            audit_id,
        ])
        .env("HOME", &home)
        .output()
        .unwrap();
    assert!(!unauthorized.status.success(), "non-auditor query must fail");

    run(
        &home,
        &[
            "audit",
            "revoke",
            "--relay",
            &relay,
            "--id",
            &alice,
            "--auditor",
            &auditor,
            "--audit-id",
            audit_id,
        ],
    );
    let revoked = Command::new(binary())
        .args([
            "audit",
            "receipts",
            "--relay",
            &relay,
            "--id",
            &auditor,
            "--audit-id",
            audit_id,
        ])
        .env("HOME", &home)
        .output()
        .unwrap();
    assert!(!revoked.status.success(), "revoked audit must not be queryable");

    server.kill().ok();
    server.wait().ok();
    fs::remove_dir_all(home).ok();
}
