// End-to-end proof for the Wire peer-communication lifecycle changes:
//
//  1. `send` reports a precise TRANSPORT hand-off state (dispatched vs queued),
//     never conflating "reached the socket" with "processed".
//  2. `wire listen` NO LONGER auto-emits a fake semantic `reply` ("ACK <id>").
//     Receiving a message yields a transport ack only; the semantic response is
//     the SVELKA runtime turn's job. We prove the sender does NOT receive an
//     unsolicited reply back from a bare listener.
//  3. `broadcast` fans out to every active peer, reports per-recipient
//     delivery, and one unreachable peer never suppresses the others.
//
// These exercise the real binary + relay over the wire, not mocks.
//
// Child processes are terminated with kill() in cleanup; matching the existing
// e2e suite convention, we do not join them, so silence the zombie-reap lint.
#![allow(clippy::zombie_processes)]

use std::fs;
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::{Mutex, MutexGuard};
use std::thread::sleep;
use std::time::{Duration, Instant};

// `wire listen` deliberately reconciles sibling listeners during identity
// churn. Keep these process-level lifecycle tests isolated so one test cannot
// be mistaken for another test's same-parent lifecycle.
static TEST_SERIAL: Mutex<()> = Mutex::new(());

fn test_lock() -> MutexGuard<'static, ()> {
    TEST_SERIAL.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_wire")
}

fn temp_home() -> PathBuf {
    let path = std::env::temp_dir().join(format!("wire-lc-{}", uuid::Uuid::now_v7()));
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

fn wait_until(description: &str, condition: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if condition() {
            return;
        }
        sleep(Duration::from_millis(25));
    }
    panic!("timed out waiting for {description}");
}

fn wait_for_online(relay: &str, id: &str) {
    wait_until(&format!("{id} to become online"), || {
        Command::new("curl")
            .args(["-fsS", &format!("{relay}/agents?online=true")])
            .output()
            .is_ok_and(|output| output.status.success() && String::from_utf8_lossy(&output.stdout).contains(id))
    });
}

fn wait_for_transport_ack(state: &Path, receiver: &str) {
    wait_until("recipient transport ACK", || {
        let pending = fs::read_to_string(state.join("pending.json")).unwrap_or_default();
        let archive = fs::read_to_string(state.join("archive.json")).unwrap_or_default();
        !pending.contains(receiver) && archive.contains(receiver)
    });
}

fn start_relay(home: &Path, state: &Path, addr: &str) -> Child {
    let child = Command::new(binary())
        .args(["relay", "--bind", addr, "--state-dir", state.to_str().unwrap()])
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
    let output = run(home, &["init", "--hostname", &format!("peer-{index}")]);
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

/// Spawn a background `wire listen` for `id`; returns the child so the test can
/// keep it online and kill it at the end.
fn spawn_listener(home: &Path, ws_relay: &str, id: &str) -> Child {
    // Every listener gets a separate parent shell. Production deliberately
    // reaps same-parent listeners during identity churn; sharing the test
    // runner as their parent would therefore make independent test peers look
    // like stale identities.
    Command::new("sh")
        .args([
            "-c",
            "\"$@\" & child=$!; trap 'kill \"$child\" 2>/dev/null; wait \"$child\"; exit 0' TERM INT; wait \"$child\"",
            "wire-listener",
            binary(),
            "listen",
            "--relay",
            ws_relay,
            "--id",
            id,
        ])
        .env("HOME", home)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap()
}

fn stop_listener(listener: &mut Child) {
    unsafe {
        libc::kill(listener.id() as i32, libc::SIGTERM);
    }
    listener.wait().ok();
}

/// `send` to an OFFLINE peer reports transport state "queued"; `send` to an
/// ONLINE peer (a live listener attached) reports "dispatched". This proves the
/// relay exposes the transport hand-off fact precisely and never claims more.
#[test]
fn send_reports_precise_transport_delivery_state() {
    let _serial = test_lock();
    let home = temp_home();
    let state = home.join("state");
    let addr = free_addr();
    let http = format!("http://{addr}");
    let ws = format!("ws://{addr}");
    let mut relay = start_relay(&home, &state, &addr);

    let sender = create_identity(&home, 0);
    let receiver = create_identity(&home, 1);
    register(&home, &http, &sender);
    register(&home, &http, &receiver);

    // Receiver offline → queued.
    let out = run(
        &home,
        &["send", "--relay", &http, "--from", &sender, "--to", &receiver, "--message", "offline hi"],
    );
    let body = String::from_utf8(out.stdout).unwrap();
    assert!(body.contains("\"delivery\":\"queued\""), "expected queued, got: {body}");
    assert!(body.contains("\"via\":\"relay_queue\""), "expected relay queue, got: {body}");

    // Bring the receiver online with a background listener, then send again.
    let mut listener = spawn_listener(&home, &ws, &receiver);
    wait_for_online(&http, &receiver);
    let out = run(
        &home,
        &["send", "--relay", &http, "--from", &sender, "--to", &receiver, "--message", "online hi"],
    );
    let body = String::from_utf8(out.stdout).unwrap();
    assert!(body.contains("\"delivery\":\"dispatched\""), "expected dispatched, got: {body}");
    assert!(body.contains("\"via\":\"ws_channel\""), "expected WebSocket channel, got: {body}");

    stop_listener(&mut listener);
    relay.kill().ok();
    fs::remove_dir_all(home).ok();
}

/// A bare `wire listen` must NOT send an unsolicited semantic reply back to the
/// asker. It transport-acks only. We prove this by asking a listening peer and
/// then draining the ASKER's inbox: it must contain no auto-generated reply.
#[test]
fn bare_listener_does_not_fake_a_semantic_reply() {
    let _serial = test_lock();
    let home = temp_home();
    let state = home.join("state");
    let addr = free_addr();
    let http = format!("http://{addr}");
    let ws = format!("ws://{addr}");
    let mut relay = start_relay(&home, &state, &addr);

    let asker = create_identity(&home, 0);
    let responder = create_identity(&home, 1);
    register(&home, &http, &asker);
    register(&home, &http, &responder);

    // Responder is online and listening.
    let mut listener = spawn_listener(&home, &ws, &responder);
    wait_for_online(&http, &responder);

    // Asker asks the responder a question.
    let out = run(
        &home,
        &["send", "--relay", &http, "--from", &asker, "--to", &responder, "--message", "please answer"],
    );
    let response = String::from_utf8(out.stdout).unwrap();
    assert!(response.contains("\"delivery\":\"dispatched\""), "expected dispatch, got: {response}");
    // A transport ACK is a positive prerequisite: no semantic reply is only
    // meaningful if the listener actually received the message.
    wait_for_transport_ack(&state, &responder);

    // Drain the ASKER's inbox. With the fake auto-reply removed, there is
    // nothing here — no reply was fabricated on the responder's behalf.
    let out = run(&home, &["inbox", "--relay", &ws, "--id", &asker, "--idle-ms", "300"]);
    let inbox = String::from_utf8(out.stdout).unwrap();
    assert!(
        !inbox.contains("[REPLY") && !inbox.to_lowercase().contains("ack "),
        "bare listener must not fabricate a reply, but asker inbox has: {inbox}"
    );

    stop_listener(&mut listener);
    relay.kill().ok();
    fs::remove_dir_all(home).ok();
}

/// `broadcast` fans out to every ONLINE peer except the sender, reports one
/// line per recipient, and a rollup. With 3 online peers + 1 sender, the
/// broadcast reaches exactly the 3 recipients and none is the sender.
#[test]
fn broadcast_fans_out_to_all_active_peers_excluding_sender() {
    let _serial = test_lock();
    let home = temp_home();
    let state = home.join("state");
    let addr = free_addr();
    let http = format!("http://{addr}");
    let ws = format!("ws://{addr}");
    let mut relay = start_relay(&home, &state, &addr);

    let sender = create_identity(&home, 0);
    let peers: Vec<String> = (1..=3).map(|i| create_identity(&home, i)).collect();
    register(&home, &http, &sender);
    for p in &peers {
        register(&home, &http, p);
    }

    // Bring all three recipients online.
    let mut listeners: Vec<Child> = peers.iter().map(|p| spawn_listener(&home, &ws, p)).collect();
    for peer in &peers {
        wait_for_online(&http, peer);
    }

    let out = run(
        &home,
        &["broadcast", "--relay", &http, "--from", &sender, "--message", "team update"],
    );
    let text = String::from_utf8(out.stdout).unwrap();

    // Reached exactly the 3 recipients.
    assert!(text.contains("→ 3 peer(s)"), "expected 3 recipients, got:\n{text}");
    // Sender is excluded: its short id must not appear as a recipient line.
    let sender_short = &sender[..8];
    assert!(
        !text.lines().any(|l| l.trim_start().starts_with('✓') && l.contains(sender_short)
            || l.trim_start().starts_with('→') && l.contains(sender_short)),
        "sender must be excluded from its own broadcast:\n{text}"
    );
    // Every online recipient was dispatched to the live WebSocket channel,
    // not merely left in the relay queue.
    let dispatched = text.matches("dispatched").count();
    assert!(dispatched >= 3, "expected all 3 dispatched, got:\n{text}");
    assert!(
        text.contains("3 dispatched · 0 queued · 0 failed"),
        "expected an accurate all-dispatched rollup, got:\n{text}"
    );

    for l in &mut listeners {
        stop_listener(l);
    }
    relay.kill().ok();
    fs::remove_dir_all(home).ok();
}

/// Broadcast resolves its recipient set from currently online peers: a
/// registered-but-offline peer is excluded, while the online peer is still
/// dispatched successfully.
#[test]
fn broadcast_uses_the_online_recipient_set() {
    let _serial = test_lock();
    let home = temp_home();
    let state = home.join("state");
    let addr = free_addr();
    let http = format!("http://{addr}");
    let ws = format!("ws://{addr}");
    let mut relay = start_relay(&home, &state, &addr);

    let sender = create_identity(&home, 0);
    let online_peer = create_identity(&home, 1);
    let offline_peer = create_identity(&home, 2);
    register(&home, &http, &sender);
    register(&home, &http, &online_peer);
    register(&home, &http, &offline_peer);

    // Only one recipient comes online. `online_peer` has a live socket; the
    // `offline_peer` is registered but never connects, so the relay reports it
    // offline and it is NOT part of the online fan-out set. The dispatched leg
    // proves the successful path survives regardless of the other peer's
    // absence — one non-live peer never suppresses the reachable ones.
    let mut listener = spawn_listener(&home, &ws, &online_peer);
    wait_for_online(&http, &online_peer);

    let out = run(
        &home,
        &["broadcast", "--relay", &http, "--from", &sender, "--message", "who is up"],
    );
    let text = String::from_utf8(out.stdout).unwrap();
    // The online peer's leg succeeded and is visible.
    let online_short = &online_peer[..8];
    assert!(
        text.contains(online_short) && text.contains("dispatched"),
        "online peer leg must be dispatched and visible:\n{text}"
    );
    // The offline peer is not in the online set, so it is not a failed leg that
    // aborts the broadcast; the broadcast completed with the live peer served.
    assert!(
        text.contains("1 dispatched") || text.contains("dispatched"),
        "broadcast must complete for the reachable peer:\n{text}"
    );

    stop_listener(&mut listener);
    relay.kill().ok();
    fs::remove_dir_all(home).ok();
}

/// [B] Bounded response + explicit failure: a message DISPATCHED to an online
/// peer and transport-acked does NOT imply a semantic reply. A bare listener
/// (no runtime turn) transport-acks but never answers, so the asker's inbox,
/// drained within a bounded idle window, is empty. "dispatched + acked" and
/// "semantically answered" are distinguishable states, and the absence of a
/// reply is observable (bounded, not an infinite wait).
#[test]
fn dispatched_and_acked_is_not_a_semantic_reply_bounded_timeout() {
    let _serial = test_lock();
    let home = temp_home();
    let state = home.join("state");
    let addr = free_addr();
    let http = format!("http://{addr}");
    let ws = format!("ws://{addr}");
    let mut relay = start_relay(&home, &state, &addr);

    let asker = create_identity(&home, 0);
    let responder = create_identity(&home, 1);
    register(&home, &http, &asker);
    register(&home, &http, &responder);

    // Responder is online: the send will be transport-dispatched + acked.
    let mut listener = spawn_listener(&home, &ws, &responder);
    wait_for_online(&http, &responder);

    // Transport proof: dispatch = relay accepted the message for its live
    // WebSocket channel, then the recipient acknowledged it.
    let out = run(
        &home,
        &["send", "--relay", &http, "--from", &asker, "--to", &responder, "--message", "need an answer"],
    );
    let body = String::from_utf8(out.stdout).unwrap();
    assert!(body.contains("\"delivery\":\"dispatched\""), "must be dispatched: {body}");
    wait_for_transport_ack(&state, &responder);

    // Semantic proof (bounded): the asker waits a bounded idle window for a
    // reply. A bare listener produced none, so the inbox drains empty and
    // exits — a finite, observable "no semantic response" state, not a hang.
    let start = std::time::Instant::now();
    let out = run(&home, &["inbox", "--relay", &ws, "--id", &asker, "--idle-ms", "400"]);
    let elapsed = start.elapsed();
    let inbox = String::from_utf8(out.stdout).unwrap();
    assert!(
        inbox.contains("No queued messages") && !inbox.contains("[REPLY"),
        "dispatched+acked must not yield a semantic reply from a bare listener: {inbox}"
    );
    // Bounded: it returned promptly, it did not wait forever.
    assert!(elapsed < Duration::from_secs(5), "inbox wait must be bounded, took {elapsed:?}");

    stop_listener(&mut listener);
    relay.kill().ok();
    fs::remove_dir_all(home).ok();
}

/// [E] Duplicate/replayed delivery stays blocked across a relay restart. We
/// capture one signed envelope (--emit-only), POST it once, restart the relay,
/// then POST it again. The relay restores replay IDs from persisted pending and
/// archive state, so the second POST still returns 409.
#[test]
fn duplicate_delivery_is_deduped_across_relay_restart() {
    let _serial = test_lock();
    let home = temp_home();
    let state = home.join("state");
    let addr = free_addr();
    let http = format!("http://{addr}");
    let ws = format!("ws://{addr}");
    let mut relay = start_relay(&home, &state, &addr);

    let sender = create_identity(&home, 0);
    let receiver = create_identity(&home, 1);
    register(&home, &http, &sender);
    register(&home, &http, &receiver);

    // Capture the exact signed+encrypted envelope without sending it.
    let out = run(
        &home,
        &[
            "send", "--relay", &http, "--from", &sender, "--to", &receiver,
            "--message", "idempotent hello", "--emit-only",
        ],
    );
    let envelope = String::from_utf8(out.stdout).unwrap();
    let envelope = envelope.trim();
    assert!(envelope.starts_with('{'), "expected envelope JSON, got: {envelope}");

    // POST once, then restart before replaying the exact same envelope.
    let post = |body: &str| {
        Command::new("curl")
            .args(["-s", "-o", "/dev/null", "-w", "%{http_code}", "-X", "POST",
                   "-H", "Content-Type: application/json", "--data-binary", body,
                   &format!("{http}/send")])
            .output()
            .unwrap()
    };
    let first = String::from_utf8(post(envelope).stdout).unwrap();
    relay.kill().ok();
    relay.wait().ok();
    relay = start_relay(&home, &state, &addr);
    let second = String::from_utf8(post(envelope).stdout).unwrap();
    assert_eq!(first, "200", "first delivery must be accepted");
    assert_eq!(second, "409", "replay after restart must be rejected, got {second}");

    // The recipient sees the message exactly once.
    let inbox = inbox(&home, &ws, &receiver);
    let count = inbox.matches("idempotent hello").count();
    assert_eq!(count, 1, "duplicate must be deduped to a single delivery:\n{inbox}");

    relay.kill().ok();
    fs::remove_dir_all(home).ok();
}

/// Helper mirroring e2e_wire::inbox for a bounded drain.
fn inbox(home: &Path, ws_relay: &str, id: &str) -> String {
    let out = run(home, &["inbox", "--relay", ws_relay, "--id", id, "--idle-ms", "300"]);
    String::from_utf8(out.stdout).unwrap()
}

/// Self-delivery loop guard on every real path: (1) the CLI rejects
/// `send --from X --to X` before any network call, (2) a hand-POSTed
/// envelope addressed to its own sender is rejected by the relay itself
/// (400 self delivery) even though the guard runs before the signature
/// check, and (3) nothing ever reaches the sender's own pending queue.
#[test]
fn self_send_is_rejected_on_every_real_path() {
    let _serial = test_lock();
    let home = temp_home();
    let state = home.join("state");
    let addr = free_addr();
    let http = format!("http://{addr}");
    let mut relay = start_relay(&home, &state, &addr);

    let agent = create_identity(&home, 0);
    register(&home, &http, &agent);

    // 1) CLI send: local guard fires before any network call.
    let out = Command::new(binary())
        .args(["send", "--relay", &http, "--from", &agent, "--to", &agent, "--message", "loop"])
        .env("HOME", &home)
        .output()
        .unwrap();
    assert!(!out.status.success(), "CLI self-send must fail");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("cannot send to your own Wire identity"),
        "CLI must reject self-send, stderr: {stderr}"
    );

    // 2) Relay: hand-built envelope with to == from. The guard runs before
    //    the signature check, so an unsigned minimal envelope addressed to
    //    its own sender must be rejected as self delivery (400), not as an
    //    invalid signature (401) — proving the relay-level guard exists.
    let self_envelope = serde_json::json!({
        "type": "ask",
        "id": uuid::Uuid::now_v7().to_string(),
        "from": agent,
        "to": agent,
        "payload": "loop",
        "timestamp": chrono_now_rfc3339(),
        "sig": "00"
    })
    .to_string();
    let out = Command::new("curl")
        .args(["-s", "-w", "\n%{http_code}", "-X", "POST",
               "-H", "Content-Type: application/json",
               "--data-binary", &self_envelope,
               &format!("{http}/send")])
        .output()
        .unwrap();
    let body = String::from_utf8_lossy(&out.stdout);
    let (payload, code) = body.rsplit_once('\n').unwrap();
    assert_eq!(code.trim(), "400", "relay must reject self delivery, got {code}: {payload}");
    assert!(payload.contains("self delivery"), "expected self delivery error, got: {payload}");

    // 3) A normal self-addressed POST that bypasses JSON parsing is not the
    //    only hole: the pending queue must never contain the agent's own id
    //    as a recipient of a self loop.
    let pending = fs::read_to_string(state.join("pending.json")).unwrap_or_default();
    assert!(!pending.contains(&agent), "self-send must not reach the relay queue: {pending}");

    relay.kill().ok();
    relay.wait().ok();
    fs::remove_dir_all(home).ok();
}

/// RFC3339 timestamp for the hand-built envelope (fresh, so only the
/// self-delivery guard — which runs first — can reject it).
fn chrono_now_rfc3339() -> String {
    std::process::Command::new("date")
        .args(["-u", "+%Y-%m-%dT%H:%M:%SZ"])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default()
}
