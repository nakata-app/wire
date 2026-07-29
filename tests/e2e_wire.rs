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
