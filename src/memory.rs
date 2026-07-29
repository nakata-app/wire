use serde_json::json;
use std::io::Write;
use std::process::{Command, Stdio};
use std::time::Duration;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum MemoryError {
    #[error("mnemonics CLI not found; set SVELKA_MNEMONICS_BIN or install `mnemonics`/`mnem`")]
    NotFound,
    #[error("failed to start mnemonics: {0}")]
    Io(#[from] std::io::Error),
    #[error("mnemonics ingest failed: {0}")]
    Failed(String),
}

fn executable() -> Result<String, MemoryError> {
    if let Ok(path) = std::env::var("SVELKA_MNEMONICS_BIN") {
        if !path.trim().is_empty() {
            return Ok(path);
        }
    }
    for candidate in ["mnemonics", "mnem"] {
        if Command::new(candidate)
            .arg("--help")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|status| status.success())
        {
            return Ok(candidate.to_string());
        }
    }
    Err(MemoryError::NotFound)
}

/// Ingest through stdin so memory content is not exposed in argv/process lists.
pub fn ingest_share(
    content: &str,
    sender: &str,
    class: &str,
    ontology_tag: Option<&str>,
) -> Result<(), MemoryError> {
    let metadata = json!({
        "tag": ontology_tag.unwrap_or(class),
        "class": class,
        "source":"wire",
        "sender":sender
    })
    .to_string();
    let mut child = Command::new(executable()?)
        .args([
            "ingest", "--file", "-", "--ns", "sessions", "--meta", &metadata,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    child
        .stdin
        .take()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::BrokenPipe, "stdin unavailable"))?
        .write_all(content.as_bytes())?;
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        if child.try_wait()?.is_some() {
            break;
        }
        if std::time::Instant::now() >= deadline {
            child.kill()?;
            child.wait()?;
            return Err(MemoryError::Failed("timed out after 10 seconds".into()));
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let output = child.wait_with_output()?;
    if output.status.success() {
        Ok(())
    } else {
        Err(MemoryError::Failed(
            String::from_utf8_lossy(&output.stderr).trim().to_string(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Mutex, OnceLock};

    fn env_lock() -> std::sync::MutexGuard<'static, ()> {
        static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| Mutex::new(())).lock().unwrap()
    }

    #[test]
    fn missing_explicit_binary_is_reported() {
        let _guard = env_lock();
        let previous = std::env::var_os("SVELKA_MNEMONICS_BIN");
        std::env::set_var("SVELKA_MNEMONICS_BIN", "/definitely/not/a/binary");
        let result = ingest_share("secret body", "aabbccdd", "fact", None);
        if let Some(value) = previous {
            std::env::set_var("SVELKA_MNEMONICS_BIN", value);
        } else {
            std::env::remove_var("SVELKA_MNEMONICS_BIN");
        }
        assert!(matches!(result, Err(MemoryError::Io(_))));
    }

    #[test]
    #[cfg(unix)]
    fn adapter_passes_content_over_stdin() {
        let _guard = env_lock();
        let output = std::env::temp_dir().join(format!("svelka-memory-{}", uuid::Uuid::now_v7()));
        let fixture =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fake-mnemonics.sh");
        let previous_bin = std::env::var_os("SVELKA_MNEMONICS_BIN");
        let previous_output = std::env::var_os("SVELKA_MEMORY_TEST_OUTPUT");
        std::env::set_var("SVELKA_MNEMONICS_BIN", &fixture);
        std::env::set_var("SVELKA_MEMORY_TEST_OUTPUT", &output);

        ingest_share(
            "private memory body",
            "aabbccdd",
            "decision",
            Some("architecture"),
        )
        .unwrap();
        assert_eq!(
            std::fs::read_to_string(&output).unwrap(),
            "private memory body"
        );

        if let Some(value) = previous_bin {
            std::env::set_var("SVELKA_MNEMONICS_BIN", value);
        } else {
            std::env::remove_var("SVELKA_MNEMONICS_BIN");
        }
        if let Some(value) = previous_output {
            std::env::set_var("SVELKA_MEMORY_TEST_OUTPUT", value);
        } else {
            std::env::remove_var("SVELKA_MEMORY_TEST_OUTPUT");
        }
        std::fs::remove_file(output).ok();
    }
}
