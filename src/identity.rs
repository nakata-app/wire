use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentIdentity {
    pub id: String,
    pub hostname: String,
    pub created_at: String,
    pub public_key: String,
    pub sealed_secret_path: String,
    #[serde(default)]
    pub noise_public_key: String,
    #[serde(default)]
    pub sealed_noise_secret_path: String,
}

#[derive(Debug, thiserror::Error)]
pub enum IdentityError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("Ed25519 error: {0}")]
    Ed25519(#[from] ed25519_dalek::SignatureError),
    #[error("Identity not found at {0}")]
    NotFound(PathBuf),
    #[error("Invalid key format")]
    InvalidKey,
    #[error("Invalid hostname")]
    InvalidHostname,
}

pub struct IdentityStore {
    dir: PathBuf,
    default_path: PathBuf,
    wire_root: Option<PathBuf>,
    bridge_ids_dir: Option<PathBuf>,
    scan_host_processes: bool,
}

impl IdentityStore {
    pub fn new() -> Result<Self, IdentityError> {
        let home = dirs::home_dir().ok_or_else(|| {
            IdentityError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "home dir not found",
            ))
        })?;
        let dir = home.join(".svelka").join("identities");

        fs::create_dir_all(&dir)?;
        let wire_root = home.join(".wire");
        Ok(Self {
            dir,
            default_path: wire_root.join("default"),
            wire_root: Some(wire_root),
            bridge_ids_dir: Some(home.join(".svelka/bridge-ids")),
            scan_host_processes: true,
        })
    }

    #[cfg(test)]
    pub fn with_dir(dir: PathBuf) -> Result<Self, IdentityError> {
        fs::create_dir_all(&dir)?;
        Ok(Self {
            default_path: dir.join("default"),
            dir,
            wire_root: None,
            bridge_ids_dir: None,
            scan_host_processes: false,
        })
    }

    /// Generate a new Ed25519 keypair and persist it.
    /// Returns the agent ID (first 8 chars of UUIDv7).
    pub fn create(&self, hostname: &str) -> Result<AgentIdentity, IdentityError> {
        self.create_inner(hostname, None)
    }

    /// Delete every key file whose id no local state still refers to.
    ///
    /// Identity minting used to leak one identity per bridge invocation, which
    /// grew the store to ~30k files and made `list`/handshake scans crawl.
    /// `referenced_ids` is the conservative keep-set: the default id, wire
    /// identities, bridge state files and live listeners.
    pub fn prune(&self, apply: bool) -> Result<(usize, usize), IdentityError> {
        let keep = self.referenced_ids();
        let mut stale = 0;
        let mut removed = 0;
        for entry in std::fs::read_dir(&self.dir)? {
            let path = entry?.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if name.starts_with('.') {
                continue;
            }
            let Some((stem, _)) = name.split_once('.') else {
                continue;
            };
            if keep.contains(stem) {
                continue;
            }
            stale += 1;
            if apply {
                std::fs::remove_file(&path)?;
                removed += 1;
            }
        }
        Ok((stale, removed))
    }

    pub fn referenced_ids(&self) -> std::collections::HashSet<String> {
        let mut keep = std::collections::HashSet::new();
        if let Ok(default) = std::fs::read_to_string(&self.default_path) {
            let id = default.trim();
            if !id.is_empty() {
                keep.insert(id.to_string());
            }
        }
        if let Ok(entries) = std::fs::read_dir(self.dir.join("names")) {
            for entry in entries.flatten() {
                if let Ok(body) = std::fs::read_to_string(entry.path()) {
                    let id = body.trim();
                    if Self::validate_id(id) {
                        keep.insert(id.to_string());
                    }
                }
            }
        }
        if let Some(entries) = self
            .wire_root
            .as_ref()
            .and_then(|root| std::fs::read_dir(root.join("identities")).ok())
        {
            for entry in entries.flatten() {
                let Ok(body) = std::fs::read_to_string(entry.path()) else {
                    continue;
                };
                let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&body) else {
                    continue;
                };
                if let Some(id) = parsed.get("id").and_then(|v| v.as_str()) {
                    keep.insert(id.to_string());
                }
            }
        }
        if let Some(entries) = self
            .bridge_ids_dir
            .as_ref()
            .and_then(|dir| std::fs::read_dir(dir).ok())
        {
            for entry in entries.flatten() {
                let Ok(body) = std::fs::read_to_string(entry.path()) else {
                    continue;
                };
                let id = body.trim();
                if !id.is_empty() {
                    keep.insert(id.to_string());
                }
            }
        }
        if let Some(entries) = self
            .wire_root
            .as_ref()
            .and_then(|root| std::fs::read_dir(root.join("live")).ok())
        {
            for entry in entries.flatten() {
                if let Some(stem) = entry.path().file_stem().and_then(|s| s.to_str()) {
                    keep.insert(stem.to_string());
                }
            }
        }
        if !self.scan_host_processes {
            return keep;
        }
        // A running listener may not have written a live marker yet (or is the
        // python bridge, which never does). Its keys are still in use.
        if let Ok(output) = std::process::Command::new("ps")
            .args(["-axo", "command"])
            .output()
        {
            for line in String::from_utf8_lossy(&output.stdout).lines() {
                if !line.contains("wire listen") {
                    continue;
                }
                let mut parts = line.split_whitespace();
                while let Some(part) = parts.next() {
                    if part == "--id" {
                        if let Some(id) = parts.next() {
                            if id.len() == 8 && id.chars().all(|c| c.is_ascii_hexdigit()) {
                                keep.insert(id.to_string());
                            }
                        }
                    }
                }
            }
        }
        keep
    }

    /// Mint fresh key material under an id that must keep existing.
    ///
    /// Used to repair an identity whose `.key`/`.json` went missing while its id
    /// is still referenced (bridge state files, live sockets, peer records).
    pub fn restore(&self, hostname: &str, id: &str) -> Result<AgentIdentity, IdentityError> {
        if !Self::validate_id(id) {
            return Err(IdentityError::InvalidKey);
        }
        for suffix in [".json", ".key", ".noise.key"] {
            let path = self.dir.join(format!("{}{}", id, suffix));
            if path.exists() {
                std::fs::remove_file(path)?;
            }
        }
        self.create_inner(hostname, Some(id))
    }

    fn create_inner(
        &self,
        hostname: &str,
        forced_id: Option<&str>,
    ) -> Result<AgentIdentity, IdentityError> {
        // Reuse the identity already bound to this hostname, exactly like the
        // python CLI's identities/names/<hostname> map. Minting a fresh id on
        // every `wire init` is what leaked tens of thousands of identities.
        if forced_id.is_none() {
            if let Some(existing) = self.id_for_hostname(hostname) {
                if self.dir.join(format!("{}.key", existing)).exists()
                    && self.dir.join(format!("{}.noise.key", existing)).exists()
                {
                    let (identity, _) = self.load(&existing)?;
                    return Ok(identity);
                }
            }
        }
        let mut csprng = OsRng;
        let signing_key = SigningKey::generate(&mut csprng);
        let verifying_key = signing_key.verifying_key();
        let (noise_private, noise_public) =
            crate::crypto::generate_dh_keypair().map_err(|_| IdentityError::InvalidKey)?;

        let mut id;
        let mut key_path;
        let mut identity_path;
        let mut attempt = 0;
        loop {
            attempt += 1;
            let id_full = Uuid::now_v7().to_string();
            id = if let Some(forced) = forced_id {
                forced.to_string()
            } else if attempt > 1 {
                // The first 8 hex chars of a UUIDv7 are the top 32 bits of a
                // millisecond timestamp, so every id minted inside the same
                // ~65s window shares them. A 1-byte retry suffix left only 256
                // slots per window; once those were taken the store wedged
                // with "could not generate unique ID". Draw the whole 8-hex
                // suffix at random instead: ~4.3 billion ids per window.
                format!("{:08x}", rand::random::<u32>())
            } else {
                id_full[..8].to_string()
            };
            key_path = self.dir.join(format!("{}.key", id));
            identity_path = self.dir.join(format!("{}.json", id));
            if !identity_path.exists() {
                break;
            }
            if attempt >= 100 {
                return Err(IdentityError::Io(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    "could not generate unique ID",
                )));
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }

        // Serialize secret key as hex with restricted permissions
        let secret_hex = hex::encode(&signing_key.to_bytes());
        use std::io::Write;
        let mut key_file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&key_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            key_file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        key_file.write_all(secret_hex.as_bytes())?;
        let noise_key_path = self.dir.join(format!("{}.noise.key", id));
        let mut noise_key_file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&noise_key_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            noise_key_file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        noise_key_file.write_all(hex::encode(&noise_private).as_bytes())?;

        let identity = AgentIdentity {
            id: id.clone(),
            hostname: hostname.to_string(),
            created_at: chrono::Utc::now().to_rfc3339(),
            public_key: hex::encode(verifying_key.as_bytes()),
            sealed_secret_path: key_path.to_string_lossy().to_string(),
            noise_public_key: hex::encode(&noise_public),
            sealed_noise_secret_path: noise_key_path.to_string_lossy().to_string(),
        };

        let json = serde_json::to_string_pretty(&identity)?;
        fs::write(&identity_path, &json)?;

        let names_dir = self.dir.join("names");
        fs::create_dir_all(&names_dir)?;
        fs::write(names_dir.join(hostname), format!("{id}\n"))?;

        if !self.default_path.exists() {
            if let Some(parent) = self.default_path.parent() {
                fs::create_dir_all(parent)?;
            }
            let _ = fs::write(&self.default_path, format!("{id}\n"));
        }

        Ok(identity)
    }

    fn id_for_hostname(&self, hostname: &str) -> Option<String> {
        let path = self.dir.join("names").join(hostname);
        let body = fs::read_to_string(path).ok()?;
        let id = body.trim();
        Self::validate_id(id).then(|| id.to_string())
    }

    /// Validate an agent ID (hex characters only, max 64 chars).
    pub fn validate_id(id: &str) -> bool {
        !id.is_empty() && id.len() <= 64 && id.chars().all(|c| c.is_ascii_hexdigit())
    }

    /// Load an existing identity by ID.
    pub fn load(&self, id: &str) -> Result<(AgentIdentity, SigningKey), IdentityError> {
        if !Self::validate_id(id) {
            return Err(IdentityError::InvalidKey);
        }
        let identity_path = self.dir.join(format!("{}.json", id));
        if !identity_path.exists() {
            return Err(IdentityError::NotFound(identity_path));
        }

        let json = fs::read_to_string(&identity_path)?;
        let identity: AgentIdentity = serde_json::from_str(&json)?;

        let key_path = self.dir.join(format!("{}.key", id));
        let secret_hex = fs::read_to_string(&key_path)?;
        let secret_bytes = hex::decode(secret_hex.trim()).map_err(|_| IdentityError::InvalidKey)?;
        let secret_arr: [u8; 32] = secret_bytes
            .as_slice()
            .try_into()
            .map_err(|_| IdentityError::InvalidKey)?;
        let signing_key = SigningKey::from_bytes(&secret_arr);

        Ok((identity, signing_key))
    }

    pub fn rename(&self, id: &str, hostname: &str) -> Result<AgentIdentity, IdentityError> {
        let hostname = hostname.trim();
        if hostname.is_empty() || hostname.len() > 253 || hostname.chars().any(|c| c.is_control()) {
            return Err(IdentityError::InvalidHostname);
        }
        let identity_path = self.dir.join(format!("{id}.json"));
        let (mut identity, _) = self.load(id)?;
        identity.hostname = hostname.to_string();
        let json = serde_json::to_string_pretty(&identity)?;
        let temporary = self.dir.join(format!("{id}.json.tmp-{}", Uuid::now_v7()));
        fs::write(&temporary, json)?;
        fs::rename(temporary, identity_path)?;
        Ok(identity)
    }

    /// List all local identities.
    pub fn list(&self) -> Result<Vec<AgentIdentity>, IdentityError> {
        let mut identities = Vec::new();
        for entry in fs::read_dir(&self.dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().is_some_and(|e| e == "json") {
                let json = fs::read_to_string(&path)?;
                if let Ok(id) = serde_json::from_str::<AgentIdentity>(&json) {
                    identities.push(id);
                }
            }
        }
        identities.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(identities)
    }

    /// Varsayilan/aktif kimlik secimi icin: EN YENI olusturulan ve Noise anahtari
    /// diskte GERCEKTEN bulunan kimlik. Alfabetik-ilk (list().next()) eski, bozuk
    /// ya da noise.key'siz bir kimlik secip relay'de 401'e yol acabiliyordu; bu
    /// fonksiyon calisabilir bir kimligi garanti eder.
    pub fn default_identity(&self) -> Result<AgentIdentity, IdentityError> {
        // Honour the pinned default first. Ignoring it made every freshly
        // minted identity the new default, so bridge agents churned through ids
        // instead of reusing one and the store grew without bound.
        if let Ok(body) = fs::read_to_string(&self.default_path) {
            let pinned = body.trim();
            if let Ok((identity, _)) = self.load(pinned) {
                if self.dir.join(format!("{}.noise.key", pinned)).exists() {
                    return Ok(identity);
                }
            }
        }
        let mut ids = self.list()?;
        // created_at'e gore azalan (en yeni once); esitlikte id azalan.
        ids.sort_by(|a, b| b.created_at.cmp(&a.created_at).then(b.id.cmp(&a.id)));
        ids.into_iter()
            .find(|i| self.dir.join(format!("{}.noise.key", i.id)).exists())
            .ok_or(IdentityError::NotFound(self.dir.join("<noise-key'li kimlik yok>")))
    }

    pub fn load_noise_private(&self, id: &str) -> Result<Vec<u8>, IdentityError> {
        if !Self::validate_id(id) {
            return Err(IdentityError::InvalidKey);
        }
        let path = self.dir.join(format!("{id}.noise.key"));
        let encoded = fs::read_to_string(path)?;
        let key = hex::decode(encoded.trim()).map_err(|_| IdentityError::InvalidKey)?;
        if key.len() != 32 {
            return Err(IdentityError::InvalidKey);
        }
        Ok(key)
    }
}

/// Sign a message and return {signature_hex, public_key_hex}
pub fn sign_message(signing_key: &SigningKey, message: &[u8]) -> (String, String) {
    let signature = signing_key.sign(message);
    let public_key = signing_key.verifying_key();
    (
        hex::encode(&signature.to_bytes()),
        hex::encode(public_key.as_bytes()),
    )
}

/// Verify a signature.
pub fn verify_signature(
    public_key_hex: &str,
    message: &[u8],
    signature_hex: &str,
) -> Result<(), IdentityError> {
    let pk_bytes = hex::decode(public_key_hex).map_err(|_| IdentityError::InvalidKey)?;
    let sig_bytes = hex::decode(signature_hex).map_err(|_| IdentityError::InvalidKey)?;

    let pk_arr: [u8; 32] = pk_bytes
        .as_slice()
        .try_into()
        .map_err(|_| IdentityError::InvalidKey)?;
    let sig_arr: [u8; 64] = sig_bytes
        .as_slice()
        .try_into()
        .map_err(|_| IdentityError::InvalidKey)?;

    let verifying_key = VerifyingKey::from_bytes(&pk_arr)?;
    let signature = Signature::from_bytes(&sig_arr);

    Ok(verifying_key.verify(message, &signature)?)
}

pub fn decode_key_hex(encoded: &str) -> Result<Vec<u8>, IdentityError> {
    let key = hex::decode(encoded).map_err(|_| IdentityError::InvalidKey)?;
    if key.len() != 32 {
        return Err(IdentityError::InvalidKey);
    }
    Ok(key)
}

// Minimal hex encode/decode (avoid extra crate)
mod hex {
    const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

    pub fn encode(bytes: &[u8]) -> String {
        let mut out = String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            out.push(HEX_DIGITS[(b >> 4) as usize] as char);
            out.push(HEX_DIGITS[(b & 0x0f) as usize] as char);
        }
        out
    }

    fn hex_value(byte: u8) -> Option<u8> {
        match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            b'A'..=b'F' => Some(byte - b'A' + 10),
            _ => None,
        }
    }

    pub fn decode(s: &str) -> Result<Vec<u8>, String> {
        let s = s.trim();
        if !s.len().is_multiple_of(2) {
            return Err("hex string has odd length".into());
        }
        let bytes = s.as_bytes();
        let mut out = Vec::with_capacity(bytes.len() / 2);
        for pair in bytes.chunks_exact(2) {
            let hi = hex_value(pair[0]).ok_or_else(|| format!("invalid hex: {s}"))?;
            let lo = hex_value(pair[1]).ok_or_else(|| format!("invalid hex: {s}"))?;
            out.push((hi << 4) | lo);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_identity_create_and_load() {
        let dir = std::env::temp_dir().join(format!("svelka-test-cl-{}", uuid::Uuid::now_v7()));
        let store = IdentityStore::with_dir(dir.clone()).unwrap();
        let id = store.create("test-host.local").unwrap();

        let (loaded, sk) = store.load(&id.id).unwrap();
        assert_eq!(loaded.id, id.id);
        assert_eq!(loaded.hostname, "test-host.local");

        // Sign and verify round-trip
        let msg = b"hello wire";
        let (sig_hex, pk_hex) = sign_message(&sk, msg);
        verify_signature(&pk_hex, msg, &sig_hex).unwrap();

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_rename_identity_preserves_keys() {
        let dir = std::env::temp_dir().join(format!("svelka-test-rn-{}", uuid::Uuid::now_v7()));
        let store = IdentityStore::with_dir(dir.clone()).unwrap();
        let created = store.create("old-name").unwrap();
        let before = store.load(&created.id).unwrap().1.to_bytes();
        let renamed = store.rename(&created.id, "new-name").unwrap();
        assert_eq!(renamed.hostname, "new-name");
        let (loaded, _) = store.load(&created.id).unwrap();
        assert_eq!(loaded.hostname, "new-name");
        assert_eq!(store.load(&created.id).unwrap().1.to_bytes(), before);
        assert!(store.rename(&created.id, "").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_list_identities() {
        let dir = std::env::temp_dir().join(format!("svelka-test-li-{}", uuid::Uuid::now_v7()));
        let store = IdentityStore::with_dir(dir.clone()).unwrap();
        store.create("host-a").unwrap();
        store.create("host-b").unwrap();
        let list = store.list().unwrap();
        assert_eq!(list.len(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_create_survives_a_saturated_timestamp_bucket() {
        // Regression: every id shares the first 8 hex chars inside one UUIDv7
        // timestamp window. With a 1-byte retry suffix, the 256th id in that
        // window failed forever with "could not generate unique ID".
        let dir = std::env::temp_dir().join(format!("svelka-test-sat-{}", uuid::Uuid::now_v7()));
        let store = IdentityStore::with_dir(dir.clone()).unwrap();
        let saturated = &uuid::Uuid::now_v7().to_string()[..8];
        for slot in 0..256u32 {
            let id = format!("{}{:02x}", &saturated[..6], slot as u8);
            std::fs::write(dir.join(format!("{id}.json")), "{}").unwrap();
        }
        let created = store.create("saturated").unwrap();
        assert_eq!(created.id.len(), 8);
        assert!(store.load(&created.id).is_ok());
        // The same window must keep minting: no 256-slot ceiling.
        for slot in 0..8 {
            assert!(store.create(&format!("saturated-{slot}")).is_ok());
        }
        assert_eq!(store.list().unwrap().len(), 1 + 8);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_init_reuses_the_hostname_binding() {
        // One identity per hostname. `wire init` used to mint a new id every
        // time, so a bridge that re-inits on each call leaked identities until
        // the store hit ~30k files.
        let dir = std::env::temp_dir().join(format!("svelka-test-reuse-{}", uuid::Uuid::now_v7()));
        let store = IdentityStore::with_dir(dir.clone()).unwrap();
        let first = store.create("same-host").unwrap();
        let second = store.create("same-host").unwrap();
        assert_eq!(first.id, second.id);
        assert_eq!(store.list().unwrap().len(), 1);
        assert_eq!(
            std::fs::read_to_string(dir.join("names/same-host")).unwrap().trim(),
            first.id
        );
        // A different hostname still gets its own identity.
        let other = store.create("other-host").unwrap();
        assert_ne!(other.id, first.id);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_restore_keeps_id_when_keys_were_pruned() {
        // Deleting identity keys must be repairable: bridge state files and live
        // sockets reference an id long after its key files are gone.
        let dir = std::env::temp_dir().join(format!("svelka-test-restore-{}", uuid::Uuid::now_v7()));
        let store = IdentityStore::with_dir(dir.clone()).unwrap();
        let original = store.create("restore-me").unwrap();
        let (_, old_key) = store.load(&original.id).unwrap();
        for suffix in [".json", ".key", ".noise.key"] {
            let path = dir.join(format!("{}{}", original.id, suffix));
            if path.exists() {
                std::fs::remove_file(path).unwrap();
            }
        }
        assert!(store.load(&original.id).is_err());

        let restored = store.restore("restore-me", &original.id).unwrap();
        assert_eq!(restored.id, original.id);
        assert_ne!(restored.public_key, original.public_key);
        let (_, new_key) = store.load(&original.id).unwrap();
        assert_ne!(new_key.to_bytes(), old_key.to_bytes());
        assert!(store.load_noise_private(&original.id).is_ok());
        assert!(store.restore("restore-me", "zzzzzzzz").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_hex_roundtrip() {
        let data = b"test data 12345";
        let encoded = hex::encode(data);
        let decoded = hex::decode(&encoded).unwrap();
        assert_eq!(data.as_slice(), decoded.as_slice());
    }

    #[test]
    fn test_hex_decode_accepts_uppercase_and_rejects_invalid() {
        assert_eq!(hex::decode("ABCDEF").unwrap(), vec![0xab, 0xcd, 0xef]);
        assert_eq!(hex::decode("AbCdEf").unwrap(), vec![0xab, 0xcd, 0xef]);
        assert!(hex::decode("gg").is_err());
        assert!(hex::decode("abc").is_err());
        assert_eq!(hex::decode("  a1b2  ").unwrap(), vec![0xa1, 0xb2]);
    }

    #[test]
    fn test_default_identity_honours_pinned_default() {
        let dir =
            std::env::temp_dir().join(format!("svelka-test-pin-{}", uuid::Uuid::now_v7()));
        let store = IdentityStore::with_dir(dir.clone()).unwrap();
        let pinned = store.create("pinned-host").unwrap();
        let newer = store.create("newer-host").unwrap();
        assert_ne!(pinned.id, newer.id);

        assert_eq!(store.default_identity().unwrap().id, pinned.id);

        // If the pinned identity loses its Noise key, default_identity falls
        // back to the newest usable identity instead of pinning a broken key.
        std::fs::remove_file(dir.join(format!("{}.noise.key", pinned.id))).unwrap();
        assert_eq!(store.default_identity().unwrap().id, newer.id);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_prune_preserves_pinned_and_bound_and_removes_orphans() {
        let dir =
            std::env::temp_dir().join(format!("svelka-test-prune-{}", uuid::Uuid::now_v7()));
        let store = IdentityStore::with_dir(dir.clone()).unwrap();
        let pinned = store.create("keep-pinned").unwrap();
        let bound = store.create("keep-bound").unwrap();
        let orphan = store.create("drop-orphan").unwrap();
        std::fs::remove_file(dir.join("names/drop-orphan")).unwrap();

        let (stale_dry, removed_dry) = store.prune(false).unwrap();
        assert_eq!((stale_dry, removed_dry), (3, 0));
        assert!(store.load(&orphan.id).is_ok());

        let (stale_applied, removed_applied) = store.prune(true).unwrap();
        assert_eq!((stale_applied, removed_applied), (3, 3));
        assert!(store.load(&pinned.id).is_ok());
        assert!(store.load(&bound.id).is_ok());
        assert!(store.load(&orphan.id).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
