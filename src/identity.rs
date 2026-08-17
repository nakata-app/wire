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
}

impl IdentityStore {
    pub fn new() -> Result<Self, IdentityError> {
        let dir = dirs::home_dir()
            .ok_or_else(|| {
                IdentityError::Io(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "home dir not found",
                ))
            })?
            .join(".svelka")
            .join("identities");

        fs::create_dir_all(&dir)?;
        Ok(Self { dir })
    }

    #[cfg(test)]
    pub fn with_dir(dir: PathBuf) -> Result<Self, IdentityError> {
        fs::create_dir_all(&dir)?;
        Ok(Self { dir })
    }

    /// Generate a new Ed25519 keypair and persist it.
    /// Returns the agent ID (first 8 chars of UUIDv7).
    pub fn create(&self, hostname: &str) -> Result<AgentIdentity, IdentityError> {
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
            id = if attempt > 1 {
                // Deterministic attempt suffix collides when the same-day
                // timestamp prefix already has many identities. Use a random
                // 2-hex suffix so a fresh id is produced on every retry.
                format!("{}{:02x}", &id_full[..6], rand::random::<u8>())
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

        Ok(identity)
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
            if path.extension().map_or(false, |e| e == "json") {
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
}
