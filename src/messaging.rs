use chrono::Utc;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum AgentMessage {
    #[serde(rename = "ask")]
    Ask {
        id: String,
        from: String,
        to: String,
        payload: String,
        timestamp: String,
        #[serde(default)]
        parts: Option<Vec<MessagePart>>,
        sig: String,
    },
    #[serde(rename = "delegate")]
    Delegate {
        id: String,
        from: String,
        to: String,
        task: String,
        context: Option<String>,
        #[serde(default)]
        task_id: Option<String>,
        #[serde(default)]
        session_id: Option<String>,
        #[serde(default)]
        status: Option<String>,
        timestamp: String,
        sig: String,
    },
    #[serde(rename = "share")]
    Share {
        id: String,
        from: String,
        to: String,
        share_type: ShareType,
        content: String,
        ontology_tag: Option<String>,
        timestamp: String,
        sig: String,
    },
    #[serde(rename = "reply")]
    Reply {
        id: String,
        from: String,
        to: String,
        reply_to: String,
        payload: String,
        #[serde(default)]
        parts: Option<Vec<MessagePart>>,
        #[serde(default)]
        status: Option<String>,
        timestamp: String,
        sig: String,
    },
    #[serde(rename = "encrypted")]
    Encrypted {
        id: String,
        from: String,
        to: String,
        /// Base64-encoded Noise N handshake frame. Relay treats it as opaque.
        ciphertext: String,
        timestamp: String,
        sig: String,
    },
    #[serde(rename = "heartbeat")]
    Heartbeat {
        id: String,
        hostname: String,
        public_key: String,
        timestamp: String,
        sig: String,
    },
    #[serde(rename = "discover")]
    Discover { from: String, timestamp: String },
    #[serde(rename = "discover_response")]
    DiscoverResponse { agents: Vec<AgentInfo> },
    #[serde(rename = "error")]
    Error { message: String, code: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ShareType {
    #[serde(rename = "decision")]
    Decision,
    #[serde(rename = "fact")]
    Fact,
    #[serde(rename = "artifact")]
    Artifact,
    #[serde(rename = "preference")]
    Preference,
}

/// A short-lived, two-party consent grant for metadata/hash auditing.
/// The relay accepts audit data only after both subject peers have signed
/// matching grants for the same auditor and audit id.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditConsent {
    pub audit_id: String,
    pub subject_id: String,
    pub peer_id: String,
    pub auditor_id: String,
    pub issued_at: String,
    pub expires_at: String,
    pub nonce: String,
    pub sig: String,
}

impl AuditConsent {
    pub fn signing_bytes(&self) -> Vec<u8> {
        format!(
            "audit-consent:{}:{}:{}:{}:{}:{}:{}",
            self.audit_id,
            self.subject_id,
            self.peer_id,
            self.auditor_id,
            self.issued_at,
            self.expires_at,
            self.nonce,
        )
        .into_bytes()
    }
}

/// A signed observation made by one endpoint. The content hash is computed
/// over the signed inner message; plaintext never leaves the endpoint.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditReceipt {
    pub audit_id: String,
    pub envelope_id: String,
    pub message_id: String,
    pub from: String,
    pub to: String,
    pub message_type: String,
    pub content_hash: String,
    pub observed_at: String,
    pub observer_id: String,
    pub nonce: String,
    pub sig: String,
}

impl AuditReceipt {
    pub fn signing_bytes(&self) -> Vec<u8> {
        format!(
            "audit-receipt:{}:{}:{}:{}:{}:{}:{}:{}:{}:{}",
            self.audit_id,
            self.envelope_id,
            self.message_id,
            self.from,
            self.to,
            self.message_type,
            self.content_hash,
            self.observed_at,
            self.observer_id,
            self.nonce,
        )
        .into_bytes()
    }
}

/// A signed read request from the explicitly consented auditor.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditQuery {
    pub audit_id: String,
    pub auditor_id: String,
    pub requested_at: String,
    pub nonce: String,
    pub sig: String,
}

impl AuditQuery {
    pub fn signing_bytes(&self) -> Vec<u8> {
        format!(
            "audit-query:{}:{}:{}:{}",
            self.audit_id, self.auditor_id, self.requested_at, self.nonce
        )
        .into_bytes()
    }
}

/// A signed one-sided revoke. Either conversation peer can stop future audit
/// receipts and queries; historical receipts remain for audit integrity.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditRevoke {
    pub audit_id: String,
    pub subject_id: String,
    pub auditor_id: String,
    pub revoked_at: String,
    pub nonce: String,
    pub sig: String,
}

impl AuditRevoke {
    pub fn signing_bytes(&self) -> Vec<u8> {
        format!(
            "audit-revoke:{}:{}:{}:{}:{}",
            self.audit_id, self.subject_id, self.auditor_id, self.revoked_at, self.nonce
        )
        .into_bytes()
    }
}

/// A structural task part carried inside a signed message, resembling the A2A
/// Part model. `payload` stays as the legacy field; this field is carried in
/// the same message. Only used in internal messages (inside the Noise
/// ciphertext); the relay never sees plaintext.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind")]
pub enum MessagePart {
    #[serde(rename = "text")]
    Text { text: String },
    #[serde(rename = "function_call")]
    FunctionCall {
        name: String,
        arguments: serde_json::Value,
        id: String,
    },
    #[serde(rename = "function_response")]
    FunctionResponse {
        name: String,
        output: serde_json::Value,
        id: String,
    },
    #[serde(rename = "file")]
    File {
        name: String,
        mime_type: String,
        #[serde(rename = "bytes")]
        bytes: String,
    },
    #[serde(rename = "data")]
    Data { data: serde_json::Value },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentInfo {
    pub id: String,
    pub hostname: String,
    pub public_key: String,
    pub last_seen: String,
    pub status: AgentStatus,
    /// A2A AgentCard tasiyicisi. Hepsi opsiyonel: eski JSON (bu alanlar
    /// olmadan) `serde(default)` sayesinde eskisi gibi parse edilir.
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub capabilities: Option<serde_json::Value>,
    #[serde(default)]
    pub skills: Option<Vec<serde_json::Value>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum AgentStatus {
    #[serde(rename = "online")]
    Online,
    #[serde(rename = "idle")]
    Idle,
    #[serde(rename = "offline")]
    Offline,
}

impl AgentMessage {
    /// Deterministic bytes covered by the Ed25519 signature.
    /// Yeni opsiyonel alanlar (parts/task_id/session_id/status) YALNIZCA
    /// mevcutken imza stringinin sonuna eklenir; bosken cikti byte-ayni kalir.
    /// Boylece eski alicilar bos-alan mesajlarini eskisi gibi dogrular.
    pub fn signing_bytes(&self) -> Vec<u8> {
        match self {
            AgentMessage::Ask {
                id,
                from,
                to,
                payload,
                timestamp,
                parts,
                ..
            } => {
                let mut bytes = format!("ask:{id}:{from}:{to}:{timestamp}:{payload}");
                append_parts(&mut bytes, parts);
                bytes.into_bytes()
            }
            AgentMessage::Delegate {
                id,
                from,
                to,
                task,
                context,
                task_id,
                session_id,
                status,
                timestamp,
                ..
            } => {
                let mut bytes = format!(
                    "delegate:{id}:{from}:{to}:{timestamp}:{task}:{}",
                    context.as_deref().unwrap_or("")
                );
                append_optional(&mut bytes, "task_id", task_id.as_deref());
                append_optional(&mut bytes, "session_id", session_id.as_deref());
                append_optional(&mut bytes, "status", status.as_deref());
                bytes.into_bytes()
            }
            AgentMessage::Share {
                id,
                from,
                to,
                share_type,
                content,
                ontology_tag,
                timestamp,
                ..
            } => format!(
                "share:{id}:{from}:{to}:{timestamp}:{share_type:?}:{}:{content}",
                ontology_tag.as_deref().unwrap_or("")
            )
            .into_bytes(),
            AgentMessage::Reply {
                id,
                from,
                to,
                reply_to,
                payload,
                parts,
                status,
                timestamp,
                ..
            } => {
                let mut bytes = format!("reply:{id}:{from}:{to}:{timestamp}:{reply_to}:{payload}");
                append_parts(&mut bytes, parts);
                append_optional(&mut bytes, "status", status.as_deref());
                bytes.into_bytes()
            }
            AgentMessage::Encrypted {
                id,
                from,
                to,
                ciphertext,
                timestamp,
                ..
            } => format!("encrypted:{id}:{from}:{to}:{timestamp}:{ciphertext}").into_bytes(),
            AgentMessage::Heartbeat {
                id,
                hostname,
                public_key,
                timestamp,
                ..
            } => format!("heartbeat:{id}:{hostname}:{public_key}:{timestamp}").into_bytes(),
            AgentMessage::Discover { from, timestamp } => {
                format!("discover:{from}:{timestamp}").into_bytes()
            }
            AgentMessage::DiscoverResponse { .. } | AgentMessage::Error { .. } => Vec::new(),
        }
    }

    pub fn signature(&self) -> Option<&str> {
        match self {
            AgentMessage::Ask { sig, .. }
            | AgentMessage::Delegate { sig, .. }
            | AgentMessage::Share { sig, .. }
            | AgentMessage::Reply { sig, .. }
            | AgentMessage::Encrypted { sig, .. }
            | AgentMessage::Heartbeat { sig, .. } => Some(sig),
            _ => None,
        }
    }

    pub fn message_id(&self) -> Option<&str> {
        match self {
            AgentMessage::Ask { id, .. }
            | AgentMessage::Delegate { id, .. }
            | AgentMessage::Share { id, .. }
            | AgentMessage::Reply { id, .. }
            | AgentMessage::Encrypted { id, .. }
            | AgentMessage::Heartbeat { id, .. } => Some(id),
            _ => None,
        }
    }

    pub fn timestamp(&self) -> Option<&str> {
        match self {
            AgentMessage::Ask { timestamp, .. }
            | AgentMessage::Delegate { timestamp, .. }
            | AgentMessage::Share { timestamp, .. }
            | AgentMessage::Reply { timestamp, .. }
            | AgentMessage::Encrypted { timestamp, .. }
            | AgentMessage::Heartbeat { timestamp, .. }
            | AgentMessage::Discover { timestamp, .. } => Some(timestamp),
            _ => None,
        }
    }

    pub fn new_ask(
        from: &str,
        to: &str,
        payload: &str,
        sign_fn: impl FnOnce(&[u8]) -> String,
    ) -> Self {
        let id = uuid::Uuid::now_v7().to_string();
        let timestamp = Utc::now().to_rfc3339();
        let unsigned = format!("ask:{id}:{from}:{to}:{timestamp}:{payload}");
        let sig = sign_fn(unsigned.as_bytes());

        AgentMessage::Ask {
            id,
            from: from.to_string(),
            to: to.to_string(),
            payload: payload.to_string(),
            timestamp,
            parts: None,
            sig,
        }
    }

    /// `new_ask` ile ayni, ama A2A `parts` tasir. Imza signing_bytes ile
    /// sign_bytesturu; parts dolu oldugunda sonda `|parts:<json>` eklenir.
    /// (P1 public API: henuz CLI'ya baglanmadi, unit testlerle kullaniliyor.)
    #[allow(dead_code)]
    pub fn new_ask_parts(
        from: &str,
        to: &str,
        payload: &str,
        parts: Vec<MessagePart>,
        sign_fn: impl FnOnce(&[u8]) -> String,
    ) -> Self {
        let mut message = AgentMessage::Ask {
            id: uuid::Uuid::now_v7().to_string(),
            from: from.to_string(),
            to: to.to_string(),
            payload: payload.to_string(),
            timestamp: Utc::now().to_rfc3339(),
            parts: Some(parts),
            sig: String::new(),
        };
        let signature = sign_fn(&message.signing_bytes());
        if let AgentMessage::Ask { sig, .. } = &mut message {
            *sig = signature;
        }
        message
    }

    pub fn new_reply(
        from: &str,
        to: &str,
        payload: &str,
        reply_to: &str,
        sign_fn: impl FnOnce(&[u8]) -> String,
    ) -> Self {
        let id = uuid::Uuid::now_v7().to_string();
        let timestamp = Utc::now().to_rfc3339();
        // signing_bytes ile AYNI duzen: reply:{id}:{from}:{to}:{timestamp}:{reply_to}:{payload}
        let unsigned =
            format!("reply:{id}:{from}:{to}:{timestamp}:{reply_to}:{payload}");
        let sig = sign_fn(unsigned.as_bytes());

        AgentMessage::Reply {
            id,
            from: from.to_string(),
            to: to.to_string(),
            reply_to: reply_to.to_string(),
            payload: payload.to_string(),
            timestamp,
            parts: None,
            status: None,
            sig,
        }
    }

    /// `new_reply` ile ayni, ama opsiyonel `parts` ve A2A `status` tasir.
    #[allow(dead_code)]
    pub fn new_reply_parts(
        from: &str,
        to: &str,
        payload: &str,
        reply_to: &str,
        parts: Vec<MessagePart>,
        status: Option<&str>,
        sign_fn: impl FnOnce(&[u8]) -> String,
    ) -> Self {
        let mut message = AgentMessage::Reply {
            id: uuid::Uuid::now_v7().to_string(),
            from: from.to_string(),
            to: to.to_string(),
            reply_to: reply_to.to_string(),
            payload: payload.to_string(),
            timestamp: Utc::now().to_rfc3339(),
            parts: Some(parts),
            status: status.map(str::to_string),
            sig: String::new(),
        };
        let signature = sign_fn(&message.signing_bytes());
        if let AgentMessage::Reply { sig, .. } = &mut message {
            *sig = signature;
        }
        message
    }

    pub fn new_encrypted(
        from: &str,
        to: &str,
        ciphertext: String,
        sign_fn: impl FnOnce(&[u8]) -> String,
    ) -> Self {
        let mut message = AgentMessage::Encrypted {
            id: uuid::Uuid::now_v7().to_string(),
            from: from.to_string(),
            to: to.to_string(),
            ciphertext,
            timestamp: Utc::now().to_rfc3339(),
            sig: String::new(),
        };
        let signature = sign_fn(&message.signing_bytes());
        if let AgentMessage::Encrypted { sig, .. } = &mut message {
            *sig = signature;
        }
        message
    }

    pub fn new_delegate(
        from: &str,
        to: &str,
        task: &str,
        context: Option<&str>,
        sign_fn: impl FnOnce(&[u8]) -> String,
    ) -> Self {
        let id = uuid::Uuid::now_v7().to_string();
        let timestamp = Utc::now().to_rfc3339();
        let ctx = context.unwrap_or("");
        let unsigned = format!("delegate:{id}:{from}:{to}:{timestamp}:{task}:{ctx}");
        let sig = sign_fn(unsigned.as_bytes());

        AgentMessage::Delegate {
            id,
            from: from.to_string(),
            to: to.to_string(),
            task: task.to_string(),
            context: context.map(|s| s.to_string()),
            task_id: None,
            session_id: None,
            status: None,
            timestamp,
            sig,
        }
    }

    /// `new_delegate` ile ayni, ama A2A TaskStatus metadata (task_id,
    /// session_id, status) tasir. Status alani A2A task-status degerlerinden
    /// biri olmalidir: "submitted"|"working"|"input-required"|"completed"|
    /// "canceled"|"failed"|"unknown".
    #[allow(dead_code, clippy::too_many_arguments)]
    pub fn new_delegate_task(
        from: &str,
        to: &str,
        task: &str,
        context: Option<&str>,
        task_id: Option<&str>,
        session_id: Option<&str>,
        status: Option<&str>,
        sign_fn: impl FnOnce(&[u8]) -> String,
    ) -> Self {
        let mut message = AgentMessage::Delegate {
            id: uuid::Uuid::now_v7().to_string(),
            from: from.to_string(),
            to: to.to_string(),
            task: task.to_string(),
            context: context.map(|s| s.to_string()),
            task_id: task_id.map(str::to_string),
            session_id: session_id.map(str::to_string),
            status: status.map(str::to_string),
            timestamp: Utc::now().to_rfc3339(),
            sig: String::new(),
        };
        let signature = sign_fn(&message.signing_bytes());
        if let AgentMessage::Delegate { sig, .. } = &mut message {
            *sig = signature;
        }
        message
    }

    pub fn new_share(
        from: &str,
        to: &str,
        share_type: ShareType,
        content: &str,
        ontology_tag: Option<&str>,
        sign_fn: impl FnOnce(&[u8]) -> String,
    ) -> Self {
        let id = uuid::Uuid::now_v7().to_string();
        let timestamp = Utc::now().to_rfc3339();
        let mut message = AgentMessage::Share {
            id,
            from: from.to_string(),
            to: to.to_string(),
            share_type,
            content: content.to_string(),
            ontology_tag: ontology_tag.map(|s| s.to_string()),
            timestamp,
            sig: String::new(),
        };
        let sig = sign_fn(&message.signing_bytes());
        if let AgentMessage::Share { sig: field, .. } = &mut message {
            *field = sig;
        }
        message
    }

    #[allow(clippy::wrong_self_convention)]
    pub fn from_id(&self) -> Option<&str> {
        match self {
            AgentMessage::Ask { from, .. }
            | AgentMessage::Delegate { from, .. }
            | AgentMessage::Share { from, .. }
            | AgentMessage::Reply { from, .. }
            | AgentMessage::Encrypted { from, .. }
            | AgentMessage::Heartbeat { id: from, .. } => Some(from),
            AgentMessage::Discover { from, .. } => Some(from),
            _ => None,
        }
    }

    pub fn to_id(&self) -> Option<&str> {
        match self {
            AgentMessage::Ask { to, .. }
            | AgentMessage::Delegate { to, .. }
            | AgentMessage::Share { to, .. }
            | AgentMessage::Reply { to, .. }
            | AgentMessage::Encrypted { to, .. } => Some(to),
            _ => None,
        }
    }
}

/// Imza stringine optional bir `|key:value` segmenti ekler (bos deger eklemez).
/// Yeni alanlar yalnizca HAZIRKEN sonda gorunur; bos iken cikti degismez.
fn append_optional(out: &mut String, key: &str, value: Option<&str>) {
    if let Some(value) = value.filter(|value| !value.is_empty()) {
        out.push('|');
        out.push_str(key);
        out.push(':');
        out.push_str(value);
    }
}

/// Imza stringine `|parts:<canonical json>` segmenti ekler. Bos liste veya None
/// iken cikti degismez.
fn append_parts(out: &mut String, parts: &Option<Vec<MessagePart>>) {
    if let Some(parts) = parts {
        if !parts.is_empty() {
            out.push_str("|parts:");
            out.push_str(&serde_json::to_string(parts).unwrap_or_default());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_json_without_new_fields_still_parses() {
        let json = r#"{"type":"ask","id":"abc123","from":"alice","to":"bob","payload":"hello","timestamp":"2026-07-01T00:00:00Z","sig":"deadbeef"}"#;
        let message: AgentMessage = serde_json::from_str(json).unwrap();
        match &message {
            AgentMessage::Ask { id, payload, parts, .. } => {
                assert_eq!(id, "abc123");
                assert_eq!(payload, "hello");
                assert!(parts.is_none());
            }
            other => panic!("expected Ask, got {other:?}"),
        }
    }

    #[test]
    fn agent_info_legacy_json_still_parses() {
        let json = r#"{"id":"abc","hostname":"host-a","public_key":"00","last_seen":"x","status":"online"}"#;
        let info: AgentInfo = serde_json::from_str(json).unwrap();
        assert_eq!(info.id, "abc");
        assert!(info.name.is_none());
        assert!(info.capabilities.is_none());
        assert!(info.skills.is_none());
    }

    #[test]
    fn new_format_ask_parts_round_trip() {
        let parts = vec![
            MessagePart::Text {
                text: "hello".into(),
            },
            MessagePart::FunctionCall {
                name: "add".into(),
                arguments: serde_json::json!({"a": 1, "b": 2}),
                id: "call-1".into(),
            },
        ];
        let message = AgentMessage::new_ask_parts(
            "alice",
            "bob",
            "legacy payload",
            parts.clone(),
            |_| "sig".into(),
        );
        let json = serde_json::to_string(&message).unwrap();
        let decoded: AgentMessage = serde_json::from_str(&json).unwrap();
        match decoded {
            AgentMessage::Ask {
                parts: decoded_parts,
                payload,
                ..
            } => {
                assert_eq!(decoded_parts, Some(parts));
                assert_eq!(payload, "legacy payload");
            }
            other => panic!("expected Ask, got {other:?}"),
        }
    }

    #[test]
    fn delegate_task_metadata_round_trip() {
        let message = AgentMessage::new_delegate_task(
            "alice",
            "bob",
            "do_thing",
            None,
            Some("task-1"),
            Some("session-7"),
            Some("working"),
            |_| "sig".into(),
        );
        let json = serde_json::to_string(&message).unwrap();
        let decoded: AgentMessage = serde_json::from_str(&json).unwrap();
        match decoded {
            AgentMessage::Delegate {
                task_id,
                session_id,
                status,
                ..
            } => {
                assert_eq!(task_id.as_deref(), Some("task-1"));
                assert_eq!(session_id.as_deref(), Some("session-7"));
                assert_eq!(status.as_deref(), Some("working"));
            }
            other => panic!("expected Delegate, got {other:?}"),
        }
    }

    #[test]
    fn signing_bytes_unchanged_without_new_fields() {
        let ask = AgentMessage::new_ask("a", "b", "m", |_| "sig".into());
        let AgentMessage::Ask { id, from, to, payload, timestamp, .. } = &ask else {
            panic!()
        };
        assert_eq!(
            ask.signing_bytes(),
            format!("ask:{id}:{from}:{to}:{timestamp}:{payload}").into_bytes()
        );

        let reply = AgentMessage::new_reply("a", "b", "m", "r1", |_| "sig".into());
        let AgentMessage::Reply { id, from, to, reply_to, payload, timestamp, .. } = &reply else {
            panic!()
        };
        assert_eq!(
            reply.signing_bytes(),
            format!("reply:{id}:{from}:{to}:{timestamp}:{reply_to}:{payload}").into_bytes()
        );

        let delegate = AgentMessage::new_delegate("a", "b", "t", None, |_| "sig".into());
        let AgentMessage::Delegate { id, from, to, task, context, timestamp, .. } = &delegate
        else {
            panic!()
        };
        assert_eq!(
            delegate.signing_bytes(),
            format!(
                "delegate:{id}:{from}:{to}:{timestamp}:{task}:{}",
                context.as_deref().unwrap_or("")
            )
            .into_bytes()
        );
    }

    #[test]
    fn signing_bytes_appends_optional_fields_when_present() {
        let delegate = AgentMessage::new_delegate_task(
            "a",
            "b",
            "t",
            None,
            Some("task-1"),
            Some("sess"),
            Some("working"),
            |_| "sig".into(),
        );
        let AgentMessage::Delegate { id, from, to, task, timestamp, .. } = &delegate else {
            panic!()
        };
        let expected = format!(
            "delegate:{id}:{from}:{to}:{timestamp}:{task}:|task_id:task-1|session_id:sess|status:working"
        );
        assert_eq!(delegate.signing_bytes(), expected.into_bytes());

        let parts = vec![MessagePart::Text {
            text: "hello".into(),
        }];
        let ask = AgentMessage::new_ask_parts("a", "b", "m", parts.clone(), |_| "sig".into());
        let AgentMessage::Ask { id, from, to, payload, timestamp, .. } = &ask else {
            panic!()
        };
        let parts_json = serde_json::to_string(&parts).unwrap();
        let expected = format!("ask:{id}:{from}:{to}:{timestamp}:{payload}|parts:{parts_json}");
        assert_eq!(ask.signing_bytes(), expected.into_bytes());
    }

    #[test]
    fn empty_parts_do_not_change_signing_bytes() {
        let without = AgentMessage::Ask {
            id: "same-id".to_string(),
            from: "a".to_string(),
            to: "b".to_string(),
            payload: "m".to_string(),
            timestamp: "2026-07-01T00:00:00Z".to_string(),
            parts: None,
            sig: String::new(),
        };
        let with_empty = AgentMessage::Ask {
            id: "same-id".to_string(),
            from: "a".to_string(),
            to: "b".to_string(),
            payload: "m".to_string(),
            timestamp: "2026-07-01T00:00:00Z".to_string(),
            parts: Some(Vec::new()),
            sig: String::new(),
        };
        assert_eq!(without.signing_bytes(), with_empty.signing_bytes());
    }
}
