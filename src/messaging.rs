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
        sig: String,
    },
    #[serde(rename = "delegate")]
    Delegate {
        id: String,
        from: String,
        to: String,
        task: String,
        context: Option<String>,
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentInfo {
    pub id: String,
    pub hostname: String,
    pub public_key: String,
    pub last_seen: String,
    pub status: AgentStatus,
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
    pub fn signing_bytes(&self) -> Vec<u8> {
        match self {
            AgentMessage::Ask {
                id,
                from,
                to,
                payload,
                timestamp,
                ..
            } => format!("ask:{id}:{from}:{to}:{timestamp}:{payload}").into_bytes(),
            AgentMessage::Delegate {
                id,
                from,
                to,
                task,
                context,
                timestamp,
                ..
            } => format!(
                "delegate:{id}:{from}:{to}:{timestamp}:{task}:{}",
                context.as_deref().unwrap_or("")
            )
            .into_bytes(),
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
                timestamp,
                ..
            } => format!("reply:{id}:{from}:{to}:{timestamp}:{reply_to}:{payload}").into_bytes(),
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
            sig,
        }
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
            sig,
        }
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
            timestamp,
            sig,
        }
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
