use snow::{Builder, HandshakeState, TransportState};
use thiserror::Error;

const NOISE_PARAMS: &str = "Noise_XX_25519_ChaChaPoly_BLAKE2s";
const SEALED_PARAMS: &str = "Noise_N_25519_ChaChaPoly_BLAKE2s";
const MAX_NOISE_MESSAGE: usize = 65_535;

#[derive(Error, Debug)]
pub enum CryptoError {
    #[error("Noise protocol error: {0}")]
    Noise(#[from] snow::Error),
    #[error("handshake is already complete")]
    HandshakeComplete,
    #[error("handshake is not complete")]
    HandshakeIncomplete,
    #[error("invalid Noise static key length")]
    InvalidKeyLength,
    #[error("remote static key does not match the expected peer")]
    PeerKeyMismatch,
}

/// A complete Noise XX state machine.
///
/// XX has three flights: initiator writes, responder reads+writes, initiator
/// reads+writes, responder reads. Callers must transport those opaque frames;
/// the relay never receives plaintext or private keys.
pub struct NoiseSession {
    transport: Option<TransportState>,
    handshake: Option<HandshakeState>,
    expected_remote_static: Option<[u8; 32]>,
}

impl NoiseSession {
    pub fn new_initiator(
        static_private_key: &[u8],
        expected_remote_static: Option<&[u8]>,
    ) -> Result<Self, CryptoError> {
        Self::new(static_private_key, expected_remote_static, true)
    }

    pub fn new_responder(
        static_private_key: &[u8],
        expected_remote_static: Option<&[u8]>,
    ) -> Result<Self, CryptoError> {
        Self::new(static_private_key, expected_remote_static, false)
    }

    fn new(
        static_private_key: &[u8],
        expected_remote_static: Option<&[u8]>,
        initiator: bool,
    ) -> Result<Self, CryptoError> {
        if static_private_key.len() != 32 {
            return Err(CryptoError::InvalidKeyLength);
        }
        let expected_remote_static = expected_remote_static
            .map(|key| key.try_into().map_err(|_| CryptoError::InvalidKeyLength))
            .transpose()?;
        let builder = Builder::new(NOISE_PARAMS.parse()?).local_private_key(static_private_key);
        let handshake = if initiator {
            builder.build_initiator()?
        } else {
            builder.build_responder()?
        };
        Ok(Self {
            transport: None,
            handshake: Some(handshake),
            expected_remote_static,
        })
    }

    pub fn write_handshake(&mut self, payload: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let handshake = self
            .handshake
            .as_mut()
            .ok_or(CryptoError::HandshakeComplete)?;
        let mut output = vec![0; MAX_NOISE_MESSAGE];
        let written = handshake.write_message(payload, &mut output)?;
        output.truncate(written);
        self.finish_if_ready()?;
        Ok(output)
    }

    pub fn read_handshake(&mut self, frame: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let handshake = self
            .handshake
            .as_mut()
            .ok_or(CryptoError::HandshakeComplete)?;
        let mut payload = vec![0; MAX_NOISE_MESSAGE];
        let read = handshake.read_message(frame, &mut payload)?;
        payload.truncate(read);
        self.finish_if_ready()?;
        Ok(payload)
    }

    fn finish_if_ready(&mut self) -> Result<(), CryptoError> {
        let ready = self
            .handshake
            .as_ref()
            .is_some_and(HandshakeState::is_handshake_finished);
        if !ready {
            return Ok(());
        }

        if let Some(expected) = self.expected_remote_static {
            let actual = self
                .handshake
                .as_ref()
                .and_then(HandshakeState::get_remote_static)
                .ok_or(CryptoError::HandshakeIncomplete)?;
            if actual != expected {
                return Err(CryptoError::PeerKeyMismatch);
            }
        }

        let handshake = self
            .handshake
            .take()
            .ok_or(CryptoError::HandshakeIncomplete)?;
        self.transport = Some(handshake.into_transport_mode()?);
        Ok(())
    }

    #[cfg(test)]
    pub fn is_ready(&self) -> bool {
        self.transport.is_some()
    }

    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let transport = self
            .transport
            .as_mut()
            .ok_or(CryptoError::HandshakeIncomplete)?;
        let mut ciphertext = vec![0; plaintext.len() + 16];
        let written = transport.write_message(plaintext, &mut ciphertext)?;
        ciphertext.truncate(written);
        Ok(ciphertext)
    }

    pub fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let transport = self
            .transport
            .as_mut()
            .ok_or(CryptoError::HandshakeIncomplete)?;
        let mut plaintext = vec![0; ciphertext.len()];
        let read = transport.read_message(ciphertext, &mut plaintext)?;
        plaintext.truncate(read);
        Ok(plaintext)
    }
}

pub fn generate_dh_keypair() -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
    let keypair = Builder::new(NOISE_PARAMS.parse()?).generate_keypair()?;
    Ok((keypair.private, keypair.public))
}

/// One-way, offline-capable Noise N envelope. Recipient authentication comes
/// from its pinned static key; sender authentication is provided by the outer
/// Ed25519-signed AgentMessage envelope.
pub fn seal_to(recipient_static_public: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if recipient_static_public.len() != 32 {
        return Err(CryptoError::InvalidKeyLength);
    }
    let mut handshake = Builder::new(SEALED_PARAMS.parse()?)
        .remote_public_key(recipient_static_public)
        .build_initiator()?;
    let mut output = vec![0; plaintext.len() + 64];
    let written = handshake.write_message(plaintext, &mut output)?;
    output.truncate(written);
    Ok(output)
}

pub fn open_sealed(recipient_static_private: &[u8], frame: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if recipient_static_private.len() != 32 {
        return Err(CryptoError::InvalidKeyLength);
    }
    let mut handshake = Builder::new(SEALED_PARAMS.parse()?)
        .local_private_key(recipient_static_private)
        .build_responder()?;
    let mut plaintext = vec![0; frame.len()];
    let read = handshake.read_message(frame, &mut plaintext)?;
    plaintext.truncate(read);
    Ok(plaintext)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn handshake(
        expected_initiator_peer: Option<&[u8]>,
        expected_responder_peer: Option<&[u8]>,
    ) -> Result<(NoiseSession, NoiseSession), CryptoError> {
        let (initiator_private, initiator_public) = generate_dh_keypair()?;
        let (responder_private, responder_public) = generate_dh_keypair()?;
        let initiator_expected = expected_initiator_peer.unwrap_or(&responder_public);
        let responder_expected = expected_responder_peer.unwrap_or(&initiator_public);
        let mut initiator =
            NoiseSession::new_initiator(&initiator_private, Some(initiator_expected))?;
        let mut responder =
            NoiseSession::new_responder(&responder_private, Some(responder_expected))?;

        let message_one = initiator.write_handshake(b"")?;
        responder.read_handshake(&message_one)?;
        let message_two = responder.write_handshake(b"")?;
        initiator.read_handshake(&message_two)?;
        let message_three = initiator.write_handshake(b"")?;
        responder.read_handshake(&message_three)?;
        Ok((initiator, responder))
    }

    #[test]
    fn wrapper_completes_all_three_xx_flights() {
        let (mut initiator, mut responder) = handshake(None, None).unwrap();
        assert!(initiator.is_ready());
        assert!(responder.is_ready());

        let ciphertext = initiator.encrypt(b"relay cannot read this").unwrap();
        assert!(!ciphertext
            .windows(b"relay cannot read this".len())
            .any(|window| window == b"relay cannot read this"));
        assert_eq!(
            responder.decrypt(&ciphertext).unwrap(),
            b"relay cannot read this"
        );
    }

    #[test]
    fn rejects_wrong_peer_binding() {
        let (_, wrong_public) = generate_dh_keypair().unwrap();
        let result = handshake(Some(&wrong_public), None);
        assert!(matches!(result, Err(CryptoError::PeerKeyMismatch)));
    }

    #[test]
    fn transport_rejects_replayed_ciphertext() {
        let (mut initiator, mut responder) = handshake(None, None).unwrap();
        let ciphertext = initiator.encrypt(b"once").unwrap();
        assert_eq!(responder.decrypt(&ciphertext).unwrap(), b"once");
        assert!(responder.decrypt(&ciphertext).is_err());
    }

    #[test]
    fn sealed_envelope_only_opens_for_recipient() {
        let (recipient_private, recipient_public) = generate_dh_keypair().unwrap();
        let (wrong_private, _) = generate_dh_keypair().unwrap();
        let frame = seal_to(&recipient_public, b"offline secret").unwrap();
        assert!(!frame
            .windows(b"offline secret".len())
            .any(|window| window == b"offline secret"));
        assert_eq!(
            open_sealed(&recipient_private, &frame).unwrap(),
            b"offline secret"
        );
        assert!(open_sealed(&wrong_private, &frame).is_err());
    }
}
