//! SEC-N12 length gate for complete TLS 1.3 handshake messages.
use super::alloc::boxed::Box;
use rustls::{
    CipherSuiteCommon, ConnectionTrafficSecrets, ContentType, Error, InvalidMessage,
    SupportedCipherSuite, Tls13CipherSuite,
    crypto::cipher::{
        AeadKey, InboundOpaqueMessage, InboundPlainMessage, Iv, MessageDecrypter, MessageEncrypter,
        Tls13AeadAlgorithm, UnsupportedOperationError,
    },
};

/// Complete handshake message, including the type and 24-bit size field.
const MAX_HANDSHAKE_MESSAGE_BYTES: usize = 16_384;
const HANDSHAKE_HEADER_BYTES: usize = 4;
const RECORD_HEADER_BYTES: usize = 5;

#[derive(Default)]
struct MessageBound {
    header: [u8; HANDSHAKE_HEADER_BYTES],
    header_used: usize,
    body_left: usize,
}

impl MessageBound {
    fn observe(&mut self, mut bytes: &[u8]) -> Result<(), Error> {
        while !bytes.is_empty() {
            if self.body_left != 0 {
                let used = self.body_left.min(bytes.len());
                self.body_left -= used;
                bytes = &bytes[used..];
                continue;
            }
            let used = (self.header.len() - self.header_used).min(bytes.len());
            self.header[self.header_used..self.header_used + used].copy_from_slice(&bytes[..used]);
            self.header_used += used;
            bytes = &bytes[used..];
            if self.header_used == self.header.len() {
                let size = u32::from_be_bytes([0, self.header[1], self.header[2], self.header[3]]);
                if size as usize + HANDSHAKE_HEADER_BYTES > MAX_HANDSHAKE_MESSAGE_BYTES {
                    return Err(InvalidMessage::HandshakePayloadTooLarge.into());
                }
                self.header_used = 0;
                self.body_left = size as usize;
            }
        }
        Ok(())
    }
}

/// Track TLS record boundaries in the accepted wire stream. For TLS 1.3,
/// encrypted handshake fragments are application records on the wire. They
/// are counted separately by the authenticated decrypter below.
#[derive(Default)]
pub(super) struct CleartextRecords {
    header: [u8; RECORD_HEADER_BYTES],
    header_used: usize,
    body_left: usize,
    handshake: MessageBound,
}

impl CleartextRecords {
    pub(super) fn observe(&mut self, mut bytes: &[u8]) -> Result<(), Error> {
        while !bytes.is_empty() {
            if self.body_left != 0 {
                let used = self.body_left.min(bytes.len());
                if ContentType::from(self.header[0]) == ContentType::Handshake {
                    self.handshake.observe(&bytes[..used])?;
                }
                self.body_left -= used;
                bytes = &bytes[used..];
                continue;
            }
            let used = (self.header.len() - self.header_used).min(bytes.len());
            self.header[self.header_used..self.header_used + used].copy_from_slice(&bytes[..used]);
            self.header_used += used;
            bytes = &bytes[used..];
            if self.header_used == self.header.len() {
                self.body_left = usize::from(u16::from_be_bytes([self.header[3], self.header[4]]));
                self.header_used = 0;
            }
        }
        Ok(())
    }
}

const RING_CIPHER: &Tls13CipherSuite =
    match rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256 {
        SupportedCipherSuite::Tls13(suite) => suite,
        #[allow(unreachable_patterns)]
        _ => panic!("the designated ring cipher must be TLS 1.3"),
    };

// Keep ring's cryptography and key-usage bounds. Apply the message limit to
// authenticated, unpadded fragments before rustls reassembles the transcript.
pub(super) const LOCAL_ECHO_CIPHER: SupportedCipherSuite =
    SupportedCipherSuite::Tls13(&Tls13CipherSuite {
        common: CipherSuiteCommon {
            suite: RING_CIPHER.common.suite,
            hash_provider: RING_CIPHER.common.hash_provider,
            confidentiality_limit: RING_CIPHER.common.confidentiality_limit,
        },
        hkdf_provider: RING_CIPHER.hkdf_provider,
        aead_alg: &BoundedAead,
        quic: None,
    });

struct BoundedAead;

impl Tls13AeadAlgorithm for BoundedAead {
    fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageEncrypter> {
        RING_CIPHER.aead_alg.encrypter(key, iv)
    }

    fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageDecrypter> {
        Box::new(BoundedDecrypter {
            inner: RING_CIPHER.aead_alg.decrypter(key, iv),
            handshake: MessageBound::default(),
        })
    }

    fn key_len(&self) -> usize {
        RING_CIPHER.aead_alg.key_len()
    }

    fn extract_keys(
        &self,
        key: AeadKey,
        iv: Iv,
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        RING_CIPHER.aead_alg.extract_keys(key, iv)
    }

    fn fips(&self) -> bool {
        RING_CIPHER.aead_alg.fips()
    }
}

struct BoundedDecrypter {
    inner: Box<dyn MessageDecrypter>,
    handshake: MessageBound,
}

impl MessageDecrypter for BoundedDecrypter {
    fn decrypt<'a>(
        &mut self,
        record: InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> Result<InboundPlainMessage<'a>, Error> {
        let message = self.inner.decrypt(record, seq)?;
        if message.typ == ContentType::Handshake {
            self.handshake.observe(message.payload)?;
        }
        Ok(message)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::ProtocolVersion;

    // Supply only in-memory fragments to the wrapper after its decryption
    // boundary. Cryptographic interoperability is covered by the TLS duplex
    // tests running the real ring provider.
    struct DecodedFragment;

    impl MessageDecrypter for DecodedFragment {
        fn decrypt<'a>(
            &mut self,
            record: InboundOpaqueMessage<'a>,
            _: u64,
        ) -> Result<InboundPlainMessage<'a>, Error> {
            Ok(record.into_plain_message())
        }
    }

    #[test]
    fn decrypted_handshake_applies_the_complete_size_limit_across_fragments() {
        let mut decrypter = BoundedDecrypter {
            inner: Box::new(DecodedFragment),
            handshake: MessageBound::default(),
        };
        let mut observe = |bytes: &mut [u8]| {
            decrypter
                .decrypt(
                    InboundOpaqueMessage::new(
                        ContentType::Handshake,
                        ProtocolVersion::TLSv1_3,
                        bytes,
                    ),
                    0,
                )
                .map(|_| ())
        };
        // Body 16380 plus the header is exactly 16384 bytes. The second
        // message shares the end of that record, and its header continues
        // in the next fragment. The second body's 16381 bytes are refused.
        observe(&mut [1, 0]).unwrap();
        observe(&mut [0x3f, 0xfc]).unwrap();
        let mut final_body = [0u8; 16_382];
        final_body[16_380] = 11;
        observe(&mut final_body).unwrap();
        assert_eq!(
            observe(&mut [0x3f, 0xfd]),
            Err(InvalidMessage::HandshakePayloadTooLarge.into())
        );
    }
}
