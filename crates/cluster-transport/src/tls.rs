//! Legacy TLS facade. Historical membership signing belongs to this excluded
//! cluster crate, not the active local network API. TLS state and certificate
//! validation remain in the shared native TLS implementation.
pub use cyxia_net_transport::tls::*;
use ring::digest;

/// Own key only; peer verification takes a public key and its NodeID pin.
pub struct IdentitySigner(ring::signature::Ed25519KeyPair);
impl IdentitySigner {
    pub fn new(key: &[u8], public: [u8; 32]) -> Result<Self, Error> {
        use ring::signature::KeyPair;
        let key = ring::signature::Ed25519KeyPair::from_pkcs8_maybe_unchecked(key)
            .map_err(|_| Error::Identity)?;
        if key.public_key().as_ref() != public {
            return Err(Error::Identity);
        }
        Ok(Self(key))
    }
    pub fn public_key(&self) -> [u8; 32] {
        use ring::signature::KeyPair;
        core::array::from_fn(|i| self.0.public_key().as_ref()[i])
    }
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        let signature = self.0.sign(message);
        core::array::from_fn(|i| signature.as_ref()[i])
    }
    pub fn verify(
        public: &[u8; 32],
        node: &[u8; 32],
        message: &[u8],
        signature: &[u8; 64],
    ) -> bool {
        digest::digest(&digest::SHA256, public).as_ref() == node
            && ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, public)
                .verify(message, signature)
                .is_ok()
    }
}
