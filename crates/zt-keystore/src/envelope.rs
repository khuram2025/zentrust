//! Envelope sealing for hardware that can only wrap small values.
//!
//! A fresh 32-byte file key encrypts the secret with ChaCha20-Poly1305; the
//! hardware wraps only the file key. Blob:
//! `"ZTENV1" | u16 wrapped length | wrapped key | nonce (12) | ciphertext`.
//! The header is authenticated as associated data.

use crate::{Error, Sealer};
use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};

const MAGIC: &[u8; 6] = b"ZTENV1";

/// Wraps a 32-byte key so that only this device can unwrap it.
pub trait KeyWrap {
    /// Wraps `key`.
    fn wrap(&mut self, key: &[u8; 32]) -> Result<Vec<u8>, Error>;
    /// Unwraps what [`KeyWrap::wrap`] produced.
    fn unwrap(&mut self, wrapped: &[u8]) -> Result<Vec<u8>, Error>;
    /// Short name for logs.
    fn name(&self) -> &'static str;
}

/// A [`Sealer`] built from a [`KeyWrap`].
pub struct Envelope<W>(pub W);

fn aead(key: &[u8]) -> Result<LessSafeKey, Error> {
    UnboundKey::new(&CHACHA20_POLY1305, key)
        .map(LessSafeKey::new)
        .map_err(|_| Error::Malformed)
}

impl<W: KeyWrap> Sealer for Envelope<W> {
    fn seal(&mut self, secret: &[u8]) -> Result<Vec<u8>, Error> {
        let rng = SystemRandom::new();
        let mut key = [0u8; 32];
        let mut nonce = [0u8; 12];
        rng.fill(&mut key)
            .and_then(|_| rng.fill(&mut nonce))
            .map_err(|_| Error::Unavailable("no randomness".into()))?;
        let wrapped = self.0.wrap(&key)?;
        let wlen = u16::try_from(wrapped.len()).map_err(|_| Error::Malformed)?;
        let mut out = Vec::with_capacity(8 + wrapped.len() + 12 + secret.len() + 16);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&wlen.to_be_bytes());
        out.extend_from_slice(&wrapped);
        let header_len = out.len();
        let mut ct = secret.to_vec();
        aead(&key)?
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(&out[..header_len]),
                &mut ct,
            )
            .map_err(|_| Error::Malformed)?;
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    fn unseal(&mut self, blob: &[u8]) -> Result<Vec<u8>, Error> {
        let rest = blob.strip_prefix(MAGIC).ok_or(Error::Malformed)?;
        let (len, rest) = rest.split_at_checked(2).ok_or(Error::Malformed)?;
        let wlen = u16::from_be_bytes([len[0], len[1]]) as usize;
        let (wrapped, rest) = rest.split_at_checked(wlen).ok_or(Error::Malformed)?;
        let (nonce, ct) = rest.split_at_checked(12).ok_or(Error::Malformed)?;
        let header = &blob[..MAGIC.len() + 2 + wlen];
        let key = self.0.unwrap(wrapped)?;
        let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| Error::Malformed)?;
        let mut buf = ct.to_vec();
        let plain = aead(&key)?
            .open_in_place(nonce, Aad::from(header), &mut buf)
            .map_err(|_| Error::Malformed)?;
        Ok(plain.to_vec())
    }

    fn name(&self) -> &'static str {
        self.0.name()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// XORs with a byte: stands in for hardware.
    struct Xor(u8);
    impl KeyWrap for Xor {
        fn wrap(&mut self, key: &[u8; 32]) -> Result<Vec<u8>, Error> {
            Ok(key.iter().map(|b| b ^ self.0).collect())
        }
        fn unwrap(&mut self, w: &[u8]) -> Result<Vec<u8>, Error> {
            Ok(w.iter().map(|b| b ^ self.0).collect())
        }
        fn name(&self) -> &'static str {
            "xor"
        }
    }

    #[test]
    fn round_trip_and_tamper() {
        let mut s = Envelope(Xor(9));
        let secret = vec![42u8; 500];
        let blob = s.seal(&secret).unwrap();
        assert_eq!(s.unseal(&blob).unwrap(), secret);
        // another device (another wrapping) cannot open it
        assert!(Envelope(Xor(8)).unseal(&blob).is_err());
        // every byte is covered
        for i in 0..blob.len() {
            let mut b = blob.clone();
            b[i] ^= 1;
            assert!(s.unseal(&b).is_err(), "byte {i}");
        }
        assert!(s.unseal(&blob[..blob.len() - 1]).is_err());
        assert!(s.unseal(b"ZTENV1").is_err());
    }
}
