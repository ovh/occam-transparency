//! RFC 9458 (Oblivious HTTP) sections 4.3 and 4.4 over the `hpke` crate:
//! open an Encapsulated Request, seal its Encapsulated Response.
//!
//! # Why this framing is written here
//!
//! CI-ENG-02 asks for a published library for HPKE, OHTTP and Binary HTTP.
//! HPKE (RFC 9180, every cryptographic operation) is the `hpke` crate's and
//! Binary HTTP is `bhttp`'s. The one published Rust OHTTP library, `ohttp`
//! 0.8.0 (Martin Thomson's), supports in its pure-Rust backend only
//! AES-128-GCM and ChaCha20-Poly1305 (`rh/hpke.rs`, `Config::supported`,
//! measured 2026-10-22), not the AES-256-GCM of the suite Q-CI-01 decided,
//! and its other backend is NSS, C. So the framing, about forty lines of
//! byte layout and one key derivation, is here, written to be generic over
//! the suite (its KEM, its KDF, its AEAD), and held three ways: to RFC
//! 9458's Appendix A byte for byte (X25519, HKDF-SHA256, AES-128-GCM), to
//! the `ohttp` crate in both directions on the suites it supports (tests
//! only), and, for the gateway's suite, to `draft-ietf-hpke-pq-05` Appendix
//! A.6 (MLKEM1024-P384, HKDF-SHA384, AES-256-GCM: exactly the one suite)
//! through the same `hpke` calls. Since the suite became post-quantum
//! (X-Wing on 2026-10-24, Q-PQ-1; MLKEM1024-P384 on 2026-12-03,
//! PQ-4-KEM-CI), `ohttp` 0.8.0 could not carry it whole anyway: it has
//! neither KEM.
//!
//! # The layout
//!
//! ```text
//! request  = key_id(1) ‖ kem_id(2) ‖ kdf_id(2) ‖ aead_id(2) ‖ enc(Nenc) ‖ ct
//! info     = "message/bhttp request" ‖ 0x00 ‖ the 7-byte header
//! secret   = context.Export("message/bhttp response", max(Nn, Nk))
//! response = response_nonce(max(Nn, Nk)) ‖ AEAD-Seal(key, nonce, "", plaintext)
//!   prk   = Extract(salt = enc ‖ response_nonce, secret)
//!   key   = Expand(prk, "key", Nk)
//!   nonce = Expand(prk, "nonce", Nn)
//! ```
//!
//! `Extract` and `Expand` are the suite's KDF (RFC 9458 section 4.4):
//! HKDF-SHA384 for the one suite, HKDF-SHA256 for RFC 9458's example.
//!
//! # A streamed response (CI-2d)
//!
//! When the inner request asks `"stream": true`, the response is the chunked
//! response of `draft-ietf-ohai-chunked-ohttp-05` section 6.2, the request
//! staying RFC 9458's known-length one (the decision of 2026-11-12):
//!
//! ```text
//! secret   = context.Export("message/bhttp chunked response", max(Nn, Nk))
//! key, nonce as above, from enc ‖ response_nonce and that secret
//! response = response_nonce ‖ chunk* ‖ final_chunk
//!   chunk       = varint(len(ct)) ‖ Seal(key, nonce XOR counter, "", plaintext), len(ct) >= 1
//!   final_chunk = varint(0) ‖ Seal(key, nonce XOR counter, "final", plaintext)
//! ```
//!
//! The counter starts at 0 and counts every chunk, the final one included;
//! a stream without its final chunk, or with its chunks in another order,
//! does not open. Held to the draft's Appendix A (X25519, AES-128-GCM) byte
//! for byte, and to the SDK's chunked opener on the gateway's suite.

use aes_gcm::aead::{Aead as _, KeyInit as _};
use hpke::{Deserializable as _, Kem as KemTrait};
use rand::Rng as _;
use zeroize::Zeroize as _;

/// The label of a request's HPKE `info`.
pub const REQUEST_LABEL: &[u8] = b"message/bhttp request";
/// The label of the response secret's export.
pub const RESPONSE_LABEL: &[u8] = b"message/bhttp response";
/// The label of a chunked response's secret (`draft-ietf-ohai-chunked-ohttp-05`).
pub const CHUNKED_RESPONSE_LABEL: &[u8] = b"message/bhttp chunked response";
/// The AAD of the final chunk.
pub const FINAL_AAD: &[u8] = b"final";
/// The largest plaintext of one chunk the gateway seals: the draft's 2^14,
/// which every receiver must accept.
pub const MAX_CHUNK: usize = 1 << 14;
/// The request header: `key_id` and three identifiers.
pub const HEADER_LEN: usize = 7;
/// AES-GCM's nonce length.
const NN: usize = 12;

/// The hash of a response's key derivation: the suite's KDF (RFC 9458
/// section 4.4), HKDF-SHA384 for the one suite, HKDF-SHA256 for the RFC's
/// example and the `ohttp` crate's suites.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponseKdf {
    /// HKDF-SHA256, KDF `0x0001`.
    Sha256,
    /// HKDF-SHA384, KDF `0x0002`.
    Sha384,
}

impl ResponseKdf {
    /// The response KDF of the HPKE KDF `kdf_id`, if it is one of the two.
    #[must_use]
    pub const fn of(kdf_id: u16) -> Option<Self> {
        match kdf_id {
            0x0001 => Some(Self::Sha256),
            0x0002 => Some(Self::Sha384),
            _ => None,
        }
    }
}

/// Why a request does not open, or a response cannot be sealed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    /// Shorter than its header and `enc`.
    Truncated,
    /// `enc` is not a point of the KEM.
    Enc,
    /// HPKE refused (decapsulation, or the AEAD's tag).
    Open,
    /// The response key length is not AES-GCM's 16 or 32.
    KeyLength,
    /// The suite's KDF is neither HKDF-SHA256 nor HKDF-SHA384.
    Kdf,
    /// The response AEAD failed.
    Seal,
}

/// HPKE's `info` for a request with this header.
#[must_use]
pub fn info(header: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(REQUEST_LABEL.len() + 1 + header.len());
    out.extend_from_slice(REQUEST_LABEL);
    out.push(0);
    out.extend_from_slice(header);
    out
}

/// What seals the response of one opened request: its exported secret and
/// its `enc`. Used once, then dropped.
pub struct Responder {
    secret: Vec<u8>,
    chunked_secret: Vec<u8>,
    enc: Vec<u8>,
    kdf: ResponseKdf,
}

impl Drop for Responder {
    fn drop(&mut self) {
        self.secret.zeroize();
        self.chunked_secret.zeroize();
    }
}

/// An opened request.
pub struct Opened {
    /// The inner request.
    pub plaintext: Vec<u8>,
    /// The `enc` it carried (the replay memory's key).
    pub enc: Vec<u8>,
    /// What seals its response.
    pub responder: Responder,
}

/// Open `request` with `sk` under the suite `K`, `F`, `A`, the response key
/// `nk` bytes (`Nk` of `A`), the response derived with `F` as well.
///
/// # Errors
///
/// `Kdf`, `Truncated`, `Enc`, `Open`.
pub fn open<K: KemTrait, F: hpke::kdf::Kdf, A: hpke::aead::Aead>(
    sk: &K::PrivateKey,
    request: &[u8],
    enc_len: usize,
    nk: usize,
) -> Result<Opened, FrameError> {
    // `KDF_ID` is the `hpke` crate's own identifier of `F` (public, hidden
    // from its documentation): the response is derived with the same KDF.
    let kdf = ResponseKdf::of(F::KDF_ID).ok_or(FrameError::Kdf)?;
    if request.len() < HEADER_LEN + enc_len {
        return Err(FrameError::Truncated);
    }
    let (header, rest) = request.split_at(HEADER_LEN);
    let (enc, ct) = rest.split_at(enc_len);
    let encapped = K::EncappedKey::from_bytes(enc).map_err(|_| FrameError::Enc)?;
    let mut ctx = hpke::setup_receiver::<A, F, K>(&hpke::OpModeR::Base, sk, &encapped, &info(header))
        .map_err(|_| FrameError::Open)?;
    let plaintext = ctx.open(ct, b"").map_err(|_| FrameError::Open)?;
    let mut secret = vec![0u8; nk.max(NN)];
    ctx.export(RESPONSE_LABEL, &mut secret).map_err(|_| FrameError::Open)?;
    let mut chunked_secret = vec![0u8; nk.max(NN)];
    ctx.export(CHUNKED_RESPONSE_LABEL, &mut chunked_secret).map_err(|_| FrameError::Open)?;
    Ok(Opened {
        plaintext,
        enc: enc.to_vec(),
        responder: Responder {
            secret,
            chunked_secret,
            enc: enc.to_vec(),
            kdf,
        },
    })
}

impl Responder {
    /// Seal `response` with a fresh random `response_nonce`.
    ///
    /// # Errors
    ///
    /// `KeyLength`, `Seal`.
    pub fn seal(&self, response: &[u8]) -> Result<Vec<u8>, FrameError> {
        let mut nonce = vec![0u8; self.secret.len()];
        rand::rand_core::UnwrapErr(rand::rngs::SysRng).fill_bytes(&mut nonce);
        self.seal_with(response, &nonce)
    }

    /// Seal `response` with this `response_nonce` (the vectors' path).
    ///
    /// # Errors
    ///
    /// `KeyLength`, `Seal`.
    pub fn seal_with(&self, response: &[u8], response_nonce: &[u8]) -> Result<Vec<u8>, FrameError> {
        let nk = self.secret.len();
        let (mut key, iv) = response_keys(self.kdf, &self.secret, &self.enc, response_nonce)?;
        let nonce = aes_gcm::Nonce::from(iv);
        let ct = match nk {
            16 => aes_gcm::Aes128Gcm::new_from_slice(&key).map_err(|_| FrameError::Seal)?.encrypt(&nonce, response),
            32 => aes_gcm::Aes256Gcm::new_from_slice(&key).map_err(|_| FrameError::Seal)?.encrypt(&nonce, response),
            _ => return Err(FrameError::KeyLength),
        }
        .map_err(|_| FrameError::Seal)?;
        key.zeroize();
        let mut out = response_nonce.to_vec();
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// The sealer of a chunked response, with a fresh random
    /// `response_nonce`, which [`ChunkSealer::response_nonce`] gives to
    /// send first.
    ///
    /// # Errors
    ///
    /// `KeyLength`, `Seal`.
    pub fn chunked(&self) -> Result<ChunkSealer, FrameError> {
        let mut nonce = vec![0u8; self.chunked_secret.len()];
        rand::rand_core::UnwrapErr(rand::rngs::SysRng).fill_bytes(&mut nonce);
        ChunkSealer::new(self.kdf, &self.chunked_secret, &self.enc, &nonce)
    }

    /// The same with this `response_nonce` (the vectors' path).
    ///
    /// # Errors
    ///
    /// `KeyLength`, `Seal`.
    #[cfg(test)]
    pub fn chunked_with(&self, response_nonce: &[u8]) -> Result<ChunkSealer, FrameError> {
        ChunkSealer::new(self.kdf, &self.chunked_secret, &self.enc, response_nonce)
    }
}

/// RFC 9458 section 4.4's key and nonce, for a whole response and a
/// chunked one alike: the suite's `Extract(enc ‖ response_nonce, secret)`,
/// then "key" (as long as the secret) and "nonce" (Nn).
fn response_keys(kdf: ResponseKdf, secret: &[u8], enc: &[u8], response_nonce: &[u8]) -> Result<(Vec<u8>, [u8; NN]), FrameError> {
    let nk = secret.len();
    if response_nonce.len() != nk {
        return Err(FrameError::KeyLength);
    }
    let mut salt = enc.to_vec();
    salt.extend_from_slice(response_nonce);
    let mut key = vec![0u8; nk];
    let mut iv = [0u8; NN];
    match kdf {
        ResponseKdf::Sha256 => {
            let hk = hkdf::Hkdf::<sha2::Sha256>::new(Some(&salt), secret);
            hk.expand(b"key", &mut key).map_err(|_| FrameError::Seal)?;
            hk.expand(b"nonce", &mut iv).map_err(|_| FrameError::Seal)?;
        }
        ResponseKdf::Sha384 => {
            let hk = hkdf::Hkdf::<sha2::Sha384>::new(Some(&salt), secret);
            hk.expand(b"key", &mut key).map_err(|_| FrameError::Seal)?;
            hk.expand(b"nonce", &mut iv).map_err(|_| FrameError::Seal)?;
        }
    }
    Ok((key, iv))
}

/// The AEAD of a chunked response: AES-128-GCM or AES-256-GCM by key length.
enum ChunkAead {
    A128(Box<aes_gcm::Aes128Gcm>),
    A256(Box<aes_gcm::Aes256Gcm>),
}

/// Seals the chunks of one response, in order (section 6.2 of the draft).
pub struct ChunkSealer {
    aead: ChunkAead,
    nonce: [u8; NN],
    counter: u64,
    response_nonce: Vec<u8>,
    finished: bool,
}

/// `nonce XOR encode(Nn, counter)`.
#[must_use]
pub fn chunk_nonce(base: &[u8; NN], counter: u64) -> [u8; NN] {
    let mut out = *base;
    for (o, c) in out[NN - 8..].iter_mut().zip(counter.to_be_bytes()) {
        *o ^= c;
    }
    out
}

/// A QUIC variable-length integer (RFC 9000 section 16), shortest form.
#[must_use]
pub fn varint(n: u64) -> Vec<u8> {
    if n < 0x40 {
        vec![u8::try_from(n).unwrap_or(0)]
    } else if n < 0x4000 {
        (0x4000 | u16::try_from(n).unwrap_or(0)).to_be_bytes().to_vec()
    } else if n < 0x4000_0000 {
        (0x8000_0000 | u32::try_from(n).unwrap_or(0)).to_be_bytes().to_vec()
    } else {
        (0xc000_0000_0000_0000 | n).to_be_bytes().to_vec()
    }
}

impl ChunkSealer {
    /// From the suite's response KDF, an exported chunked secret, the
    /// request's `enc` and the response nonce (as long as the secret).
    ///
    /// # Errors
    ///
    /// `KeyLength`, `Seal`.
    pub fn new(kdf: ResponseKdf, secret: &[u8], enc: &[u8], response_nonce: &[u8]) -> Result<Self, FrameError> {
        let (mut key, nonce) = response_keys(kdf, secret, enc, response_nonce)?;
        let aead = match secret.len() {
            16 => ChunkAead::A128(Box::new(aes_gcm::Aes128Gcm::new_from_slice(&key).map_err(|_| FrameError::Seal)?)),
            32 => ChunkAead::A256(Box::new(aes_gcm::Aes256Gcm::new_from_slice(&key).map_err(|_| FrameError::Seal)?)),
            _ => return Err(FrameError::KeyLength),
        };
        key.zeroize();
        Ok(Self {
            aead,
            nonce,
            counter: 0,
            response_nonce: response_nonce.to_vec(),
            finished: false,
        })
    }

    /// The response nonce, the first bytes of the response.
    #[must_use]
    pub fn response_nonce(&self) -> &[u8] {
        &self.response_nonce
    }

    /// The chunks sealed so far.
    #[must_use]
    pub const fn count(&self) -> u64 {
        self.counter
    }

    /// One chunk: `varint(len) ‖ ct`, or for the final one `0x00 ‖ ct`
    /// sealed with the AAD `"final"`. Nothing may follow a final chunk.
    ///
    /// # Errors
    ///
    /// `Seal`, after the final chunk or when the AEAD fails.
    pub fn seal(&mut self, plaintext: &[u8], last: bool) -> Result<Vec<u8>, FrameError> {
        use aes_gcm::aead::Payload;
        if self.finished {
            return Err(FrameError::Seal);
        }
        let nonce = aes_gcm::Nonce::from(chunk_nonce(&self.nonce, self.counter));
        let payload = Payload {
            msg: plaintext,
            aad: if last { FINAL_AAD } else { b"" },
        };
        let ct = match &self.aead {
            ChunkAead::A128(a) => a.encrypt(&nonce, payload),
            ChunkAead::A256(a) => a.encrypt(&nonce, payload),
        }
        .map_err(|_| FrameError::Seal)?;
        self.counter = self.counter.checked_add(1).ok_or(FrameError::Seal)?;
        let mut out = if last {
            self.finished = true;
            vec![0]
        } else {
            varint(u64::try_from(ct.len()).map_err(|_| FrameError::Seal)?)
        };
        out.extend_from_slice(&ct);
        Ok(out)
    }
}

#[cfg(test)]
mod tests;
