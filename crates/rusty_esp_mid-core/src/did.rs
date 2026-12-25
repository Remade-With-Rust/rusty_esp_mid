//! `did:mata` — the self-certifying identifier.
//!
//! `did:mata:<base58btc of the 33-byte SEC1-compressed P-256 public key>`,
//! exactly as `mid-verify::keys` defines it (v0: no multicodec prefix). The
//! multibase form used in verification methods is `z<same base58>`.
//!
//! Everything here works without `alloc`: encoding writes into a caller
//! buffer, parsing decodes into a fixed array.

use core::fmt;

use p256::ecdsa::VerifyingKey;
use rusty_esp_core::error::{Error, Result};

/// The DID method prefix.
pub const DID_PREFIX: &str = "did:mata:";

/// Length of a SEC1-compressed P-256 public key.
pub const PUBKEY_LEN: usize = 33;

/// Base58 of 33 bytes is at most 46 characters (ceil(33 · log(256) / log(58))).
pub const MAX_BASE58_LEN: usize = 46;

/// Longest `did:mata:…` string this crate produces.
pub const MAX_DID_LEN: usize = DID_PREFIX.len() + MAX_BASE58_LEN;

/// Longest multibase `z…` string this crate produces.
pub const MAX_MULTIBASE_LEN: usize = 1 + MAX_BASE58_LEN;

/// A `did:mata` identity: the compressed public key, validated on the curve.
///
/// The point it decodes to is kept beside it: validating the compressed key
/// computes the point's y (a square root in the field), and
/// [`Self::verifying_key`] would otherwise compute it again. It is a function
/// of `pubkey`, so equality and hashing look at `pubkey` alone.
#[derive(Clone, Copy)]
pub struct Did {
    pubkey: [u8; PUBKEY_LEN],
    key: VerifyingKey,
}

impl PartialEq for Did {
    fn eq(&self, other: &Self) -> bool {
        self.pubkey == other.pubkey
    }
}

impl Eq for Did {}

impl core::hash::Hash for Did {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.pubkey.hash(state);
    }
}

impl Did {
    /// From a 33-byte SEC1-compressed public key. Rejects anything that is
    /// not a valid, non-identity point.
    pub fn from_pubkey(sec1_compressed: &[u8]) -> Result<Self> {
        let pubkey: [u8; PUBKEY_LEN] = sec1_compressed
            .try_into()
            .map_err(|_| Error::InvalidFormat)?;
        if pubkey[0] != 0x02 && pubkey[0] != 0x03 {
            return Err(Error::InvalidFormat);
        }
        let key = VerifyingKey::from_sec1_bytes(&pubkey).map_err(|_| Error::Crypto)?;
        Ok(Did { pubkey, key })
    }

    /// From a verifying key.
    #[must_use]
    pub fn from_verifying_key(key: &VerifyingKey) -> Self {
        let point = key.to_encoded_point(true);
        let mut pubkey = [0u8; PUBKEY_LEN];
        pubkey.copy_from_slice(point.as_bytes());
        Did { pubkey, key: *key }
    }

    /// From a 65-byte SEC1-uncompressed key; checks that the point is on the
    /// curve. The compressed key is read off the bytes, which hold all of it.
    pub(crate) fn from_uncompressed(sec1: &[u8]) -> Result<Self> {
        let sec1: &[u8; 65] = sec1.try_into().map_err(|_| Error::InvalidFormat)?;
        let key = VerifyingKey::from_sec1_bytes(sec1).map_err(|_| Error::Crypto)?;
        let mut pubkey = [0u8; PUBKEY_LEN];
        pubkey.copy_from_slice(&sec1[..PUBKEY_LEN]);
        // SEC1: 2 for an even y, 3 for an odd one
        pubkey[0] = 0x02 | (sec1[64] & 1);
        Ok(Did { pubkey, key })
    }

    /// The verifying key this identity is, as it was decoded and checked to be
    /// on the curve when the identity was built.
    pub(crate) const fn verifying_key(&self) -> &VerifyingKey {
        &self.key
    }

    /// The 33-byte SEC1-compressed public key.
    #[must_use]
    pub fn pubkey(&self) -> &[u8; PUBKEY_LEN] {
        &self.pubkey
    }

    /// Write `did:mata:<base58>` into `out`; returns the string written.
    pub fn write<'o>(&self, out: &'o mut [u8]) -> Result<&'o str> {
        write_with_prefix(DID_PREFIX.as_bytes(), &self.pubkey, out)
    }

    /// Write the multibase form `z<base58>` into `out`; returns the string written.
    pub fn write_multibase<'o>(&self, out: &'o mut [u8]) -> Result<&'o str> {
        write_with_prefix(b"z", &self.pubkey, out)
    }

    /// Parse `did:mata:<base58>`. Legacy UUID-shaped DIDs are rejected: a
    /// device only ever talks to key-derived identities.
    pub fn parse(did: &str) -> Result<Self> {
        let suffix = did.strip_prefix(DID_PREFIX).ok_or(Error::InvalidFormat)?;
        Self::from_base58(suffix)
    }

    /// Parse the multibase form `z<base58>`.
    pub fn parse_multibase(mb: &str) -> Result<Self> {
        let suffix = mb.strip_prefix('z').ok_or(Error::InvalidFormat)?;
        Self::from_base58(suffix)
    }

    fn from_base58(suffix: &str) -> Result<Self> {
        if suffix.is_empty() || suffix.len() > MAX_BASE58_LEN {
            return Err(Error::InvalidFormat);
        }
        Self::from_pubkey(&base58_decode(suffix.as_bytes()).ok_or(Error::InvalidFormat)?)
    }

    /// `did:mata:<base58>` as an owned string.
    #[cfg(feature = "alloc")]
    #[must_use]
    pub fn to_did_string(&self) -> alloc::string::String {
        let mut buf = [0u8; MAX_DID_LEN];
        let s = self
            .write(&mut buf)
            .expect("buffer sized for the longest DID");
        alloc::string::String::from(s)
    }

    /// `z<base58>` as an owned string.
    #[cfg(feature = "alloc")]
    #[must_use]
    pub fn to_multibase_string(&self) -> alloc::string::String {
        let mut buf = [0u8; MAX_MULTIBASE_LEN];
        let s = self
            .write_multibase(&mut buf)
            .expect("buffer sized for the longest multibase key");
        alloc::string::String::from(s)
    }
}

fn write_with_prefix<'o>(
    prefix: &[u8],
    bytes: &[u8; PUBKEY_LEN],
    out: &'o mut [u8],
) -> Result<&'o str> {
    let needed_min = prefix.len() + 1;
    if out.len() < needed_min {
        return Err(Error::BufferTooSmall { needed: needed_min });
    }
    out[..prefix.len()].copy_from_slice(prefix);
    let n = base58_encode(bytes, &mut out[prefix.len()..]).ok_or(Error::BufferTooSmall {
        needed: prefix.len() + MAX_BASE58_LEN,
    })?;
    let end = prefix.len() + n;
    core::str::from_utf8(&out[..end]).map_err(|_| Error::Corrupt)
}

/// The base58btc digits.
const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/// Base58btc of a compressed key into `out`; the length, or `None` when it
/// does not fit. The digits are worked out four at a time: a limb below
/// 58^4 times 256 plus a carry still fits a `u32`, so the same long division
/// a digit-at-a-time encoder does takes a quarter of the steps.
// Kept out of line: inlined, its large frame comes to its callers, and at
// opt-level "z" LLVM then shares their prologues with the field arithmetic.
#[inline(never)]
fn base58_encode(bytes: &[u8; PUBKEY_LEN], out: &mut [u8]) -> Option<usize> {
    const LIMB: u32 = 58 * 58 * 58 * 58;
    // least significant first; 12 limbs hold 48 digits, 33 bytes need 46
    let mut limbs = [0u32; 12];
    let mut used = 0;
    for &b in bytes {
        let mut carry = u32::from(b);
        for limb in &mut limbs[..used] {
            carry += *limb << 8;
            *limb = carry % LIMB;
            carry /= LIMB;
        }
        if carry > 0 {
            *limbs.get_mut(used)? = carry;
            used += 1;
        }
    }
    // a leading zero byte is a leading '1'
    let zeros = bytes.iter().take_while(|&&b| b == 0).count();
    let mut digits = [ALPHABET[0]; 48];
    for (four, &limb) in digits.rchunks_exact_mut(4).zip(&limbs[..used]) {
        let mut rest = limb;
        for d in four.iter_mut().rev() {
            *d = ALPHABET[(rest % 58) as usize];
            rest /= 58;
        }
    }
    let blank = digits.iter().take_while(|&&d| d == ALPHABET[0]).count();
    let start = blank.checked_sub(zeros)?;
    let text = &digits[start..];
    out.get_mut(..text.len())?.copy_from_slice(text);
    Some(text.len())
}

/// A digit's value by its ASCII code; `0xFF` for what is not a digit.
const DIGIT: [u8; 128] = {
    let mut t = [0xFF; 128];
    let mut i = 0;
    while i < ALPHABET.len() {
        t[ALPHABET[i] as usize] = i as u8;
        i += 1;
    }
    t
};

/// The 33 bytes that at most [`MAX_BASE58_LEN`] base58btc digits stand for,
/// or `None` when a byte is not a digit or the value is not 33 bytes long.
/// Five digits at a time into 32-bit limbs.
// Out of line for the reason the encoder is.
#[inline(never)]
fn base58_decode(text: &[u8]) -> Option<[u8; PUBKEY_LEN]> {
    if text.len() > MAX_BASE58_LEN {
        return None;
    }
    // least significant first; 58^46 is below 2^270
    let mut limbs = [0u32; 9];
    let mut used = 0;
    for five in text.chunks(5) {
        let (mut value, mut scale) = (0u32, 1u32);
        for &c in five {
            let d = *DIGIT.get(usize::from(c))?;
            if d == 0xFF {
                return None;
            }
            value = value * 58 + u32::from(d);
            scale *= 58;
        }
        let mut carry = value;
        for limb in &mut limbs[..used] {
            let wide = u64::from(*limb) * u64::from(scale) + u64::from(carry);
            *limb = wide as u32;
            carry = (wide >> 32) as u32;
        }
        if carry > 0 {
            *limbs.get_mut(used)? = carry;
            used += 1;
        }
    }
    let mut wide = [0u8; 36];
    for (four, limb) in wide.rchunks_exact_mut(4).zip(&limbs) {
        four.copy_from_slice(&limb.to_be_bytes());
    }
    // each leading '1' is a leading zero byte, and the length counts both
    let ones = text.iter().take_while(|&&c| c == ALPHABET[0]).count();
    let blank = wide.iter().take_while(|&&b| b == 0).count();
    if ones + wide.len() - blank != PUBKEY_LEN {
        return None;
    }
    wide[wide.len() - PUBKEY_LEN..].try_into().ok()
}

impl fmt::Debug for Did {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl fmt::Display for Did {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut buf = [0u8; MAX_DID_LEN];
        match self.write(&mut buf) {
            Ok(s) => f.write_str(s),
            Err(_) => f.write_str("did:mata:<invalid>"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::key::DeviceKey;

    fn did() -> Did {
        DeviceKey::from_seed_for_tests("did-tests", "dev").did()
    }

    #[test]
    fn write_and_parse_round_trip() {
        let d = did();
        let mut buf = [0u8; MAX_DID_LEN];
        let s = d.write(&mut buf).unwrap();
        assert!(s.starts_with(DID_PREFIX));
        assert_eq!(Did::parse(s).unwrap(), d);
        let mut mb = [0u8; MAX_MULTIBASE_LEN];
        let m = d.write_multibase(&mut mb).unwrap();
        assert!(m.starts_with('z'));
        assert_eq!(Did::parse_multibase(m).unwrap(), d);
    }

    #[test]
    fn rejects_bad_inputs() {
        assert_eq!(Did::parse("did:key:zabc"), Err(Error::InvalidFormat));
        assert_eq!(
            Did::parse("did:mata:550e8400-e29b-41d4-a716-446655440000"),
            Err(Error::InvalidFormat)
        );
        assert_eq!(Did::parse("did:mata:abc"), Err(Error::InvalidFormat));
        assert_eq!(Did::from_pubkey(&[0x04; 33]), Err(Error::InvalidFormat));
        assert_eq!(Did::from_pubkey(&[0x02; 32]), Err(Error::InvalidFormat));
        // Right tag, wrong x: not on the curve for this x with overwhelming odds.
        let mut bad = [0xFFu8; 33];
        bad[0] = 0x02;
        assert!(matches!(
            Did::from_pubkey(&bad),
            Err(Error::Crypto) | Err(Error::InvalidFormat)
        ));
    }

    #[test]
    fn the_kept_point_is_the_compressed_keys_own() {
        for seed in 0..64 {
            let k = DeviceKey::from_seed_for_tests(&std::format!("y-{seed}"), "dev");
            let compressed = k.verifying_key().to_encoded_point(true);
            for d in [
                k.did(),
                Did::from_pubkey(compressed.as_bytes()).unwrap(),
                Did::parse(&k.did().to_did_string()).unwrap(),
                Did::from_verifying_key(k.verifying_key()),
                Did::from_uncompressed(&k.pubkey_sec1_uncompressed()).unwrap(),
            ] {
                assert_eq!(d.pubkey()[..], compressed.as_bytes()[..]);
                assert_eq!(d.verifying_key(), k.verifying_key());
                assert_eq!(
                    *d.verifying_key(),
                    VerifyingKey::from_sec1_bytes(d.pubkey()).unwrap()
                );
                assert_eq!(d, k.did());
            }
            // off the curve, the wrong tag, the wrong length
            let sec1 = k.pubkey_sec1_uncompressed();
            let mut off = sec1;
            off[64] ^= 1;
            assert_eq!(Did::from_uncompressed(&off), Err(Error::Crypto));
            let mut tag = sec1;
            tag[0] = 0x02;
            assert_eq!(Did::from_uncompressed(&tag), Err(Error::Crypto));
            assert_eq!(
                Did::from_uncompressed(&sec1[..64]),
                Err(Error::InvalidFormat)
            );
            assert_eq!(
                Did::from_uncompressed(compressed.as_bytes()),
                Err(Error::InvalidFormat)
            );
        }
    }

    /// xorshift64*, the same inputs on every machine.
    fn fill(state: &mut u64, out: &mut [u8]) {
        for b in out {
            *state ^= *state >> 12;
            *state ^= *state << 25;
            *state ^= *state >> 27;
            *b = (state.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 56) as u8;
        }
    }

    #[test]
    fn the_encoder_is_bs58s() {
        let mut state = 0x9E37_79B9_7F4A_7C15;
        for i in 0..40_000usize {
            let mut key = [0u8; PUBKEY_LEN];
            fill(&mut state, &mut key);
            match i % 8 {
                0 => key[..i / 8 % 34].fill(0),
                1 => key[i / 8 % 33..].fill(0),
                2 => key[..i / 8 % 34].fill(0xFF),
                3 => key = [(i / 8) as u8; PUBKEY_LEN],
                _ => key[0] = 2 | (key[0] & 1),
            }
            let want = bs58::encode(&key).into_string();
            let mut out = [0u8; 64];
            let n = base58_encode(&key, &mut out).unwrap();
            assert_eq!(&out[..n], want.as_bytes(), "{key:02x?}");
            // it fits exactly, and one byte less is refused
            assert_eq!(base58_encode(&key, &mut out[..n]), Some(n));
            assert_eq!(base58_encode(&key, &mut out[..n - 1]), None);
        }
    }

    /// The decoder this one replaced.
    fn by_bs58(text: &str) -> Option<[u8; PUBKEY_LEN]> {
        let mut buf = [0u8; PUBKEY_LEN + 1];
        let n = bs58::decode(text).onto(&mut buf[..]).ok()?;
        buf[..n].try_into().ok()
    }

    #[test]
    fn the_decoder_is_bs58s() {
        let mut state = 0xD1B5_4A32_D192_ED03;
        let (mut taken, mut refused) = (0, 0);
        for i in 0..60_000usize {
            let mut raw = [0u8; 46];
            fill(&mut state, &mut raw);
            let mut key: [u8; PUBKEY_LEN] = raw[..PUBKEY_LEN].try_into().unwrap();
            let text: std::string::String = match i % 6 {
                // keys, and keys with leading zeros
                0 => bs58::encode(&key).into_string(),
                1 => {
                    key[..i / 6 % 34].fill(0);
                    bs58::encode(&key).into_string()
                }
                // 1 to 35 bytes of anything
                2 => bs58::encode(&raw[..1 + i / 6 % 35]).into_string(),
                // digits of any length up to the longest taken
                3 => raw[..1 + i / 6 % 46]
                    .iter()
                    .map(|b| char::from(ALPHABET[usize::from(*b) % 58]))
                    .collect(),
                // a key with one character changed to any ASCII one
                4 => {
                    let mut t = bs58::encode(&key).into_vec();
                    let at = usize::from(raw[40]) % t.len();
                    t[at] = raw[41] & 0x7F;
                    std::string::String::from_utf8(t).unwrap()
                }
                // the edges: all '1', all 'z', not ASCII
                _ => match i / 6 % 3 {
                    0 => "1".repeat(1 + i / 18 % 46),
                    1 => "z".repeat(1 + i / 18 % 46),
                    _ => std::format!("{}\u{e9}", "2".repeat(i / 18 % 44)),
                },
            };
            let want = if text.len() > MAX_BASE58_LEN {
                None
            } else {
                by_bs58(&text)
            };
            assert_eq!(base58_decode(text.as_bytes()), want, "{text}");
            if want.is_some() {
                taken += 1
            } else {
                refused += 1
            }
        }
        assert!(taken > 10_000 && refused > 10_000, "{taken} {refused}");
    }

    #[test]
    fn small_buffer_is_reported() {
        let d = did();
        let mut buf = [0u8; 12];
        assert!(matches!(
            d.write(&mut buf),
            Err(Error::BufferTooSmall { .. })
        ));
    }

    #[test]
    fn display_matches_write() {
        let d = did();
        let mut buf = [0u8; MAX_DID_LEN];
        let s = d.write(&mut buf).unwrap();
        assert_eq!(std::format!("{d}"), s);
    }
}
