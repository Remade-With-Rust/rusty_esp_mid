//! **An adoption delivered with the settings** — the owner's grant written
//! on the cable alongside the network, taken into the device's identity at
//! boot, before any network starts.
//!
//! A deployer writes `adopt` (opaque bytes, at most [`ADOPT_MAX`]) into the
//! settings namespace. At boot [`apply`] reads it and, whatever happens to
//! it, removes it from the settings, so a later reflash of the settings slot
//! can neither replay it nor leave it to be read twice:
//!
//! - **Accepted**: the container is stored verbatim in the identity store
//!   (`mid.adopt`, its kind in `mid.adopt.kind`), the owner pinned
//!   (`mid.owner`, an [`OwnerPin`]), and the pin marked **provisional**
//!   (`mid.owner.prov`) when the check was structural only.
//! - **Rehomed**: a pin already exists and the adoption is from the same
//!   owner with a roster version at least the pinned one — the grant is
//!   replaced, as `Adoption::accept`'s trust on first use allows.
//! - **Refused**: malformed, for another device, or from a different owner
//!   than the one pinned. Never silently rebound; the caller logs the reason.
//!
//! The one kind accepted here is [`KIND_MATA_STATEMENT`]: a wallet's signed
//! statement, as the UTF-8 JSON container `{"content": <text>, "jws":
//! <compact JWS>}`. Its check here is **structural**: the JWS header is
//! `{"alg":"ES256","typ":"JWT"}`, its payload's `context` is
//! [`STATEMENT_CONTEXT`] and its `content_hash` is base64url(sha256(content));
//! the content is `{"v":1, "device_did", "owner_did", "roster_version",
//! "caps", "iat", "exp", "name"?}` with `device_did` this device and
//! `owner_did` equal to the payload's `iss` (the owner's genesis DID); the
//! pin is the key that DID names. The signature and roster chain are not
//! verified here — that is the statement verifier's, once a `no_std`
//! mid-verify exists; until then the pin is provisional, and the first boot
//! with the verifier re-checks the stored container and drops the pin if it
//! fails. The settings arrive only over the cable, and the hub verifies the
//! signature in full before it treats anyone as the owner.
//!
//! **Giving the device away** is [`forget`]: the grant, the pin and its mark
//! go, the device key stays, so the next owner adopts the same DID as a
//! first adoption. Only a hand on the device asks for it (the firmware's
//! button), never a message.

use alloc::borrow::Cow;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rusty_esp_core::error::{Error, Result};
use rusty_esp_core::hal::Kv;
use serde::de::{DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};

use crate::adoption::{KV_ADOPTION, KV_OWNER_PIN, OwnerPin};
use crate::did::Did;
use crate::status::KIND_MATA_STATEMENT;

/// The settings key the adoption is delivered in.
pub const SETTINGS_ADOPT: &str = "adopt";

/// The largest adoption accepted from the settings, in bytes (espino's
/// `ADOPT_MAX`).
pub const ADOPT_MAX: usize = 8 * 1024;

/// The identity key holding the stored adoption's kind.
pub const KV_ADOPTION_KIND: &str = "mid.adopt.kind";

/// The identity key marking the owner pin provisional (one byte, 1): taken
/// on a structural check, to be re-verified once the signature can be.
pub const KV_PIN_PROVISIONAL: &str = "mid.owner.prov";

/// The statement context an adoption is signed under.
pub const STATEMENT_CONTEXT: &str = "janus-adoption-v1";

/// What a boot did with the settings' adoption.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// No adoption in the settings.
    Nothing,
    /// The device took its first owner.
    Adopted {
        /// The owner's genesis DID.
        owner_did: String,
        /// The roster version pinned.
        roster_version: u32,
        /// Taken on a structural check only.
        provisional: bool,
    },
    /// The pinned owner's newer grant replaced the stored one.
    Rehomed {
        /// The owner's genesis DID.
        owner_did: String,
        /// The roster version now pinned.
        roster_version: u32,
        /// Taken on a structural check only.
        provisional: bool,
    },
    /// Not taken, and removed from the settings; why, for the log.
    Refused(&'static str),
}

/// A statement container that passed the structural check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checked {
    /// The owner's genesis DID (`content.owner_did` = the payload's `iss`).
    pub owner_did: String,
    /// The pin to store.
    pub pin: OwnerPin,
}

/// One field of a JSON object, as far as a statement asks: its text, its
/// whole number, or neither.
#[derive(Debug, Default)]
enum Field<'a> {
    #[default]
    Other,
    Text(Cow<'a, str>),
    Count(u64),
}

impl Field<'_> {
    fn text(&self) -> Option<&str> {
        match self {
            Field::Text(t) => Some(t),
            _ => None,
        }
    }

    fn count(&self) -> Option<u64> {
        match self {
            Field::Count(n) => Some(*n),
            _ => None,
        }
    }
}

/// The fields `keys` of the JSON object `json`, without building the rest of
/// it. The whole document is still parsed, by the calls that parse it into a
/// `serde_json::Value`, so exactly the documents that are not JSON are
/// refused. As there: the last of two equal keys is the one taken, and a
/// document that is not an object has no fields.
fn pick<'de, const N: usize>(
    json: &'de str,
    keys: [&str; N],
) -> serde_json::Result<[Field<'de>; N]> {
    let mut de = serde_json::Deserializer::from_str(json);
    let mut found = core::array::from_fn(|_| Field::Other);
    Top {
        keys: &keys,
        found: &mut found,
    }
    .deserialize(&mut de)?;
    de.end()?;
    Ok(found)
}

/// [`pick`] from bytes. They are checked to be UTF-8 once, whole, rather
/// than again at every string in them; a document that is not is not JSON.
fn pick_utf8<'de, const N: usize>(json: &'de [u8], keys: [&str; N]) -> Option<[Field<'de>; N]> {
    pick(core::str::from_utf8(json).ok()?, keys).ok()
}

/// The document itself: its object's wanted fields go to `found`.
struct Top<'k, 'de> {
    keys: &'k [&'k str],
    found: &'k mut [Field<'de>],
}

/// A value inside it: kept when it is one asked for, parsed and dropped
/// when not.
struct Inner {
    keep: bool,
}

/// Which of the keys asked for a key is.
struct Which<'k>(&'k [&'k str]);

impl<'de> DeserializeSeed<'de> for Top<'_, 'de> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> core::result::Result<(), D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> DeserializeSeed<'de> for Inner {
    type Value = Field<'de>;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> core::result::Result<Field<'de>, D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> DeserializeSeed<'de> for Which<'_> {
    type Value = Option<usize>;
    fn deserialize<D: Deserializer<'de>>(
        self,
        d: D,
    ) -> core::result::Result<Option<usize>, D::Error> {
        d.deserialize_str(self)
    }
}

impl<'de> Visitor<'de> for Which<'_> {
    type Value = Option<usize>;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a key")
    }
    fn visit_str<E>(self, key: &str) -> core::result::Result<Option<usize>, E> {
        Ok(self.0.iter().position(|k| *k == key))
    }
}

impl<'de> Visitor<'de> for Top<'_, 'de> {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }
    fn visit_bool<E>(self, _: bool) -> core::result::Result<(), E> {
        Ok(())
    }
    fn visit_i64<E>(self, _: i64) -> core::result::Result<(), E> {
        Ok(())
    }
    fn visit_u64<E>(self, _: u64) -> core::result::Result<(), E> {
        Ok(())
    }
    fn visit_f64<E>(self, _: f64) -> core::result::Result<(), E> {
        Ok(())
    }
    fn visit_str<E>(self, _: &str) -> core::result::Result<(), E> {
        Ok(())
    }
    fn visit_unit<E>(self) -> core::result::Result<(), E> {
        Ok(())
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> core::result::Result<(), A::Error> {
        while seq.next_element_seed(Inner { keep: false })?.is_some() {}
        Ok(())
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> core::result::Result<(), A::Error> {
        while let Some(which) = map.next_key_seed(Which(self.keys))? {
            let field = map.next_value_seed(Inner {
                keep: which.is_some(),
            })?;
            if let Some(slot) = which.and_then(|i| self.found.get_mut(i)) {
                *slot = field;
            }
        }
        Ok(())
    }
}

impl<'de> Visitor<'de> for Inner {
    type Value = Field<'de>;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }
    fn visit_bool<E>(self, _: bool) -> core::result::Result<Field<'de>, E> {
        Ok(Field::Other)
    }
    fn visit_i64<E>(self, v: i64) -> core::result::Result<Field<'de>, E> {
        Ok(u64::try_from(v).map_or(Field::Other, Field::Count))
    }
    fn visit_u64<E>(self, v: u64) -> core::result::Result<Field<'de>, E> {
        Ok(Field::Count(v))
    }
    fn visit_f64<E>(self, _: f64) -> core::result::Result<Field<'de>, E> {
        Ok(Field::Other)
    }
    fn visit_borrowed_str<E>(self, v: &'de str) -> core::result::Result<Field<'de>, E> {
        Ok(Field::Text(Cow::Borrowed(v)))
    }
    fn visit_str<E>(self, v: &str) -> core::result::Result<Field<'de>, E> {
        Ok(if self.keep {
            Field::Text(Cow::Owned(v.into()))
        } else {
            Field::Other
        })
    }
    fn visit_unit<E>(self) -> core::result::Result<Field<'de>, E> {
        Ok(Field::Other)
    }
    fn visit_seq<A: SeqAccess<'de>>(
        self,
        mut seq: A,
    ) -> core::result::Result<Field<'de>, A::Error> {
        while seq.next_element_seed(Inner { keep: false })?.is_some() {}
        Ok(Field::Other)
    }
    fn visit_map<A: MapAccess<'de>>(
        self,
        mut map: A,
    ) -> core::result::Result<Field<'de>, A::Error> {
        while map.next_key_seed(Which(&[]))?.is_some() {
            map.next_value_seed(Inner { keep: false })?;
        }
        Ok(Field::Other)
    }
}

fn b64(part: &str) -> Result<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(part)
        .map_err(|_| Error::InvalidFormat)
}

/// The structural check of a `mata-statement-v1` container for `my_did`.
pub fn check_statement(
    container: &[u8],
    my_did: &str,
) -> core::result::Result<Checked, &'static str> {
    let [content, jws] =
        pick_utf8(container, ["content", "jws"]).ok_or("the container is not JSON")?;
    let content = content.text().ok_or("the container has no content text")?;
    let jws = jws.text().ok_or("the container has no jws text")?;

    let mut parts = jws.split('.');
    let (Some(h), Some(p), Some(s), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err("the jws is not three parts");
    };
    let header = b64(h).map_err(|_| "the jws header is not base64url")?;
    let [alg, typ] = pick_utf8(&header, ["alg", "typ"]).ok_or("the jws header is not JSON")?;
    if alg.text() != Some("ES256") || typ.text() != Some("JWT") {
        return Err("the jws header is not ES256/JWT");
    }
    if b64(s).map(|sig| sig.len()) != Ok(64) {
        return Err("the jws signature is not 64 bytes");
    }
    let payload = b64(p).map_err(|_| "the jws payload is not base64url")?;
    let [context, iss, declared] = pick_utf8(&payload, ["context", "iss", "content_hash"])
        .ok_or("the jws payload is not JSON")?;
    if context.text() != Some(STATEMENT_CONTEXT) {
        return Err("the statement's context is not janus-adoption-v1");
    }
    let iss = iss.text().ok_or("the statement has no iss")?;
    let declared = declared.text().ok_or("the statement has no content_hash")?;
    if declared != URL_SAFE_NO_PAD.encode(crate::sha256(content.as_bytes())) {
        return Err("the content_hash does not match the content");
    }

    let [v, device_did, owner_did, roster_version] =
        pick(content, ["v", "device_did", "owner_did", "roster_version"])
            .map_err(|_| "the content is not JSON")?;
    if v.count() != Some(1) {
        return Err("the content is not version 1");
    }
    if device_did.text() != Some(my_did) {
        return Err("the adoption is for another device");
    }
    let owner_did = owner_did.text().ok_or("the content has no owner_did")?;
    if owner_did != iss {
        return Err("the content's owner is not the statement's issuer");
    }
    let roster_version = roster_version
        .count()
        .and_then(|v| u32::try_from(v).ok())
        .ok_or("the content has no roster_version")?;
    let owner = Did::parse(owner_did).map_err(|_| "the owner is not a key did:mata")?;
    Ok(Checked {
        owner_did: owner_did.into(),
        pin: OwnerPin {
            genesis_pubkey: *owner.pubkey(),
            roster_version,
        },
    })
}

/// The value of `key`, in a buffer of its own size: asked for its length
/// first, so an absent key costs no buffer at all and a present one no more
/// than it is. Longer than `max` is `BufferTooSmall`, as it is for a caller
/// that offers `max` bytes.
fn get_sized<K: Kv + ?Sized>(kv: &K, key: &str, max: usize) -> Result<Option<Vec<u8>>> {
    let needed = match kv.get(key, &mut []) {
        Ok(None) => return Ok(None),
        Ok(Some(_)) => 0,
        Err(Error::BufferTooSmall { needed }) => needed,
        Err(e) => return Err(e),
    };
    if needed > max {
        return Err(Error::BufferTooSmall { needed });
    }
    let mut value = vec![0u8; needed];
    Ok(kv.get(key, &mut value)?.map(|n| {
        value.truncate(n);
        value
    }))
}

fn stored_pin<I: Kv + ?Sized>(identity: &I) -> Result<Option<OwnerPin>> {
    let mut buf = [0u8; OwnerPin::LEN];
    match identity.get(KV_OWNER_PIN, &mut buf)? {
        Some(n) if n == OwnerPin::LEN => Ok(Some(OwnerPin::decode(&buf)?)),
        Some(_) => Err(Error::Corrupt),
        None => Ok(None),
    }
}

/// The adoption the identity store holds, as `/v1/status` presents it
/// ([`Stored::as_status`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stored {
    /// The owner the device accepted.
    pub owner_did: String,
    /// [`KIND_MATA_STATEMENT`] or [`crate::status::KIND_ADOPTION_V1`].
    pub kind: &'static str,
    /// The stored bytes: the statement container, or the v1 envelope.
    pub bytes: Vec<u8>,
    /// The pin was taken on a structural check only ([`KV_PIN_PROVISIONAL`]).
    /// Never of a v1 envelope: its signature was verified before it was stored.
    pub provisional: bool,
}

impl Stored {
    /// As the status document takes it.
    #[must_use]
    pub fn as_status(&self) -> crate::status::Adoption<'_> {
        crate::status::Adoption {
            owner_did: &self.owner_did,
            kind: self.kind,
            bytes: &self.bytes,
        }
    }
}

/// The adoption in `identity`, if it holds one for `my_did`: a statement
/// [`apply`] stored (its kind key says so), or a v1 envelope stored by the
/// mesh's adoption or the setup session. Those write no kind key and may not
/// remove the kind or the provisional mark a statement left, so bytes that
/// begin as an envelope does are read as one, with a verified pin, whatever
/// those keys say; no JSON begins that way. Bytes
/// that parse as neither, or that name another device, are not presented:
/// `None`.
pub fn stored<I: Kv + ?Sized>(identity: &I, my_did: &str) -> Result<Option<Stored>> {
    let bytes = match get_sized(identity, KV_ADOPTION, ADOPT_MAX) {
        Ok(Some(b)) => b,
        Ok(None) | Err(Error::BufferTooSmall { .. }) => return Ok(None),
        Err(e) => return Err(e),
    };
    let mut kind = [0u8; 32];
    let is_statement = match identity.get(KV_ADOPTION_KIND, &mut kind) {
        Ok(Some(k)) => &kind[..k] == KIND_MATA_STATEMENT.as_bytes(),
        Ok(None) => false,
        Err(Error::BufferTooSmall { .. }) => return Ok(None),
        Err(e) => return Err(e),
    };
    let is_statement = is_statement && !bytes.starts_with(crate::adoption::ADOPTION_DOMAIN);
    let mut flag = [0u8; 1];
    let provisional = is_statement
        && matches!(identity.get(KV_PIN_PROVISIONAL, &mut flag), Ok(Some(1)))
        && flag[0] == 1;
    let (owner_did, kind) = if is_statement {
        match check_statement(&bytes, my_did) {
            Ok(c) => (c.owner_did, KIND_MATA_STATEMENT),
            Err(_) => return Ok(None),
        }
    } else {
        match crate::adoption::Adoption::decode(&bytes) {
            Ok(a) if a.fields.device_did == my_did => (
                String::from(a.fields.owner_did),
                crate::status::KIND_ADOPTION_V1,
            ),
            _ => return Ok(None),
        }
    };
    Ok(Some(Stored {
        owner_did,
        kind,
        bytes,
        provisional,
    }))
}

/// Forget the owner: remove the stored adoption, its kind, the owner pin and
/// its provisional mark from `identity`, and nothing else (the device key,
/// and so the DID, stay). `true` when an owner was held. The pin goes last:
/// a power cut part way leaves the pin, so the next call finishes the job
/// and the device is never left pinned to an owner it holds no grant from
/// without saying so.
pub fn forget<I: Kv + ?Sized>(identity: &mut I) -> Result<bool> {
    let held = stored_pin(identity)?.is_some();
    identity.remove(KV_ADOPTION)?;
    identity.remove(KV_ADOPTION_KIND)?;
    identity.remove(KV_PIN_PROVISIONAL)?;
    identity.remove(KV_OWNER_PIN)?;
    Ok(held)
}

/// Take the settings' adoption into the identity store (see the module
/// docs). `my_did` is this device's `did:mata`.
pub fn apply<S: Kv + ?Sized, I: Kv + ?Sized>(
    settings: &mut S,
    identity: &mut I,
    my_did: &str,
) -> Result<Outcome> {
    let container = match get_sized(settings, SETTINGS_ADOPT, ADOPT_MAX) {
        Ok(Some(c)) => c,
        Ok(None) => return Ok(Outcome::Nothing),
        // longer than any adoption may be: refused, and cleared
        Err(Error::BufferTooSmall { .. }) => {
            settings.remove(SETTINGS_ADOPT)?;
            return Ok(Outcome::Refused("the adoption is longer than 8 KiB"));
        }
        Err(e) => return Err(e),
    };

    let checked = match check_statement(&container, my_did) {
        Ok(c) => c,
        Err(why) => {
            settings.remove(SETTINGS_ADOPT)?;
            return Ok(Outcome::Refused(why));
        }
    };
    let pinned = stored_pin(identity)?;
    if let Some(pin) = &pinned {
        if pin.genesis_pubkey != checked.pin.genesis_pubkey {
            settings.remove(SETTINGS_ADOPT)?;
            return Ok(Outcome::Refused("the device is pinned to another owner"));
        }
        if checked.pin.roster_version < pin.roster_version {
            settings.remove(SETTINGS_ADOPT)?;
            return Ok(Outcome::Refused(
                "the adoption's roster is older than the pinned one",
            ));
        }
    }

    // the grant, then the pin, then the mark, then the settings cleared: a
    // power cut between any two leaves a state the next boot redoes
    // harmlessly (the same owner, the same roster version)
    identity.put(KV_ADOPTION, &container)?;
    identity.put(KV_ADOPTION_KIND, KIND_MATA_STATEMENT.as_bytes())?;
    let mut pin = [0u8; OwnerPin::LEN];
    checked.pin.encode(&mut pin)?;
    identity.put(KV_OWNER_PIN, &pin)?;
    identity.put(KV_PIN_PROVISIONAL, &[1])?;
    settings.remove(SETTINGS_ADOPT)?;

    let (owner_did, roster_version) = (checked.owner_did, checked.pin.roster_version);
    Ok(if pinned.is_some() {
        Outcome::Rehomed {
            owner_did,
            roster_version,
            provisional: true,
        }
    } else {
        Outcome::Adopted {
            owner_did,
            roster_version,
            provisional: true,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::key::DeviceKey;
    use alloc::format;
    use alloc::string::ToString;
    use rusty_esp_core::hal::host::MemoryKv;
    use serde_json::Value;

    fn did_of(key: &DeviceKey) -> String {
        let mut buf = [0u8; 64];
        key.did().write(&mut buf).unwrap().to_string()
    }

    /// A container shaped as the wallet makes it (the signature bytes are a
    /// stand-in: the check here is structural).
    fn container(device: &str, owner: &str, iss: &str, roster: u32, context: &str) -> Vec<u8> {
        let content = format!(
            r#"{{"caps":[],"device_did":"{device}","exp":0,"iat":1760000000,"name":"porch","owner_did":"{owner}","roster_version":{roster},"v":1}}"#
        );
        let hash = URL_SAFE_NO_PAD.encode(crate::sha256(content.as_bytes()));
        let payload = format!(
            r#"{{"iss":"{iss}","iat":1760000000,"exp":null,"nonce":null,"context":"{context}","content_type":"application/json","content_hash":"{hash}","content_preview":null}}"#
        );
        let jws = format!(
            "{}.{}.{}",
            URL_SAFE_NO_PAD.encode(br#"{"alg":"ES256","typ":"JWT"}"#),
            URL_SAFE_NO_PAD.encode(payload.as_bytes()),
            URL_SAFE_NO_PAD.encode([7u8; 64])
        );
        serde_json::to_vec(&serde_json::json!({ "content": content, "jws": jws })).unwrap()
    }

    fn setup() -> (String, String, String) {
        let device = did_of(&DeviceKey::from_seed_for_tests(
            "settings-adopt-device",
            "d",
        ));
        let owner = did_of(&DeviceKey::from_seed_for_tests("settings-adopt-owner", "o"));
        let other = did_of(&DeviceKey::from_seed_for_tests("settings-adopt-other", "x"));
        (device, owner, other)
    }

    #[test]
    fn forgetting_the_owner_keeps_the_key_and_the_next_owner_adopts_afresh() {
        let (device, owner, other) = setup();
        let (mut s, mut id) = (MemoryKv::new(), MemoryKv::new());
        id.put("mid.devkey", &[7; 32]).unwrap();
        assert_eq!(forget(&mut id), Ok(false), "nothing held");

        s.put(
            SETTINGS_ADOPT,
            &container(&device, &owner, &owner, 1, STATEMENT_CONTEXT),
        )
        .unwrap();
        apply(&mut s, &mut id, &device).unwrap();
        assert!(stored(&id, &device).unwrap().is_some());

        assert_eq!(forget(&mut id), Ok(true));
        let mut buf = vec![0u8; ADOPT_MAX];
        for k in [
            KV_ADOPTION,
            KV_ADOPTION_KIND,
            KV_OWNER_PIN,
            KV_PIN_PROVISIONAL,
        ] {
            assert_eq!(id.get(k, &mut buf).unwrap(), None, "{k}");
        }
        assert_eq!(
            id.get("mid.devkey", &mut buf).unwrap(),
            Some(32),
            "the key stays"
        );
        assert_eq!(stored(&id, &device), Ok(None));

        // another owner, refused before, is now a first adoption
        s.put(
            SETTINGS_ADOPT,
            &container(&device, &other, &other, 1, STATEMENT_CONTEXT),
        )
        .unwrap();
        assert!(matches!(
            apply(&mut s, &mut id, &device),
            Ok(Outcome::Adopted { owner_did, .. }) if owner_did == other
        ));
    }

    #[test]
    fn the_stored_adoption_is_read_back_for_the_status() {
        let (device, owner, other) = setup();
        let (mut s, mut id) = (MemoryKv::new(), MemoryKv::new());
        assert_eq!(stored(&id, &device), Ok(None));

        let c = container(&device, &owner, &owner, 1, STATEMENT_CONTEXT);
        s.put(SETTINGS_ADOPT, &c).unwrap();
        apply(&mut s, &mut id, &device).unwrap();
        let got = stored(&id, &device).unwrap().unwrap();
        assert_eq!(
            got,
            Stored {
                owner_did: owner.clone(),
                kind: KIND_MATA_STATEMENT,
                bytes: c,
                provisional: true,
            }
        );
        assert_eq!(got.as_status().owner_did, owner);
        // another device's store: not presented as ours
        assert_eq!(stored(&id, &other), Ok(None));

        // a v1 envelope, as the mesh stores it: no kind key, no provisional mark
        let owner_key = DeviceKey::from_seed_for_tests("settings-adopt-owner", "o");
        let pubkey = *owner_key.did().pubkey();
        let fields = crate::adoption::AdoptionFields {
            device_did: &device,
            owner_did: &owner,
            owner_genesis_pubkey: &pubkey,
            hub_endpoint_id: &[0; 32],
            hub_relay: "",
            hub_host: "",
            caps: crate::adoption::CapList::Slice(&[]),
            roster_version: 1,
            issued_at: 1_700_000_000,
            expires_at: 0,
        };
        let mut env = vec![0u8; fields.canonical_len() + 64];
        let n = fields.sign_into(&owner_key, &mut env).unwrap();
        env.truncate(n);
        let mut id = MemoryKv::new();
        id.put(KV_ADOPTION, &env).unwrap();
        let got = stored(&id, &device).unwrap().unwrap();
        assert_eq!(got.kind, crate::status::KIND_ADOPTION_V1);
        assert_eq!(got.owner_did, owner);
        assert!(!got.provisional);
        assert_eq!(got.bytes, env);
    }

    /// The mesh and the setup session replace a statement with a v1 envelope
    /// under the same key, and know nothing of the kind key beside it.
    #[test]
    fn an_envelope_that_replaced_a_statement_is_read_back() {
        let (device, owner, other) = setup();
        let owner_key = DeviceKey::from_seed_for_tests("settings-adopt-owner", "o");
        let pubkey = *owner_key.did().pubkey();
        let (mut s, mut id) = (MemoryKv::new(), MemoryKv::new());
        let c = container(&device, &owner, &owner, 1, STATEMENT_CONTEXT);
        s.put(SETTINGS_ADOPT, &c).unwrap();
        apply(&mut s, &mut id, &device).unwrap();
        let fields = crate::adoption::AdoptionFields {
            device_did: &device,
            owner_did: &owner,
            owner_genesis_pubkey: &pubkey,
            hub_endpoint_id: &[0; 32],
            hub_relay: "",
            hub_host: "",
            caps: crate::adoption::CapList::Slice(&[]),
            roster_version: 2,
            issued_at: 1_700_000_000,
            expires_at: 0,
        };
        let mut env = vec![0u8; fields.canonical_len() + 64];
        fields.sign_into(&owner_key, &mut env).unwrap();
        id.put(KV_ADOPTION, &env).unwrap();

        let got = stored(&id, &device).unwrap().unwrap();
        assert_eq!(got.kind, crate::status::KIND_ADOPTION_V1);
        assert_eq!(got.owner_did, owner);
        assert_eq!(got.bytes, env);
        // the envelope's signature was verified: the mark was the statement's
        let mut flag = [0u8; 1];
        assert_eq!(id.get(KV_PIN_PROVISIONAL, &mut flag), Ok(Some(1)));
        assert!(!got.provisional);
        assert_eq!(stored(&id, &other), Ok(None));
        // and a broken one is still not presented
        env[20] ^= 0xFF;
        id.put(KV_ADOPTION, &env).unwrap();
        assert_eq!(stored(&id, &device), Ok(None));
    }

    #[test]
    fn nothing_in_the_settings_is_nothing() {
        let (device, ..) = setup();
        let (mut s, mut id) = (MemoryKv::new(), MemoryKv::new());
        assert_eq!(apply(&mut s, &mut id, &device), Ok(Outcome::Nothing));
    }

    #[test]
    fn a_first_adoption_is_pinned_provisionally_stored_verbatim_and_cleared() {
        let (device, owner, _) = setup();
        let c = container(&device, &owner, &owner, 1, STATEMENT_CONTEXT);
        let (mut s, mut id) = (MemoryKv::new(), MemoryKv::new());
        s.put(SETTINGS_ADOPT, &c).unwrap();
        assert_eq!(
            apply(&mut s, &mut id, &device),
            Ok(Outcome::Adopted {
                owner_did: owner.clone(),
                roster_version: 1,
                provisional: true
            })
        );
        let mut buf = vec![0u8; ADOPT_MAX];
        let n = id.get(KV_ADOPTION, &mut buf).unwrap().unwrap();
        assert_eq!(&buf[..n], &c[..], "the container is stored byte for byte");
        let n = id.get(KV_ADOPTION_KIND, &mut buf).unwrap().unwrap();
        assert_eq!(&buf[..n], KIND_MATA_STATEMENT.as_bytes());
        let pin = stored_pin(&id).unwrap().unwrap();
        assert_eq!(pin.genesis_pubkey, *Did::parse(&owner).unwrap().pubkey());
        assert_eq!(id.get(KV_PIN_PROVISIONAL, &mut buf).unwrap(), Some(1));
        assert_eq!(s.get(SETTINGS_ADOPT, &mut buf).unwrap(), None, "cleared");
    }

    #[test]
    fn the_same_owner_rehomes_another_is_refused_and_both_are_cleared() {
        let (device, owner, other) = setup();
        let (mut s, mut id) = (MemoryKv::new(), MemoryKv::new());
        s.put(
            SETTINGS_ADOPT,
            &container(&device, &owner, &owner, 2, STATEMENT_CONTEXT),
        )
        .unwrap();
        apply(&mut s, &mut id, &device).unwrap();

        s.put(
            SETTINGS_ADOPT,
            &container(&device, &owner, &owner, 3, STATEMENT_CONTEXT),
        )
        .unwrap();
        assert!(matches!(
            apply(&mut s, &mut id, &device),
            Ok(Outcome::Rehomed {
                roster_version: 3,
                ..
            })
        ));

        s.put(
            SETTINGS_ADOPT,
            &container(&device, &owner, &owner, 2, STATEMENT_CONTEXT),
        )
        .unwrap();
        assert_eq!(
            apply(&mut s, &mut id, &device),
            Ok(Outcome::Refused(
                "the adoption's roster is older than the pinned one"
            ))
        );

        s.put(
            SETTINGS_ADOPT,
            &container(&device, &other, &other, 9, STATEMENT_CONTEXT),
        )
        .unwrap();
        assert_eq!(
            apply(&mut s, &mut id, &device),
            Ok(Outcome::Refused("the device is pinned to another owner"))
        );
        let mut buf = [0u8; 8];
        assert_eq!(
            s.get(SETTINGS_ADOPT, &mut buf).unwrap(),
            None,
            "cleared even when refused"
        );
        assert_eq!(
            stored_pin(&id).unwrap().unwrap().roster_version,
            3,
            "the owner kept"
        );
    }

    #[test]
    fn the_structural_checks_each_refuse() {
        let (device, owner, other) = setup();
        let refuse = |c: Vec<u8>| check_statement(&c, &device).unwrap_err();
        assert_eq!(
            refuse(container(&other, &owner, &owner, 1, STATEMENT_CONTEXT)),
            "the adoption is for another device"
        );
        assert_eq!(
            refuse(container(&device, &owner, &other, 1, STATEMENT_CONTEXT)),
            "the content's owner is not the statement's issuer"
        );
        assert_eq!(
            refuse(container(&device, &owner, &owner, 1, "some-other-context")),
            "the statement's context is not janus-adoption-v1"
        );
        assert_eq!(refuse(b"not json".to_vec()), "the container is not JSON");
        assert_eq!(
            refuse(container(
                &device,
                "did:mata:nope",
                "did:mata:nope",
                1,
                STATEMENT_CONTEXT
            )),
            "the owner is not a key did:mata"
        );
        // content edited after signing: its hash no longer matches
        let mut v: Value =
            serde_json::from_slice(&container(&device, &owner, &owner, 1, STATEMENT_CONTEXT))
                .unwrap();
        let edited = v["content"]
            .as_str()
            .unwrap()
            .replace("\"porch\"", "\"attic\"");
        v["content"] = Value::String(edited);
        assert_eq!(
            refuse(serde_json::to_vec(&v).unwrap()),
            "the content_hash does not match the content"
        );
    }

    #[test]
    fn an_oversize_adoption_is_refused_and_cleared() {
        let (device, ..) = setup();
        let (mut s, mut id) = (MemoryKv::new(), MemoryKv::new());
        s.put(SETTINGS_ADOPT, &vec![b'x'; ADOPT_MAX + 1]).unwrap();
        assert_eq!(
            apply(&mut s, &mut id, &device),
            Ok(Outcome::Refused("the adoption is longer than 8 KiB"))
        );
        let mut buf = [0u8; 8];
        assert_eq!(s.get(SETTINGS_ADOPT, &mut buf).unwrap(), None);
    }
}

#[cfg(test)]
mod dyn_tests {
    use super::*;
    use rusty_esp_core::hal::host::MemoryKv;

    /// The stores a firmware holds are boxed `dyn Kv`s: `apply` takes them.
    #[test]
    fn apply_takes_unsized_stores() {
        let mut s: alloc::boxed::Box<dyn Kv> = alloc::boxed::Box::new(MemoryKv::new());
        let mut id: alloc::boxed::Box<dyn Kv> = alloc::boxed::Box::new(MemoryKv::new());
        assert_eq!(apply(&mut *s, &mut *id, "did:mata:x"), Ok(Outcome::Nothing));
    }
}

/// The check as it was over `serde_json::Value` trees, and the two held
/// together: the same owner, the same pin and the same refusal, for whole
/// statements, for statements broken at each layer and for bytes that are
/// not JSON.
#[cfg(all(test, feature = "std"))]
mod by_value {
    use super::*;
    use crate::key::DeviceKey;
    use serde_json::{Value, json};

    fn field<'v>(v: &'v Value, key: &str) -> Option<&'v Value> {
        v.as_object()?.get(key)
    }

    fn text<'v>(v: &'v Value, key: &str) -> Option<&'v str> {
        field(v, key)?.as_str()
    }

    fn check(container: &[u8], my_did: &str) -> core::result::Result<Checked, &'static str> {
        let outer: Value =
            serde_json::from_slice(container).map_err(|_| "the container is not JSON")?;
        let content = text(&outer, "content").ok_or("the container has no content text")?;
        let jws = text(&outer, "jws").ok_or("the container has no jws text")?;

        let mut parts = jws.split('.');
        let (Some(h), Some(p), Some(s), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err("the jws is not three parts");
        };
        let header: Value =
            serde_json::from_slice(&b64(h).map_err(|_| "the jws header is not base64url")?)
                .map_err(|_| "the jws header is not JSON")?;
        if text(&header, "alg") != Some("ES256") || text(&header, "typ") != Some("JWT") {
            return Err("the jws header is not ES256/JWT");
        }
        if b64(s).map(|sig| sig.len()) != Ok(64) {
            return Err("the jws signature is not 64 bytes");
        }
        let payload: Value =
            serde_json::from_slice(&b64(p).map_err(|_| "the jws payload is not base64url")?)
                .map_err(|_| "the jws payload is not JSON")?;
        if text(&payload, "context") != Some(STATEMENT_CONTEXT) {
            return Err("the statement's context is not janus-adoption-v1");
        }
        let iss = text(&payload, "iss").ok_or("the statement has no iss")?;
        let declared = text(&payload, "content_hash").ok_or("the statement has no content_hash")?;
        if declared != URL_SAFE_NO_PAD.encode(crate::sha256(content.as_bytes())) {
            return Err("the content_hash does not match the content");
        }

        let body: Value = serde_json::from_str(content).map_err(|_| "the content is not JSON")?;
        if field(&body, "v").and_then(Value::as_u64) != Some(1) {
            return Err("the content is not version 1");
        }
        if text(&body, "device_did") != Some(my_did) {
            return Err("the adoption is for another device");
        }
        let owner_did = text(&body, "owner_did").ok_or("the content has no owner_did")?;
        if owner_did != iss {
            return Err("the content's owner is not the statement's issuer");
        }
        let roster_version = field(&body, "roster_version")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .ok_or("the content has no roster_version")?;
        let owner = Did::parse(owner_did).map_err(|_| "the owner is not a key did:mata")?;
        Ok(Checked {
            owner_did: owner_did.into(),
            pin: OwnerPin {
                genesis_pubkey: *owner.pubkey(),
                roster_version,
            },
        })
    }

    struct Rng(u64);
    impl Rng {
        fn below(&mut self, n: usize) -> usize {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            (self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 33) as usize % n
        }
        /// `text` with one small change: a byte, a cut, a doubled run or a
        /// token of JSON put in.
        fn change(&mut self, text: &[u8]) -> Vec<u8> {
            const TOKENS: [&[u8]; 14] = [
                b"1e999",
                b"-0",
                b"-1",
                b"1.0",
                b"null",
                b"[",
                b"{",
                b"}",
                b"]",
                b"\"",
                b"\\ud800",
                b"\\u0041",
                b",",
                b"[[1,{\"v\":2}],true]",
            ];
            let mut t = text.to_vec();
            let at = self.below(t.len());
            match self.below(4) {
                0 => t[at] = self.below(256) as u8,
                1 => t.truncate(at),
                2 => {
                    let end = (at + 1 + self.below(24)).min(t.len());
                    let run = t[at..end].to_vec();
                    t.splice(at..at, run);
                }
                _ => {
                    let token = TOKENS[self.below(TOKENS.len())];
                    t.splice(at..at, token.iter().copied());
                }
            }
            t
        }
    }

    /// The container around these parts; the signature is a stand-in, since
    /// the check is structural.
    fn sealed(header: &[u8], payload: &[u8], content: &str) -> Vec<u8> {
        let mut jws = URL_SAFE_NO_PAD.encode(header);
        jws.push('.');
        jws.push_str(&URL_SAFE_NO_PAD.encode(payload));
        jws.push('.');
        jws.push_str(&URL_SAFE_NO_PAD.encode([7u8; 64]));
        json!({ "content": content, "jws": jws })
            .to_string()
            .into_bytes()
    }

    #[test]
    fn the_picked_fields_decide_as_the_trees_did() {
        let me = DeviceKey::from_seed_for_tests("pick", "cam-1")
            .did()
            .to_did_string();
        let owner = DeviceKey::from_seed_for_tests("pick-owner", "phone");
        let owner_did = owner.did().to_did_string();
        let header = br#"{"alg":"ES256","typ":"JWT"}"#;
        let content = json!({
            "v": 1, "device_did": me, "owner_did": owner_did, "roster_version": 3,
            "caps": ["camera:view", "camera:stream@hall"], "iat": 1_700_000_000u64,
            "exp": 1.9e9, "name": "la cam\u{e9}ra \"du\" salon\n",
        })
        .to_string();
        let payload = |content: &str| {
            json!({
                "iss": owner_did, "context": STATEMENT_CONTEXT, "nonce": null,
                "content_hash": URL_SAFE_NO_PAD.encode(crate::sha256(content.as_bytes())),
                "embedded_roster_chain": [], "embedded_genesis_roster": { "did": owner_did, "version": 1 },
            })
            .to_string()
        };
        let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
        let (mut taken, mut reasons) = (0, std::collections::BTreeSet::new());
        let mut hold = |container: &[u8]| {
            let got = check_statement(container, &me);
            assert_eq!(
                got,
                check(container, &me),
                "{}",
                String::from_utf8_lossy(container)
            );
            match got {
                Ok(_) => taken += 1,
                Err(why) => {
                    reasons.insert(why);
                }
            }
        };
        let good = sealed(header, payload(&content).as_bytes(), &content);
        hold(&good);
        for doc in [
            "",
            "null",
            "[1,2]",
            "7",
            "\"x\"",
            "{}",
            "1e999",
            "{\"content\":1}",
        ] {
            hold(doc.as_bytes());
            hold(&sealed(header, payload(doc).as_bytes(), doc));
            hold(&sealed(header, doc.as_bytes(), &content));
            hold(&sealed(
                doc.as_bytes(),
                payload(&content).as_bytes(),
                &content,
            ));
        }
        // the last of two equal keys, and nesting to the parser's limit
        for doc in [
            content.replacen('{', "{\"v\":2,", 1),
            content.replacen('}', ",\"v\":2}", 1),
        ] {
            hold(&sealed(header, payload(&doc).as_bytes(), &doc));
        }
        for deep in 125..=129 {
            let (open, close) = ("[".repeat(deep), "]".repeat(deep));
            let doc = content.replacen('{', &std::format!("{{\"x\":{open}{close},"), 1);
            hold(&sealed(header, payload(&doc).as_bytes(), &doc));
        }
        for _ in 0..4_000 {
            hold(&rng.change(&good));
            let c = rng.change(content.as_bytes());
            if let Ok(c) = core::str::from_utf8(&c) {
                hold(&sealed(header, payload(c).as_bytes(), c));
            }
            let p = rng.change(payload(&content).as_bytes());
            hold(&sealed(header, &p, &content));
            let h = rng.change(header);
            hold(&sealed(&h, payload(&content).as_bytes(), &content));
        }
        assert!(taken > 1_000, "{taken}");
        assert!(reasons.len() >= 14, "{reasons:?}");
    }
}
