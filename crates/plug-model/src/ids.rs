use std::fmt;
use std::str::FromStr;

use compact_str::CompactString;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use ulid::Ulid;

use crate::error::{ApiError, ErrorCode};

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SpaceId(pub CompactString);

impl SpaceId {
    pub fn parse(raw: impl AsRef<str>) -> Result<Self, ApiError> {
        let s = raw.as_ref();
        let bytes = s.as_bytes();
        if !(2..=63).contains(&bytes.len()) {
            return Err(ApiError::new(
                ErrorCode::InvalidRequest,
                format!("invalid space_id '{s}': must be 2..=63 characters"),
            ));
        }
        if !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit() {
            return Err(ApiError::new(
                ErrorCode::InvalidRequest,
                format!("invalid space_id '{s}': must start with [a-z0-9]"),
            ));
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_' || *b == b'-')
        {
            return Err(ApiError::new(
                ErrorCode::InvalidRequest,
                format!("invalid space_id '{s}': only [a-z0-9_-] allowed"),
            ));
        }
        Ok(Self(CompactString::from(s)))
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Display for SpaceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0.as_str())
    }
}

pub const MAX_NODE_ID_LEN: usize = 64;

/// Canonical node identifier within a Space.
///
/// Validated inline ASCII string (`1..=64` bytes, `[a-zA-Z0-9][a-zA-Z0-9._-]*`).
/// Defaults to a 26-character ULID (`NodeId::new()`), and supports pluggable
/// ID schemes such as `bb-task-1`, `bb-proj-1`, or `bb-task-a4f9c2e1`.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct NodeId {
    len: u8,
    buf: [u8; MAX_NODE_ID_LEN],
}

impl NodeId {
    pub fn new() -> Self {
        Self::from_ulid(Ulid::new())
    }

    pub fn from_parts(timestamp_ms: u64, random: u128) -> Self {
        Self::from_ulid(Ulid::from_parts(timestamp_ms, random))
    }

    fn from_ulid(ulid: Ulid) -> Self {
        let s = ulid.to_string();
        let bytes = s.as_bytes();
        let mut buf = [0u8; MAX_NODE_ID_LEN];
        buf[..bytes.len()].copy_from_slice(bytes);
        Self {
            len: bytes.len() as u8,
            buf,
        }
    }

    pub fn parse(raw: impl AsRef<str>) -> Result<Self, ApiError> {
        let s = raw.as_ref();
        if s.len() == 26
            && let Ok(ulid) = Ulid::from_string(s)
        {
            return Ok(Self::from_ulid(ulid));
        }
        let bytes = s.as_bytes();
        if bytes.is_empty() || bytes.len() > MAX_NODE_ID_LEN {
            return Err(ApiError::new(
                ErrorCode::InvalidRequest,
                format!("invalid node_id '{s}': must be 1..={MAX_NODE_ID_LEN} characters"),
            ));
        }
        if !bytes[0].is_ascii_alphanumeric() {
            return Err(ApiError::new(
                ErrorCode::InvalidRequest,
                format!("invalid node_id '{s}': must start with [a-zA-Z0-9]"),
            ));
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_' || *b == b'.')
        {
            return Err(ApiError::new(
                ErrorCode::InvalidRequest,
                format!("invalid node_id '{s}': only [a-zA-Z0-9._-] allowed"),
            ));
        }
        let mut buf = [0u8; MAX_NODE_ID_LEN];
        buf[..bytes.len()].copy_from_slice(bytes);
        Ok(Self {
            len: bytes.len() as u8,
            buf,
        })
    }

    pub fn as_str(&self) -> &str {
        // Safety: constructors validate ASCII bytes only.
        std::str::from_utf8(&self.buf[..self.len as usize]).expect("NodeId is valid ASCII")
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len as usize]
    }
}

impl Default for NodeId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NodeId({:?})", self.as_str())
    }
}

impl fmt::Display for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Ord for NodeId {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.as_str().cmp(other.as_str())
    }
}

impl PartialOrd for NodeId {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl FromStr for NodeId {
    type Err = ApiError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for NodeId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for NodeId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::parse(&s).map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Revision(pub u64);

impl Revision {
    pub const ZERO: Self = Self(0);

    pub fn next(self) -> Self {
        Self(self.0.checked_add(1).expect("revision overflow"))
    }
}

impl fmt::Display for Revision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Epoch(pub u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Incarnation(pub Ulid);

impl Incarnation {
    pub fn new() -> Self {
        Self(Ulid::new())
    }
}

impl Default for Incarnation {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for Incarnation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Digest(pub [u8; 32]);

impl Digest {
    pub fn of_bytes(bytes: &[u8]) -> Self {
        Self(*blake3::hash(bytes).as_bytes())
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    pub fn from_hex(s: &str) -> Result<Self, ApiError> {
        let decoded = hex::decode(s).map_err(|e| {
            ApiError::new(ErrorCode::InvalidRequest, format!("invalid hex digest '{s}': {e}"))
        })?;
        let arr: [u8; 32] = decoded.try_into().map_err(|_| {
            ApiError::new(ErrorCode::InvalidRequest, "digest must be exactly 32 bytes (64 hex chars)")
        })?;
        Ok(Self(arr))
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl Serialize for Digest {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for Digest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::from_hex(&s).map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ActorId(pub CompactString);

impl ActorId {
    pub fn new(raw: impl Into<CompactString>) -> Result<Self, ApiError> {
        let s = raw.into();
        if s.is_empty() || s.len() > 256 {
            return Err(ApiError::new(
                ErrorCode::InvalidRequest,
                "actor_id must be 1..=256 characters",
            ));
        }
        Ok(Self(s))
    }

    pub fn system(name: &str) -> Self {
        Self(CompactString::from(format!("system:{name}")))
    }

    pub fn anonymous() -> Self {
        Self(CompactString::const_new("local:anonymous"))
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Display for ActorId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0.as_str())
    }
}

macro_rules! key_newtype {
    ($name:ident, $allow_dot:expr, $label:literal) => {
        #[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(pub CompactString);

        impl $name {
            pub fn parse(raw: impl AsRef<str>) -> Result<Self, ApiError> {
                let s = raw.as_ref();
                let bytes = s.as_bytes();
                if bytes.is_empty() || bytes.len() > 64 {
                    return Err(ApiError::new(
                        ErrorCode::InvalidRequest,
                        format!("invalid {} '{s}': must be 1..=64 characters", $label),
                    ));
                }
                if !bytes[0].is_ascii_lowercase() && bytes[0] != b'_' {
                    return Err(ApiError::new(
                        ErrorCode::InvalidRequest,
                        format!("invalid {} '{s}': must start with [a-z_]", $label),
                    ));
                }
                let valid = bytes.iter().all(|b| {
                    b.is_ascii_lowercase()
                        || b.is_ascii_digit()
                        || *b == b'_'
                        || ($allow_dot && (*b == b'.' || *b == b'-'))
                });
                if !valid {
                    return Err(ApiError::new(
                        ErrorCode::InvalidRequest,
                        format!("invalid {} '{s}': contains disallowed characters", $label),
                    ));
                }
                Ok(Self(CompactString::from(s)))
            }

            pub fn as_str(&self) -> &str {
                self.0.as_str()
            }
        }

        impl From<&str> for $name {
            fn from(value: &str) -> Self {
                Self(CompactString::from(value))
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.0.as_str())
            }
        }
    };
}

key_newtype!(TypeKey, false, "type_key");
key_newtype!(EdgeKindKey, false, "edge_kind");
key_newtype!(ActionKey, true, "action_key");
key_newtype!(TraitKey, true, "trait_key");
key_newtype!(PluginId, true, "plugin_id");

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct IdempotencyKey(pub CompactString);

impl IdempotencyKey {
    pub fn parse(raw: impl AsRef<str>) -> Result<Self, ApiError> {
        let s = raw.as_ref();
        if s.len() < 8 || s.len() > 128 {
            return Err(ApiError::new(
                ErrorCode::InvalidRequest,
                "idempotency_key must be 8..=128 characters",
            ));
        }
        Ok(Self(CompactString::from(s)))
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(untagged)]
pub enum NodeRef {
    Id(NodeId),
    TempKey(CompactString),
}

impl NodeRef {
    pub fn temp_key(key: impl Into<CompactString>) -> Result<Self, ApiError> {
        let k = key.into();
        if !k.starts_with('$') || k.len() < 2 || k.len() > 64 {
            return Err(ApiError::new(
                ErrorCode::InvalidRequest,
                format!("invalid temp_key '{k}': must start with '$' and be 2..=64 chars"),
            ));
        }
        Ok(Self::TempKey(k))
    }
}
