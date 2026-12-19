use ciborium::Value;
use serde::{Serialize, de::DeserializeOwned};

use crate::error::ProtocolError;

/// Encode any Serialize value into deterministic CBOR (RFC 8949 canonical map key ordering).
pub fn to_deterministic_cbor<T: Serialize>(value: &T) -> Result<Vec<u8>, ProtocolError> {
    let val = Value::serialized(value)
        .map_err(|e| ProtocolError::Serialization(format!("cbor value conversion: {e}")))?;
    let canonical = canonicalize_value(val)?;
    let mut buf = Vec::new();
    ciborium::into_writer(&canonical, &mut buf)
        .map_err(|e| ProtocolError::Serialization(format!("cbor encode: {e}")))?;
    Ok(buf)
}

pub fn from_cbor<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, ProtocolError> {
    ciborium::from_reader(bytes)
        .map_err(|e| ProtocolError::Serialization(format!("cbor decode: {e}")))
}

fn canonicalize_value(v: Value) -> Result<Value, ProtocolError> {
    match v {
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(canonicalize_value(item)?);
            }
            Ok(Value::Array(out))
        }
        Value::Map(entries) => {
            let mut encoded_entries = Vec::with_capacity(entries.len());
            for (k, val) in entries {
                let ck = canonicalize_value(k)?;
                let cv = canonicalize_value(val)?;
                let mut key_bytes = Vec::new();
                ciborium::into_writer(&ck, &mut key_bytes).map_err(|e| {
                    ProtocolError::Serialization(format!("cbor map key encode: {e}"))
                })?;
                encoded_entries.push((key_bytes, ck, cv));
            }
            // RFC 8949 section 4.2.1 bytewise lexicographic order on encoded key bytes
            encoded_entries.sort_by(|a, b| a.0.cmp(&b.0));
            let sorted = encoded_entries
                .into_iter()
                .map(|(_, k, v)| (k, v))
                .collect();
            Ok(Value::Map(sorted))
        }
        Value::Tag(t, inner) => Ok(Value::Tag(t, Box::new(canonicalize_value(*inner)?))),
        other => Ok(other),
    }
}
