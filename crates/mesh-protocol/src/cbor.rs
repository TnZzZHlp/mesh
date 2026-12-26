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

const MAX_CBOR_DEPTH: usize = 32;

/// Validate that a CBOR payload does not exceed `MAX_CBOR_DEPTH` nested containers or tags.
/// Runs iteratively so adversarial deep nesting cannot overflow the thread stack (e.g. under musl).
pub(crate) fn check_cbor_depth(bytes: &[u8]) -> Result<(), ProtocolError> {
    enum Container {
        Fixed(u64),
        Indef,
        IndefChunks(u8),
    }

    let mut pos = 0usize;
    let mut stack: Vec<Container> = Vec::new();

    let read_arg = |pos: &mut usize, info: u8| -> Result<u64, ProtocolError> {
        let err = || ProtocolError::Serialization("truncated or malformed cbor header".into());
        match info {
            0..=23 => Ok(u64::from(info)),
            24 => {
                let b = *bytes.get(*pos).ok_or_else(err)?;
                *pos += 1;
                Ok(u64::from(b))
            }
            25 => {
                let slice = bytes.get(*pos..*pos + 2).ok_or_else(err)?;
                *pos += 2;
                Ok(u64::from(u16::from_be_bytes([slice[0], slice[1]])))
            }
            26 => {
                let slice = bytes.get(*pos..*pos + 4).ok_or_else(err)?;
                *pos += 4;
                Ok(u64::from(u32::from_be_bytes([
                    slice[0], slice[1], slice[2], slice[3],
                ])))
            }
            27 => {
                let slice = bytes.get(*pos..*pos + 8).ok_or_else(err)?;
                *pos += 8;
                Ok(u64::from_be_bytes([
                    slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
                ]))
            }
            _ => Err(err()),
        }
    };

    while pos < bytes.len() {
        let head = bytes[pos];
        pos += 1;

        if head == 0xff {
            match stack.pop() {
                Some(Container::Indef | Container::IndefChunks(_)) => {}
                _ => {
                    return Err(ProtocolError::Serialization(
                        "unexpected cbor break byte".into(),
                    ));
                }
            }
            while let Some(Container::Fixed(rem)) = stack.last_mut() {
                *rem -= 1;
                if *rem == 0 {
                    stack.pop();
                } else {
                    break;
                }
            }
            continue;
        }

        let major = head >> 5;
        let info = head & 0x1f;

        if let Some(Container::IndefChunks(expected_major)) = stack.last() {
            if major != *expected_major || info == 31 {
                return Err(ProtocolError::Serialization(
                    "invalid chunk inside indefinite cbor string".into(),
                ));
            }
            let len = read_arg(&mut pos, info)?;
            let len = usize::try_from(len)
                .map_err(|_| ProtocolError::Serialization("cbor length overflow".into()))?;
            pos = pos
                .checked_add(len)
                .filter(|&end| end <= bytes.len())
                .ok_or_else(|| ProtocolError::Serialization("truncated cbor string".into()))?;
            continue;
        }

        let mut pushed = false;
        match major {
            0 | 1 => {
                let _ = read_arg(&mut pos, info)?;
            }
            2 | 3 => {
                if info == 31 {
                    if stack.len() >= MAX_CBOR_DEPTH {
                        return Err(ProtocolError::Serialization(
                            "cbor nesting depth exceeded".into(),
                        ));
                    }
                    stack.push(Container::IndefChunks(major));
                    pushed = true;
                } else {
                    let len = read_arg(&mut pos, info)?;
                    let len = usize::try_from(len)
                        .map_err(|_| ProtocolError::Serialization("cbor length overflow".into()))?;
                    pos = pos
                        .checked_add(len)
                        .filter(|&end| end <= bytes.len())
                        .ok_or_else(|| {
                            ProtocolError::Serialization("truncated cbor string".into())
                        })?;
                }
            }
            4 | 5 => {
                if info == 31 {
                    if stack.len() >= MAX_CBOR_DEPTH {
                        return Err(ProtocolError::Serialization(
                            "cbor nesting depth exceeded".into(),
                        ));
                    }
                    stack.push(Container::Indef);
                    pushed = true;
                } else {
                    let count = read_arg(&mut pos, info)?;
                    let items = if major == 5 {
                        count.checked_mul(2).ok_or_else(|| {
                            ProtocolError::Serialization("cbor map size overflow".into())
                        })?
                    } else {
                        count
                    };
                    if items > 0 {
                        if stack.len() >= MAX_CBOR_DEPTH {
                            return Err(ProtocolError::Serialization(
                                "cbor nesting depth exceeded".into(),
                            ));
                        }
                        stack.push(Container::Fixed(items));
                        pushed = true;
                    }
                }
            }
            6 => {
                let _ = read_arg(&mut pos, info)?;
                if stack.len() >= MAX_CBOR_DEPTH {
                    return Err(ProtocolError::Serialization(
                        "cbor nesting depth exceeded".into(),
                    ));
                }
                stack.push(Container::Fixed(1));
                pushed = true;
            }
            7 => {
                if info != 31 {
                    let _ = read_arg(&mut pos, info)?;
                }
            }
            _ => unreachable!(),
        }

        if !pushed {
            while let Some(Container::Fixed(rem)) = stack.last_mut() {
                *rem -= 1;
                if *rem == 0 {
                    stack.pop();
                } else {
                    break;
                }
            }
        }
    }

    Ok(())
}

pub fn from_cbor<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, ProtocolError> {
    check_cbor_depth(bytes)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_deeply_nested_cbor() {
        let mut deep = vec![0x9f; MAX_CBOR_DEPTH + 2];
        deep.extend(std::iter::repeat_n(0xff, MAX_CBOR_DEPTH + 2));
        assert!(check_cbor_depth(&deep).is_err());

        let mut ok = vec![0x81; MAX_CBOR_DEPTH];
        ok.push(0x00);
        assert!(check_cbor_depth(&ok).is_ok());

        let mut too_deep = vec![0x81; MAX_CBOR_DEPTH + 1];
        too_deep.push(0x00);
        assert!(check_cbor_depth(&too_deep).is_err());
    }
}
