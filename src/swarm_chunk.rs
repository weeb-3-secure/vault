use crate::failures::VaultError;
use alloy_primitives::keccak256;
use alloy_signer::Signer;
use alloy_signer_local::PrivateKeySigner;

pub const SPAN_SIZE: usize = 8;
const SECTION_SIZE: usize = 32;
const SECTION2_SIZE: usize = 2 * SECTION_SIZE;

#[derive(Debug, Clone)]
pub struct SocChunkInternal {
    pub soc_chunk: Vec<u8>,
    pub soc_address: Vec<u8>,
    pub owner_address: Vec<u8>,
    pub id_bytes: Vec<u8>,
    pub wrapped_address: Vec<u8>,
}

pub fn content_address(chunk_content: &[u8]) -> Result<Vec<u8>, VaultError> {
    if chunk_content.len() <= SPAN_SIZE {
        return Err(VaultError::internal(
            "chunk_content must include 8-byte span and payload",
        ));
    }

    let (span, payload) = chunk_content.split_at(SPAN_SIZE);
    let content_hash = bmt_hash_4096(payload)?;
    Ok(keccak256([span.to_vec(), content_hash].concat()).to_vec())
}

fn bmt_hash_4096(payload: &[u8]) -> Result<Vec<u8>, VaultError> {
    if payload.len() > 4096 {
        return Err(VaultError::internal(format!(
            "single chunk payload must be <= 4096 bytes, got {}",
            payload.len()
        )));
    }

    let mut padded = payload.to_vec();
    padded.resize(4096, 0u8);
    bmt_hash_layered(&padded, padded.len())
}

fn bmt_hash_layered(content: &[u8], length: usize) -> Result<Vec<u8>, VaultError> {
    if content.len() != 4096 {
        return Err(VaultError::internal(
            "BMT input must be padded to 4096 bytes",
        ));
    }

    let mut lengthof = length;
    let mut coefficient = 1usize;
    let mut level: Vec<Vec<u8>> = Vec::new();
    let mut next_level: Vec<Vec<u8>> = Vec::new();

    let input_sections = content.len() / (coefficient * SECTION2_SIZE);
    for i in 0..input_sections {
        level.push(keccak256(&content[i * SECTION2_SIZE..(i + 1) * SECTION2_SIZE]).to_vec());
    }

    while lengthof > SECTION2_SIZE {
        coefficient *= 2;
        lengthof /= 2;

        let input_sections = content.len() / (coefficient * SECTION2_SIZE);
        for i in 0..input_sections {
            next_level.push(keccak256(level[i * 2..i * 2 + 2].concat()).to_vec());
        }

        level = next_level;
        next_level = Vec::new();
    }

    level
        .first()
        .cloned()
        .ok_or_else(|| VaultError::internal("BMT hash produced no root"))
}

pub fn topic_to_bytes(topic: &str) -> Result<(Vec<u8>, String), VaultError> {
    let cleaned = topic.strip_prefix("0x").unwrap_or(topic);
    if let Ok(decoded) = hex::decode(cleaned)
        && decoded.len() == 32
    {
        let topic_hex = hex::encode(&decoded);
        return Ok((decoded, topic_hex));
    }

    let hashed = keccak256(topic.as_bytes()).to_vec();
    Ok((hashed.clone(), hex::encode(hashed)))
}

pub fn feed_update_id(topic: &str, feed_index: u64) -> Result<(Vec<u8>, String), VaultError> {
    let (topic_bytes, topic_hex) = topic_to_bytes(topic)?;
    let index_bytes = feed_index.to_le_bytes().to_vec();
    let id = keccak256([topic_bytes, index_bytes].concat()).to_vec();
    Ok((id, topic_hex))
}

pub async fn make_soc_with_owner_key(
    chunk_content: &[u8],
    owner_key: &[u8],
    id_bytes: &[u8],
) -> Result<SocChunkInternal, VaultError> {
    if owner_key.len() != 32 {
        return Err(VaultError::internal(format!(
            "SOC owner key must be 32 bytes, got {}",
            owner_key.len()
        )));
    }
    if id_bytes.len() != 32 {
        return Err(VaultError::internal(format!(
            "SOC id must be 32 bytes, got {}",
            id_bytes.len()
        )));
    }

    let soc_signer = PrivateKeySigner::from_slice(owner_key)
        .map_err(|e| VaultError::internal(format!("invalid SOC owner key: {e:?}")))?;
    let owner_address = soc_signer.address().to_vec();

    let wrapped_address = content_address(chunk_content)?;
    let digest = keccak256([id_bytes.to_vec(), wrapped_address.clone()].concat()).to_vec();

    let signature = soc_signer
        .sign_message(digest.as_slice())
        .await
        .map_err(|e| VaultError::internal(format!("SOC signing failed: {e:?}")))?
        .as_bytes()
        .to_vec();

    if signature.len() != 65 {
        return Err(VaultError::internal(format!(
            "SOC signature must be 65 bytes, got {}",
            signature.len()
        )));
    }

    let mut soc_chunk = Vec::with_capacity(32 + 65 + chunk_content.len());
    soc_chunk.extend_from_slice(id_bytes);
    soc_chunk.extend_from_slice(&signature);
    soc_chunk.extend_from_slice(chunk_content);

    let soc_address = keccak256([id_bytes.to_vec(), owner_address.clone()].concat()).to_vec();

    Ok(SocChunkInternal {
        soc_chunk,
        soc_address,
        owner_address,
        id_bytes: id_bytes.to_vec(),
        wrapped_address,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_topic_is_used_directly() {
        let topic = "0x0101010101010101010101010101010101010101010101010101010101010101";
        let (bytes, topic_hex) = topic_to_bytes(topic).expect("hex topic should parse");

        assert_eq!(bytes, vec![1u8; 32]);
        assert_eq!(
            topic_hex,
            "0101010101010101010101010101010101010101010101010101010101010101"
        );
    }

    #[test]
    fn text_topic_hashes_to_bytes() {
        let topic = "weeb-3-secure-function-test";
        let expected = keccak256(topic.as_bytes()).to_vec();
        let (bytes, topic_hex) = topic_to_bytes(topic).expect("text topic should hash");

        assert_eq!(bytes, expected);
        assert_eq!(topic_hex, hex::encode(bytes));
    }

    #[test]
    fn feed_update_id_uses_little_endian_index() {
        let topic = "weeb-3-secure-function-test";
        let feed_index = 7u64;
        let (topic_bytes, topic_hex) = topic_to_bytes(topic).expect("topic should hash");
        let expected = keccak256([topic_bytes, feed_index.to_le_bytes().to_vec()].concat());
        let (id, returned_topic_hex) =
            feed_update_id(topic, feed_index).expect("feed update id should build");

        assert_eq!(id, expected.to_vec());
        assert_eq!(returned_topic_hex, topic_hex);
    }

    #[test]
    fn content_address_requires_payload_after_span() {
        let only_span = vec![0u8; SPAN_SIZE];

        assert!(content_address(&only_span).is_err());
    }
}
