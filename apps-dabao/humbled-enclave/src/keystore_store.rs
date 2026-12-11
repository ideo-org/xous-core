//! Persistent `HMBLB001` RRAM storage in `keystore::Keystore` application slots (`200..`).
//!
//! Layout:
//! - Slot `200` (32 bytes):
//!   - `[0..8]`: Magic `b"HMBLB001"`
//!   - `[8..10]`: `payload_len` (`u16` little-endian)
//!   - `[10..14]`: IEEE CRC-32 of `payload` (`u32` little-endian)
//!   - `[14..32]`: reserved (`0u8`)
//! - Slots `201..201 + ceil(payload_len / 32)`:
//!   - Raw compact state (`HB01`) bytes split into 32-byte RRAM slots.

use keystore::Keystore;

pub const HMBL_STORE_MAGIC: &[u8; 8] = b"HMBLB001";
pub const HMBL_KEK_SLOT: usize = 199;
pub const HMBL_HEADER_SLOT: usize = 200;
pub const HMBL_DATA_BASE_SLOT: usize = 201;
pub const HMBL_MAX_DATA_SLOTS: usize = 64; // 64 * 32 = 2048 bytes max
pub const HMBL_MAX_STATE_LEN: usize = HMBL_MAX_DATA_SLOTS * 32;

#[cfg(feature = "hosted-baosec")]
const HOSTED_RRAM_FILE: &str = ".humbled_dabao_emu_rram.bin";

#[cfg(not(feature = "hosted-baosec"))]
fn read_slot(keystore: &Keystore, slot: usize) -> Result<[u8; 32], xous::Error> {
    keystore.read_app_key(slot)
}

#[cfg(not(feature = "hosted-baosec"))]
fn write_slot(keystore: &Keystore, slot: usize, data: &[u8; 32]) -> Result<(), xous::Error> {
    keystore.write_app_key(slot, data)
}

#[cfg(feature = "hosted-baosec")]
fn read_slot(_keystore: &Keystore, slot: usize) -> Result<[u8; 32], xous::Error> {
    let bytes = std::fs::read(HOSTED_RRAM_FILE).unwrap_or_default();
    let offset = slot.saturating_sub(HMBL_HEADER_SLOT) * 32;
    let mut out = [0u8; 32];
    if offset + 32 <= bytes.len() {
        out.copy_from_slice(&bytes[offset..offset + 32]);
    }
    Ok(out)
}

#[cfg(feature = "hosted-baosec")]
fn write_slot(_keystore: &Keystore, slot: usize, data: &[u8; 32]) -> Result<(), xous::Error> {
    let mut bytes = std::fs::read(HOSTED_RRAM_FILE).unwrap_or_default();
    let offset = slot.saturating_sub(HMBL_HEADER_SLOT) * 32;
    if bytes.len() < offset + 32 {
        bytes.resize(offset + 32, 0u8);
    }
    bytes[offset..offset + 32].copy_from_slice(data);
    std::fs::write(HOSTED_RRAM_FILE, &bytes).map_err(|_| xous::Error::InternalError)
}

pub fn load_compact_state(keystore: &Keystore) -> Option<Vec<u8>> {
    let header = match read_slot(keystore, HMBL_HEADER_SLOT) {
        Ok(h) => h,
        Err(e) => {
            log::warn!("Humbled keystore header read failed: {:?}", e);
            return None;
        }
    };

    if &header[0..8] != HMBL_STORE_MAGIC {
        log::info!("Humbled keystore uninitialized (no HMBLB001 header)");
        return None;
    }

    let len = u16::from_le_bytes([header[8], header[9]]) as usize;
    let expected_crc = u32::from_le_bytes([header[10], header[11], header[12], header[13]]);

    if len == 0 || len > HMBL_MAX_STATE_LEN {
        log::warn!("Humbled keystore invalid length: {}", len);
        return None;
    }

    let num_slots = (len + 31) / 32;
    let mut payload = Vec::with_capacity(num_slots * 32);
    for i in 0..num_slots {
        match read_slot(keystore, HMBL_DATA_BASE_SLOT + i) {
            Ok(chunk) => payload.extend_from_slice(&chunk),
            Err(e) => {
                log::warn!("Humbled keystore slot {} read failed: {:?}", HMBL_DATA_BASE_SLOT + i, e);
                return None;
            }
        }
    }
    payload.truncate(len);

    let actual_crc = crc32fast::hash(&payload);
    if actual_crc != expected_crc {
        log::warn!(
            "Humbled keystore CRC mismatch: expected 0x{:08x}, got 0x{:08x}",
            expected_crc,
            actual_crc
        );
        return None;
    }

    Some(payload)
}

pub fn save_compact_state(keystore: &Keystore, payload: &[u8]) -> Result<(), xous::Error> {
    if payload.is_empty() || payload.len() > HMBL_MAX_STATE_LEN {
        return Err(xous::Error::InvalidLimit);
    }

    let num_slots = (payload.len() + 31) / 32;
    for i in 0..num_slots {
        let mut slot_buf = [0u8; 32];
        let start = i * 32;
        let end = (start + 32).min(payload.len());
        slot_buf[..end - start].copy_from_slice(&payload[start..end]);
        write_slot(keystore, HMBL_DATA_BASE_SLOT + i, &slot_buf)?;
    }

    let mut header = [0u8; 32];
    header[0..8].copy_from_slice(HMBL_STORE_MAGIC);
    header[8..10].copy_from_slice(&(payload.len() as u16).to_le_bytes());
    header[10..14].copy_from_slice(&crc32fast::hash(payload).to_le_bytes());
    write_slot(keystore, HMBL_HEADER_SLOT, &header)?;

    Ok(())
}

/// Reads the 32-byte hardware-bound wrapping key from RRAM slot 199, or creates
/// and persists one from Baochip TRNG entropy on first boot.
pub fn get_or_create_device_kek(
    keystore: &Keystore,
    trng_words: &[u32],
) -> Result<[u8; 32], xous::Error> {
    if let Ok(existing) = read_slot(keystore, HMBL_KEK_SLOT) {
        if existing.iter().any(|&b| b != 0) {
            return Ok(existing);
        }
    }

    let mut kek = [0u8; 32];
    for (i, chunk) in kek.chunks_exact_mut(4).enumerate() {
        let word = trng_words
            .get(i % trng_words.len().max(1))
            .copied()
            .unwrap_or(0x484D_424C ^ (i as u32).wrapping_mul(0x9E37_79B9));
        let mixed = word ^ (0xA5A5_5A5A_u32.wrapping_add(i as u32));
        chunk.copy_from_slice(&mixed.to_le_bytes());
    }
    if kek.iter().all(|&b| b == 0) {
        kek[0] = 0x48;
    }
    write_slot(keystore, HMBL_KEK_SLOT, &kek)?;
    Ok(kek)
}
