use keystore::Keystore;
use xous::MessageEnvelope;

use crate::{CommonEnv, ShellCmdApi};

const APP_HUMBLED_HEADER_SLOT: usize = 200;
const APP_HUMBLED_DATA_START: usize = 201;
const APP_HUMBLED_MAX_SLOTS: usize = 16; // 512 bytes max (compact binary is ~140 bytes)
const PERSIST_MAGIC: &[u8; 8] = b"HMBLB001";

fn load_persisted(store: &Keystore, hw_words: &[u32]) -> Option<humbled_bao_xous::DabaoConsoleEnclave> {
    let hdr = store.read_app_key(APP_HUMBLED_HEADER_SLOT).ok()?;
    if &hdr[0..8] != PERSIST_MAGIC {
        return None;
    }
    let len = u32::from_le_bytes(hdr[8..12].try_into().ok()?) as usize;
    let expected_crc = u32::from_le_bytes(hdr[12..16].try_into().ok()?);
    if len == 0 || len > APP_HUMBLED_MAX_SLOTS * 32 {
        return None;
    }
    let slots = len.div_ceil(32);
    let mut buf = Vec::with_capacity(slots * 32);
    for i in 0..slots {
        let chunk = store.read_app_key(APP_HUMBLED_DATA_START + i).ok()?;
        buf.extend_from_slice(&chunk);
    }
    buf.truncate(len);
    let mut hasher = crc32fast::Hasher::new();
    hasher.update(&buf);
    if hasher.finalize() != expected_crc {
        log::warn!("Humbled RRAM state CRC mismatch; falling back to fresh enclave");
        return None;
    }
    match humbled_bao_xous::DabaoConsoleEnclave::from_compact_state(&buf, hw_words) {
        Ok(enclave) => {
            log::info!("Restored compact Humbled 1P* enclave from RRAM ({} bytes)", len);
            Some(enclave)
        }
        Err(e) => {
            log::warn!("Failed to restore Humbled RRAM state: {}", e);
            None
        }
    }
}

fn save_persisted(store: &Keystore, data: &[u8]) {
    if data.is_empty() || data.len() > APP_HUMBLED_MAX_SLOTS * 32 {
        log::warn!("Humbled RRAM state too large to persist ({} bytes)", data.len());
        return;
    }
    let slots = data.len().div_ceil(32);
    for i in 0..slots {
        let mut slot = [0u8; 32];
        let start = i * 32;
        let end = (start + 32).min(data.len());
        slot[..end - start].copy_from_slice(&data[start..end]);
        if let Err(e) = store.write_app_key(APP_HUMBLED_DATA_START + i, &slot) {
            log::warn!("Failed writing Humbled RRAM data slot {}: {:?}", i, e);
            return;
        }
    }
    let mut hasher = crc32fast::Hasher::new();
    hasher.update(data);
    let crc = hasher.finalize();

    let mut hdr = [0u8; 32];
    hdr[0..8].copy_from_slice(PERSIST_MAGIC);
    hdr[8..12].copy_from_slice(&(data.len() as u32).to_le_bytes());
    hdr[12..16].copy_from_slice(&crc.to_le_bytes());
    if let Err(e) = store.write_app_key(APP_HUMBLED_HEADER_SLOT, &hdr) {
        log::warn!("Failed writing Humbled RRAM header slot: {:?}", e);
    }
}

pub struct HumbledCmd {
    enclave: Option<humbled_bao_xous::DabaoConsoleEnclave>,
    store: Option<Keystore>,
}

impl HumbledCmd {
    pub fn new() -> Self {
        Self {
            enclave: None,
            store: None,
        }
    }
}

impl<'a> ShellCmdApi<'a> for HumbledCmd {
    cmd_api!(humbled);

    fn process(&mut self, args: String, env: &mut CommonEnv) -> Result<Option<String>, xous::Error> {
        let mut hw_words = [0u32; 4];
        for slot in hw_words.iter_mut() {
            *slot = env.trng.get_u32().unwrap_or(0);
        }
        if self.store.is_none() {
            if let Ok(xns) = xous_names::XousNames::new() {
                self.store = Some(Keystore::new(&xns));
            }
        }
        if self.enclave.is_none() {
            let loaded = self
                .store
                .as_ref()
                .and_then(|s| load_persisted(s, &hw_words));
            self.enclave = Some(
                loaded.unwrap_or_else(|| {
                    humbled_bao_xous::DabaoConsoleEnclave::with_seed_or_ephemeral(None, &hw_words)
                }),
            );
        }
        let enclave = self.enclave.as_mut().unwrap();
        let reply = humbled_bao_xous::dispatch_humbled_line(enclave, args.trim(), &hw_words);
        if enclave.take_dirty() {
            if let Some(ref store) = self.store {
                let blob = enclave.export_compact_state();
                save_persisted(store, &blob);
            }
        }
        Ok(Some(reply))
    }

    fn callback(
        &mut self,
        _msg: &MessageEnvelope,
        _env: &mut CommonEnv,
    ) -> Result<Option<String>, xous::Error> {
        Ok(None)
    }
}
