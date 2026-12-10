//! Standalone Humbled 1P* Enclave Process for Baochip-1x / Dabao (`RailBao` architecture)
//!
//! Runs as an isolated Xous application outside `dabao-console`:
//! - Direct `keystore::Keystore` RRAM persistence (`HMBLB001` slots `200..`)
//! - Direct binary USB HID framing (`usb_bao1x::UsbHid` `RawFidoReport` 64-byte packets)
//! - Hardware ring-oscillator TRNG entropy mixing via `bao1x_hal_service::trng::Trng`

mod keystore_store;

use humbled_bao_xous::{
    dispatch_hmbl_bytes, encode_hid_packets, DabaoConsoleEnclave, HidFrameAssembler,
};
use keystore::Keystore;
use usb_bao1x::{RawFidoReport, UsbDeviceState, UsbHid};

#[cfg(feature = "board-dabao")]
fn read_hw_trng_words(trng: &bao1x_hal_service::trng::Trng, count: usize) -> Vec<u32> {
    let mut words = Vec::with_capacity(count);
    for _ in 0..count {
        words.push(trng.get_u32().unwrap_or(0));
    }
    words
}

#[cfg(not(feature = "board-dabao"))]
fn read_hw_trng_words(_trng: &(), count: usize) -> Vec<u32> {
    vec![0u32; count]
}

fn main() {
    log_server::init_wait().unwrap();
    log::set_max_level(log::LevelFilter::Info);
    log::info!("humbled-enclave: starting standalone Xous 1P* enclave");

    let xns = xous_names::XousNames::new().expect("couldn't connect to XousNames");
    let timer = ticktimer::Ticktimer::new().expect("couldn't connect to Ticktimer");
    let keystore = Keystore::new(&xns);
    let usb_dev = UsbHid::new();

    #[cfg(feature = "board-dabao")]
    let trng = bao1x_hal_service::trng::Trng::new(&xns).expect("couldn't connect to TRNG");
    #[cfg(not(feature = "board-dabao"))]
    let trng = ();

    let boot_trng = read_hw_trng_words(&trng, 8);
    let mut enclave = match keystore_store::load_compact_state(&keystore) {
        Some(bytes) => match DabaoConsoleEnclave::from_compact_state(&bytes, &boot_trng) {
            Ok(restored) => {
                log::info!("humbled-enclave: restored persistent HMBLB001 state from RRAM");
                restored
            }
            Err(e) => {
                log::warn!("humbled-enclave: compact state restore failed ({e}); initializing fresh");
                DabaoConsoleEnclave::with_seed_or_ephemeral(None, &boot_trng)
            }
        },
        None => {
            log::info!("humbled-enclave: initializing fresh hardware-TRNG identity");
            let fresh = DabaoConsoleEnclave::with_seed_or_ephemeral(None, &boot_trng);
            if let Err(e) = keystore_store::save_compact_state(&keystore, &fresh.export_compact_state()) {
                log::warn!("humbled-enclave: failed to persist initial state: {:?}", e);
            }
            fresh
        }
    };

    while usb_dev.status() != UsbDeviceState::Configured {
        timer.sleep_ms(20).ok();
    }
    log::info!("humbled-enclave: USB HID configured, entering HMBL-HID packet loop");

    let mut assembler = HidFrameAssembler::new();

    loop {
        let report = match usb_dev.u2f_wait_incoming() {
            Ok(r) => r,
            Err(xous::Error::Timeout) => continue,
            Err(e) => {
                log::warn!("humbled-enclave: u2f_wait_incoming error: {:?}", e);
                timer.sleep_ms(50).ok();
                continue;
            }
        };

        match assembler.push_packet(&report.packet) {
            Ok(None) => continue,
            Ok(Some(frame)) => {
                let hw_words = read_hw_trng_words(&trng, 4);
                let resp_bytes = match dispatch_hmbl_bytes(&mut enclave, &frame, &hw_words) {
                    Ok(bytes) => bytes,
                    Err(e) => {
                        log::warn!("humbled-enclave: HMBL dispatch error: {}", e);
                        continue;
                    }
                };

                if enclave.take_dirty() {
                    let snapshot = enclave.export_compact_state();
                    if let Err(e) = keystore_store::save_compact_state(&keystore, &snapshot) {
                        log::warn!("humbled-enclave: RRAM persist failed: {:?}", e);
                    }
                }

                match encode_hid_packets(&resp_bytes) {
                    Ok(packets) => {
                        for pkt in packets {
                            let mut out = RawFidoReport::default();
                            out.packet.copy_from_slice(&pkt);
                            if let Err(e) = usb_dev.u2f_send(out) {
                                log::warn!("humbled-enclave: u2f_send error: {:?}", e);
                                break;
                            }
                        }
                    }
                    Err(e) => {
                        log::warn!("humbled-enclave: HID encode error: {}", e);
                    }
                }
            }
            Err(e) => {
                log::warn!("humbled-enclave: HID packet assembly error: {}", e);
                assembler.reset();
            }
        }
    }
}
