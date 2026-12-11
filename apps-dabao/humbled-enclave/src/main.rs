//! Standalone Humbled 1P* Enclave Process for Baochip-1x / Dabao (`RailBao` architecture)
//!
//! Runs as an isolated Xous application outside `dabao-console`:
//! - Direct `keystore::Keystore` RRAM persistence (`HMBLB001` slots `200..`)
//! - Direct binary USB HID framing (`usb_bao1x::UsbHid` `RawFidoReport` 64-byte packets)
//! - UART2 (`PB13`/`PB14` via `xous-log` -> `keyboard_bouncer`) listener for the
//!   companion ESP32 BLE GATT bridge (`Humbled-ESP32-BLE`)
//! - Hardware ring-oscillator TRNG entropy mixing via `bao1x_hal_service::trng::Trng`

mod keystore_store;

use std::sync::{Arc, Mutex};

use bao1x_api::keyboard::Keyboard;
use humbled_bao_xous::{
    dispatch_hmbl_bytes, dispatch_humbled_line, encode_hid_packets, DabaoConsoleEnclave,
    HidFrameAssembler,
};
use keystore::Keystore;
use usb_bao1x::{RawFidoReport, UsbDeviceState, UsbHid};
use xous::msg_scalar_unpack;

const UART2_SERVER_NAME: &str = "_humbled-enclave-uart2_";

#[cfg(feature = "board-dabao")]
type HwTrng = bao1x_hal_service::trng::Trng;

#[cfg(not(feature = "board-dabao"))]
type HwTrng = ();

#[cfg(feature = "board-dabao")]
fn init_trng(xns: &xous_names::XousNames) -> HwTrng {
    bao1x_hal_service::trng::Trng::new(xns).expect("couldn't connect to TRNG")
}

#[cfg(not(feature = "board-dabao"))]
fn init_trng(_xns: &xous_names::XousNames) -> HwTrng {
    ()
}

#[cfg(feature = "board-dabao")]
fn read_hw_trng_words(trng: &HwTrng, count: usize) -> Vec<u32> {
    let mut words = Vec::with_capacity(count);
    for _ in 0..count {
        words.push(trng.get_u32().unwrap_or(0));
    }
    words
}

#[cfg(not(feature = "board-dabao"))]
fn read_hw_trng_words(_trng: &HwTrng, count: usize) -> Vec<u32> {
    vec![0u32; count]
}

fn spawn_uart2_ble_listener(
    enclave: Arc<Mutex<DabaoConsoleEnclave>>,
    keystore: Arc<Keystore>,
    device_kek: [u8; 32],
) {
    std::thread::spawn(move || {
        let xns = match xous_names::XousNames::new() {
            Ok(x) => x,
            Err(e) => {
                log::warn!("humbled-enclave: UART2 thread failed XousNames: {:?}", e);
                return;
            }
        };
        let trng = init_trng(&xns);
        let sid = match xns.register_name(UART2_SERVER_NAME, None) {
            Ok(s) => s,
            Err(e) => {
                log::warn!("humbled-enclave: UART2 server registration failed: {:?}", e);
                return;
            }
        };
        let kbd = match Keyboard::new(&xns) {
            Ok(k) => k,
            Err(e) => {
                log::warn!("humbled-enclave: UART2 Keyboard connect failed: {:?}", e);
                return;
            }
        };
        kbd.register_listener(UART2_SERVER_NAME, 0);
        log::info!("humbled-enclave: UART2 ESP32 BLE bridge listener registered");

        let mut line_buf = String::new();
        loop {
            let msg = match xous::receive_message(sid) {
                Ok(m) => m,
                Err(_) => break,
            };
            msg_scalar_unpack!(msg, k1, _k2, _k3, _k4, {
                let ch = char::from_u32(k1 as u32).unwrap_or('\0');
                if ch == '\r' || ch == '\n' {
                    let trimmed = line_buf.trim();
                    if !trimmed.is_empty() {
                        let cmd = trimmed
                            .strip_prefix("humbled ")
                            .unwrap_or(trimmed)
                            .trim();
                        let hw_words = read_hw_trng_words(&trng, 4);
                        let reply = if let Ok(mut guard) = enclave.lock() {
                            let r = dispatch_humbled_line(&mut guard, cmd, &hw_words);
                            if guard.take_dirty() {
                                let snapshot = guard.export_compact_state_with_kek(&device_kek);
                                if let Err(e) =
                                    keystore_store::save_compact_state(&keystore, &snapshot)
                                {
                                    log::warn!("humbled-enclave: UART2 RRAM persist failed: {:?}", e);
                                }
                            }
                            r
                        } else {
                            "HUMBLED_ERR:enclave_mutex_poisoned".to_string()
                        };
                        println!("{}", reply);
                    }
                    line_buf.clear();
                } else if ch == '\u{0008}' || ch == '\u{007f}' {
                    line_buf.pop();
                } else if ch != '\0' && line_buf.len() < 2048 {
                    line_buf.push(ch);
                }
            });
        }
    });
}

fn main() {
    log_server::init_wait().unwrap();
    log::set_max_level(log::LevelFilter::Info);
    log::info!("humbled-enclave: starting standalone Xous 1P* enclave");

    let xns = xous_names::XousNames::new().expect("couldn't connect to XousNames");
    let timer = ticktimer::Ticktimer::new().expect("couldn't connect to Ticktimer");
    let keystore = Arc::new(Keystore::new(&xns));
    let usb_dev = UsbHid::new();
    let _ = usb_dev.serial_send(b"[humbled-enclave] step1: UsbHid ready\r\n");
    let trng = init_trng(&xns);
    let _ = usb_dev.serial_send(b"[humbled-enclave] step2: Trng ready\r\n");

    let boot_trng = read_hw_trng_words(&trng, 8);
    let _ = usb_dev.serial_send(b"[humbled-enclave] step3: loading keystore\r\n");
    let device_kek = keystore_store::get_or_create_device_kek(&keystore, &boot_trng)
        .unwrap_or([0x48u8; 32]);
    let enclave_inner = match keystore_store::load_compact_state(&keystore) {
        Some(bytes) => {
            match DabaoConsoleEnclave::from_compact_state_with_kek(&bytes, &boot_trng, &device_kek)
            {
                Ok(restored) => {
                    let _ = usb_dev.serial_send(b"[humbled-enclave] step4: restored RRAM\r\n");
                    log::info!("humbled-enclave: restored persistent HMBLB001 state from RRAM");
                    restored
                }
                Err(e) => {
                    let _ = usb_dev.serial_send(b"[humbled-enclave] step4: restore failed\r\n");
                    log::warn!(
                        "humbled-enclave: compact state restore failed ({e}); initializing fresh"
                    );
                    DabaoConsoleEnclave::with_seed_or_ephemeral(None, &boot_trng)
                }
            }
        }
        None => {
            let _ = usb_dev.serial_send(b"[humbled-enclave] step4: init fresh identity\r\n");
            log::info!("humbled-enclave: initializing fresh hardware-TRNG identity");
            let fresh = DabaoConsoleEnclave::with_seed_or_ephemeral(None, &boot_trng);
            let _ = usb_dev.serial_send(b"[humbled-enclave] step5: saving initial state\r\n");
            if let Err(e) = keystore_store::save_compact_state(
                &keystore,
                &fresh.export_compact_state_with_kek(&device_kek),
            ) {
                let _ = usb_dev.serial_send(b"[humbled-enclave] step5: save failed\r\n");
                log::warn!("humbled-enclave: failed to persist initial state: {:?}", e);
            }
            fresh
        }
    };
    let enclave = Arc::new(Mutex::new(enclave_inner));
    let _ = usb_dev.serial_send(b"[humbled-enclave] step6: enclave ready\r\n");

    // Start UART2 listener for the ESP32 BLE GATT bridge (`PB13`/`PB14` @ 1,000,000 baud)
    spawn_uart2_ble_listener(enclave.clone(), keystore.clone(), device_kek);

    while usb_dev.status() != UsbDeviceState::Configured {
        timer.sleep_ms(20).ok();
    }
    let _ = usb_dev.serial_send(b"[humbled-enclave] step7: USB HID loop active\r\n");
    log::info!("humbled-enclave: USB HID configured, entering HMBL-HID packet loop");

    let mut assembler = HidFrameAssembler::new();

    loop {
        let report = match usb_dev.u2f_wait_incoming() {
            Ok(r) => {
                let _ = usb_dev.serial_send(b"[humbled-enclave] rx u2f pkt\r\n");
                r
            }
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
                let resp_bytes = {
                    let mut guard = match enclave.lock() {
                        Ok(g) => g,
                        Err(_) => continue,
                    };
                    let res = match dispatch_hmbl_bytes(&mut guard, &frame, &hw_words) {
                        Ok(bytes) => bytes,
                        Err(e) => {
                            log::warn!("humbled-enclave: HMBL dispatch error: {}", e);
                            continue;
                        }
                    };
                    if guard.take_dirty() {
                        let snapshot = guard.export_compact_state_with_kek(&device_kek);
                        if let Err(e) = keystore_store::save_compact_state(&keystore, &snapshot) {
                            log::warn!("humbled-enclave: RRAM persist failed: {:?}", e);
                        }
                    }
                    res
                };

                match encode_hid_packets(&resp_bytes) {
                    Ok(packets) => {
                        for (idx, pkt) in packets.iter().enumerate() {
                            if idx > 0 {
                                // Pace multi-packet HID IN reports so usb-bao1x's IRQ
                                // `write_report` doesn't overflow before the host polls.
                                timer.sleep_ms(5).ok();
                            }
                            let mut out = RawFidoReport::default();
                            out.packet.copy_from_slice(pkt);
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
