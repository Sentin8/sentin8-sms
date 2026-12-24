// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:SMS
// SPDX-License-Identifier: Apache-2.0

//! In-memory fake modem: exercises the AT session over a `ModemTransport`
//! without hardware (`DESIGN.md` §9).
//!
//! Each test drives the real `Session` against scripted modem replies: the
//! `>` prompt, `+CMGS`, interleaved URCs, stored-message reads, and error
//! classification.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use sentin8_sms_server::at::{Session, Urc};
use sentin8_sms_server::error::AtError;
use sentin8_sms_server::pdu;
use sentin8_sms_server::transport::ModemTransport;

/// A transcript of everything the modem was sent and should answer.
#[derive(Default)]
struct State {
    /// Lines the modem has queued to send back to the host.
    to_host: VecDeque<u8>,
    /// Everything the host wrote to the modem.
    from_host: String,
}

/// A scripted modem that answers `AT` commands from a queue.
#[derive(Clone)]
struct FakeModem {
    state: Arc<Mutex<State>>,
}

impl FakeModem {
    fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(State::default())),
        }
    }

    /// Queue bytes as if the modem sent them.
    fn push_reply(&self, bytes: &str) {
        let mut s = self.state.lock().expect("lock");
        s.to_host.extend(bytes.as_bytes());
    }

    /// The transcript of what the host wrote.
    fn sent(&self) -> String {
        self.state.lock().expect("lock").from_host.clone()
    }
}

#[async_trait]
impl ModemTransport for FakeModem {
    async fn read(&mut self, buf: &mut [u8], _timeout_ms: u64) -> Result<usize, AtError> {
        {
            let mut s = self.state.lock().expect("lock");
            if !s.to_host.is_empty() {
                let n = s.to_host.len().min(buf.len());
                for slot in buf.iter_mut().take(n) {
                    *slot = s.to_host.pop_front().unwrap_or(0);
                }
                return Ok(n);
            }
        }
        // Yield to the router task before reporting an idle line: a tight
        // loop with no await point would starve it on a single-threaded
        // runtime.
        tokio::time::sleep(std::time::Duration::from_millis(2)).await;
        Ok(0)
    }

    async fn write(&mut self, data: &[u8]) -> Result<(), AtError> {
        let mut s = self.state.lock().expect("lock");
        s.from_host.push_str(&String::from_utf8_lossy(data));
        Ok(())
    }

    async fn close(&mut self) -> Result<(), AtError> {
        Ok(())
    }
}

/// Spawn a background router that answers the initialization command sequence.
/// The router reads the host transcript and pushes the matching reply.
fn spawn_router(modem: FakeModem) {
    tokio::spawn(async move {
        let mut seen = 0usize;
        loop {
            let transcript = modem.sent();
            if transcript.len() > seen {
                let delta = transcript[seen..].to_string();
                seen = transcript.len();
                for line in delta.split('\r') {
                    let line = line.trim();
                    if line.is_empty() {
                        continue;
                    }
                    match line {
                        "ATE0" | "ATQ" | "AT+CMEE=1" | "AT+CMGF=0" | "AT+CSCS=\"GSM\"" => {
                            modem.push_reply("\r\nOK\r\n");
                        }
                        "AT+CPIN?" => modem.push_reply("\r\n+CPIN: READY\r\n\r\nOK\r\n"),
                        "AT+CNMI=2,1,0,0,0" | "AT+CPMS=\"SM\",\"SM\",\"SM\"" => {
                            modem.push_reply("\r\nOK\r\n");
                        }
                        "AT+CSQ" => modem.push_reply("\r\n+CSQ: 21,99\r\n\r\nOK\r\n"),
                        "AT+CREG?" => modem.push_reply("\r\n+CREG: 0,1\r\n\r\nOK\r\n"),
                        other if other.starts_with("AT+CMGR=") => {
                            let deliver = build_deliver("hellohello", "+14155550100");
                            modem.push_reply(&format!(
                                "\r\n+CMGR: 0,,{}\r\n{}\r\nOK\r\n",
                                deliver.len() / 2,
                                deliver
                            ));
                        }
                        other if other.starts_with("AT+CMGD=") => modem.push_reply("\r\nOK\r\n"),
                        "AT+CMGL=4" => modem.push_reply("\r\nOK\r\n"),
                        other if other.starts_with("AT+CMGS=") => {
                            modem.push_reply("\r\n> ");
                        }
                        other if other.starts_with("+CM") || other.ends_with('\x1a') => {
                            // The PDU payload after the prompt.
                            modem.push_reply("\r\n+CMGS: 7\r\n\r\nOK\r\n");
                        }
                        _ => modem.push_reply("\r\nOK\r\n"),
                    }
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    });
}

/// Build a minimal SMS-DELIVER PDU hex (GSM 7-bit) for a body from `from`.
fn build_deliver(body: &str, from: &str) -> String {
    // Encode the body as SMS-SUBMIT and reuse its address + user-data bytes
    // in a DELIVER skeleton: this keeps the test independent of codec internals.
    let (_, parts) = pdu::encode_parts(from, body, 0, false).expect("encode");
    let submit = pdu::hex_decode(&parts[0].pdu).expect("hex");
    // Submit layout: SMSC len(1), first(1), MR(1), then TP-DA
    // (len byte, TON byte, digit octets), PID(1), DCS(1), VP(1), UDL(1), UD.
    let digit_len = usize::from(submit[3]);
    let digit_octets = digit_len.div_ceil(2);
    let da_start = 3;
    let da_end = da_start + 2 + digit_octets;
    let dcs_index = da_end + 1;
    let udl_index = dcs_index + 2;
    let dcs = submit[dcs_index];
    let udl = submit[udl_index];
    let ud = &submit[udl_index + 1..];
    let oa = &submit[da_start..da_end];
    // Deliver: SMSC len 0, first 0x04 (MTI=0, no UDHI), TP-OA (len, TON, digits),
    // PID, DCS, TP-SCTS (7), TP-UDL, TP-UD.
    let scts = [0x60u8, 0x20, 0x21, 0x81, 0x95, 0x51, 0x40];
    let mut out = vec![0x00u8, 0x04];
    out.extend_from_slice(oa);
    out.push(0x00); // PID
    out.push(dcs);
    out.extend_from_slice(&scts);
    out.push(udl);
    out.extend_from_slice(ud);
    pdu::hex_encode(&out)
}

#[tokio::test]
async fn session_initializes_and_reads_status() {
    let modem = FakeModem::new();
    spawn_router(modem.clone());
    let mut session = Session::new(Box::new(modem.clone()));
    let info = session.initialize(None).await.expect("initialize");
    assert_eq!(info.signal_dbm, Some(-71));
    assert!(info.registered);
}

#[tokio::test]
async fn session_sends_a_pdu_and_returns_the_message_reference() {
    let modem = FakeModem::new();
    spawn_router(modem.clone());
    let mut session = Session::new(Box::new(modem.clone()));
    session.initialize(None).await.expect("initialize");
    let (_, parts) = pdu::encode_parts("+14155550100", "hello", 0, true).expect("encode");
    let mr = session.send_pdu(&parts[0].pdu).await.expect("send");
    assert_eq!(mr, 7);
    let transcript = modem.sent();
    assert!(transcript.contains("AT+CMGS="), "CMGS issued");
    assert!(transcript.contains('\x1a'), "Ctrl-Z terminated the PDU");
}

#[tokio::test]
async fn session_reads_stored_messages_from_cmgr() {
    let modem = FakeModem::new();
    spawn_router(modem.clone());
    let mut session = Session::new(Box::new(modem.clone()));
    session.initialize(None).await.expect("initialize");
    let pdu_hex = session.read_message(1).await.expect("read message");
    let deliver = pdu::decode_deliver(&pdu_hex).expect("decode");
    assert_eq!(deliver.body, "hellohello");
    assert_eq!(deliver.from, "+14155550100");
}

#[tokio::test]
async fn session_queues_a_urc_interleaved_with_a_reply() {
    let modem = FakeModem::new();
    // The router answers init; then we push a URC before a command reply.
    spawn_router(modem.clone());
    let mut session = Session::new(Box::new(modem.clone()));
    session.initialize(None).await.expect("initialize");
    modem.push_reply("\r\n+CMTI: \"SM\",5\r\n");
    // A command reply arrives after the URC.
    let reply = session.command("AT+CSQ", 500).await.expect("command");
    assert!(reply
        .urcs
        .iter()
        .any(|u| matches!(u, Urc::NewMessage { index: 5 })));
}
