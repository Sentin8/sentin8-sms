// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:SMS
// SPDX-License-Identifier: Apache-2.0

//! The AT-command session (`DESIGN.md` §2.1, §2.5, §2.6).
//!
//! One [`Session`] owns one [`ModemTransport`]. It speaks the line-oriented
//! AT protocol (3GPP TS 27.007 / 27.005) in PDU mode: every response line is
//! classified as a final result (`OK`, `ERROR`, `+CMS ERROR`, `+CME ERROR`),
//! an intermediate reply (`>` prompt, `+CMGS`, `+CMGR`), a data line, or an
//! unsolicited result code (`+CMTI`, `+CDSI`, `+CDS`). That classification is
//! what makes an interleaved URC safe: a URC that arrives while a command is
//! in flight is queued for the worker instead of being mistaken for the
//! command's reply.
//!
//! Every command has a bounded timeout. A timeout or a transport error is
//! terminal for the session: the worker closes it and reconnects.

use std::time::Duration;

use crate::error::AtError;
use crate::pdu;
use crate::transport::ModemTransport;

/// Default time a single AT command may take before it times out.
const COMMAND_TIMEOUT_MS: u64 = 10_000;
/// Slightly longer for `AT+CMGS` (the modem waits for the PDU).
const SEND_TIMEOUT_MS: u64 = 30_000;

/// An unsolicited result code surfaced to the worker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Urc {
    /// A new message arrived at SIM storage index `index`.
    NewMessage {
        /// The SIM storage index to read with `AT+CMGR`.
        index: i64,
    },
    /// A new status report arrived at SIM storage index `index`.
    NewStatusReport {
        /// The SIM storage index to read with `AT+CMGR`.
        index: i64,
    },
    /// Any other URC line (kept for diagnostics).
    Other(String),
}

/// The outcome of one command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandReply {
    /// Intermediate lines before the final result (for example `+CSQ: 21,99`).
    pub lines: Vec<String>,
    /// Lines classified as URC while the command ran.
    pub urcs: Vec<Urc>,
}

/// The modem's current readiness, as read during session initialization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModemInfo {
    /// Signal strength in dBm (from `AT+CSQ`; `None` when unknown).
    pub signal_dbm: Option<i32>,
    /// Whether the modem is registered on a network.
    pub registered: bool,
}

/// A live AT session over one transport.
pub struct Session {
    transport: Box<dyn ModemTransport>,
    /// Bytes read but not yet consumed as a complete line.
    buffer: Vec<u8>,
    /// URCs classified while waiting for a reply, in arrival order.
    pending_urcs: Vec<Urc>,
}

impl Session {
    /// Create a session over an open transport.
    pub fn new(transport: Box<dyn ModemTransport>) -> Self {
        Self {
            transport,
            buffer: Vec::new(),
            pending_urcs: Vec::new(),
        }
    }

    /// Initialise the modem for PDU mode (`DESIGN.md` §1).
    ///
    /// Runs `ATE0`, `ATQ`, `AT+CMEE=1`, `AT+CMGF=0`, `AT+CSCS="GSM"`, then
    /// checks the SIM (`AT+CPIN?`; enters the pin when one is supplied) and
    /// arms new-message notifications (`AT+CNMI=2,1,0,0,0`).
    ///
    /// # Errors
    ///
    /// Returns [`AtError::SimNotReady`] when the SIM needs a PIN and none was
    /// supplied, and the transport/timeout errors unchanged.
    pub async fn initialize(&mut self, pin: Option<&str>) -> Result<ModemInfo, AtError> {
        self.command("ATE0", COMMAND_TIMEOUT_MS).await?;
        // Quiet mode: only result codes and URCs.
        let _ = self.command("ATQ", COMMAND_TIMEOUT_MS).await;
        self.command("AT+CMEE=1", COMMAND_TIMEOUT_MS).await?;
        self.command("AT+CMGF=0", COMMAND_TIMEOUT_MS).await?;
        self.command("AT+CSCS=\"GSM\"", COMMAND_TIMEOUT_MS).await?;

        // SIM readiness - +CPIN: READY, or a PIN request.
        let reply = self.command("AT+CPIN?", COMMAND_TIMEOUT_MS).await?;
        let pin_state = reply
            .lines
            .iter()
            .find_map(|l| l.strip_prefix("+CPIN:"))
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        if pin_state.eq_ignore_ascii_case("SIM PIN") {
            let Some(pin) = pin.filter(|p| !p.is_empty()) else {
                return Err(AtError::SimNotReady(
                    "SIM PIN required but not configured".into(),
                ));
            };
            // Never log the PIN; the command string is built locally.
            self.command(&format!("AT+CPIN=\"{pin}\""), COMMAND_TIMEOUT_MS)
                .await?;
        } else if !pin_state.eq_ignore_ascii_case("READY") {
            return Err(AtError::SimNotReady(format!(
                "SIM state: {}",
                if pin_state.is_empty() {
                    "unknown"
                } else {
                    &pin_state
                }
            )));
        }
        // PUK lock or absent SIM surface as a modem error on AT+CPIN?.

        // New-message notification: +CMTI into SIM storage, no direct routing.
        let _ = self.command("AT+CNMI=2,1,0,0,0", COMMAND_TIMEOUT_MS).await;
        // Report format text is not used (PDU mode); select the SM storage.
        let _ = self
            .command("AT+CPMS=\"SM\",\"SM\",\"SM\"", COMMAND_TIMEOUT_MS)
            .await;

        let info = self.query_status().await?;
        Ok(info)
    }

    /// Query signal strength and registration (`AT+CSQ`, `AT+CREG?`).
    ///
    /// # Errors
    ///
    /// Propagates transport/timeout/modem errors.
    pub async fn query_status(&mut self) -> Result<ModemInfo, AtError> {
        let csq = self.command("AT+CSQ", COMMAND_TIMEOUT_MS).await?;
        let signal_dbm = csq.lines.iter().find_map(|l| parse_csq(l));
        let creg = self.command("AT+CREG?", COMMAND_TIMEOUT_MS).await?;
        let registered = creg
            .lines
            .iter()
            .find_map(|l| parse_creg(l))
            .unwrap_or(false);
        Ok(ModemInfo {
            signal_dbm,
            registered,
        })
    }

    /// Send one command line and wait for its final result.
    ///
    /// `cmd` is the command WITHOUT the trailing carriage return (the session
    /// appends `\r`).
    ///
    /// # Errors
    ///
    /// Returns [`AtError::Modem`] on `ERROR` / `+CMS ERROR` / `+CME ERROR`,
    /// [`AtError::Timeout`] when no final result arrives in time, and
    /// [`AtError::Transport`] when the link fails.
    pub async fn command(&mut self, cmd: &str, timeout_ms: u64) -> Result<CommandReply, AtError> {
        let mut line = String::with_capacity(cmd.len() + 1);
        line.push_str(cmd);
        line.push('\r');
        self.transport.write(line.as_bytes()).await?;
        self.read_until_final(timeout_ms, false).await
    }

    /// Submit one PDU: `AT+CMGS=<length>` then the hex PDU followed by Ctrl-Z.
    ///
    /// Returns the modem's message reference from `+CMGS: <ref>`.
    ///
    /// # Errors
    ///
    /// Returns [`AtError::Modem`] on `+CMS ERROR` (classified by the caller),
    /// [`AtError::Timeout`] when the prompt or the result does not arrive,
    /// and [`AtError::Unexpected`] when no `+CMGS` reference was returned.
    pub async fn send_pdu(&mut self, pdu_hex: &str) -> Result<i32, AtError> {
        let octet_len = pdu_hex.len() / 2;
        self.transport
            .write(format!("AT+CMGS={octet_len}\r").as_bytes())
            .await?;
        // Wait for the `>` prompt before sending the PDU.
        self.read_until_prompt(SEND_TIMEOUT_MS).await?;
        let mut payload = String::with_capacity(pdu_hex.len() + 1);
        payload.push_str(pdu_hex);
        payload.push('\x1a');
        self.transport.write(payload.as_bytes()).await?;
        let reply = self.read_until_final(SEND_TIMEOUT_MS, false).await?;
        reply
            .lines
            .iter()
            .find_map(|l| {
                l.strip_prefix("+CMGS:")
                    .and_then(|v| v.trim().parse::<i32>().ok())
            })
            .ok_or_else(|| AtError::Unexpected("AT+CMGS returned no message reference".into()))
    }

    /// Read one stored message PDU at SIM `index` (`AT+CMGR=<index>`).
    ///
    /// # Errors
    ///
    /// Returns [`AtError::Unexpected`] when the reply carries no PDU.
    pub async fn read_message(&mut self, index: i64) -> Result<String, AtError> {
        let reply = self
            .command(&format!("AT+CMGR={index}"), COMMAND_TIMEOUT_MS)
            .await?;
        let pdu_line = reply
            .lines
            .iter()
            .find(|l| {
                let t = l.trim();
                t.len() >= 2 && t.len() % 2 == 0 && t.bytes().all(|b| b.is_ascii_hexdigit())
            })
            .ok_or_else(|| AtError::Unexpected("AT+CMGR returned no PDU".into()))?;
        pdu::parse_stored_pdu(pdu_line).map_err(AtError::from)
    }

    /// List all stored messages (`AT+CMGL=4`) and return their PDUs.
    ///
    /// Used for the crash-recovery scan: any message whose `+CMTI` was lost
    /// is read here. An empty store returns an empty list.
    ///
    /// # Errors
    ///
    /// Propagates transport/timeout/modem errors.
    pub async fn list_messages(&mut self) -> Result<Vec<(i64, String)>, AtError> {
        let reply = self.command("AT+CMGL=4", COMMAND_TIMEOUT_MS).await?;
        let mut out = Vec::new();
        let mut pending_index: Option<i64> = None;
        for line in &reply.lines {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("+CMGL:") {
                // +CMGL: <index>,<stat>,[alpha,]<length>
                pending_index = rest
                    .trim()
                    .split(',')
                    .next()
                    .and_then(|v| v.trim().parse::<i64>().ok());
                continue;
            }
            if let Some(index) = pending_index.take() {
                if let Ok(pdu) = pdu::parse_stored_pdu(trimmed) {
                    out.push((index, pdu));
                }
            }
        }
        Ok(out)
    }

    /// Delete a stored message (`AT+CMGD=<index>`).
    ///
    /// # Errors
    ///
    /// Propagates transport/timeout/modem errors.
    pub async fn delete_message(&mut self, index: i64) -> Result<(), AtError> {
        self.command(&format!("AT+CMGD={index}"), COMMAND_TIMEOUT_MS)
            .await?;
        Ok(())
    }

    /// Return URCs classified while commands ran, draining the queue.
    pub fn drain_urcs(&mut self) -> Vec<Urc> {
        std::mem::take(&mut self.pending_urcs)
    }

    /// Close the underlying transport.
    pub async fn close(&mut self) {
        let _ = self.transport.close().await;
    }

    // ── Line-oriented reader ──────────────────────────────────────────────

    /// Read until the `>` prompt (the `AT+CMGS` intermediate reply).
    ///
    /// The prompt is the byte `>` at the end of the buffer with NO newline
    /// after it (`\r\n> `): the modem waits for the PDU before it ever sends
    /// a terminator. A complete line may also carry the prompt.
    async fn read_until_prompt(&mut self, timeout_ms: u64) -> Result<(), AtError> {
        let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms);
        loop {
            // A complete line may arrive first (a URC or an error).
            while let Some(line) = self.take_line() {
                let trimmed = line.trim();
                if trimmed == ">" {
                    return Ok(());
                }
                if let Some(err) = classify_final_error(trimmed) {
                    return Err(AtError::Modem(err));
                }
                if !trimmed.is_empty() {
                    self.note_line(trimmed);
                }
            }
            // The prompt arrives without a newline: `\r\n>` (optionally a
            // trailing space). Consume it when the tail of the buffer is the
            // prompt.
            if let Some(pos) = self.buffer.iter().position(|b| *b == b'>') {
                // Only treat it as the prompt when nothing but whitespace
                // follows it.
                if self.buffer[pos + 1..]
                    .iter()
                    .all(|b| b.is_ascii_whitespace())
                {
                    self.buffer.clear();
                    return Ok(());
                }
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(AtError::Timeout("AT+CMGS prompt".into()));
            }
            self.fill(remaining.as_millis() as u64).await?;
        }
    }

    /// Read lines until a final result (`OK` or an error) or the timeout.
    async fn read_until_final(
        &mut self,
        timeout_ms: u64,
        _ignore_errors: bool,
    ) -> Result<CommandReply, AtError> {
        let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms);
        let mut lines: Vec<String> = Vec::new();
        let mut urcs: Vec<Urc> = Vec::new();
        loop {
            if let Some(line) = self.take_line() {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if trimmed == "OK" {
                    return Ok(CommandReply { lines, urcs });
                }
                if let Some(err) = classify_final_error(trimmed) {
                    return Err(AtError::Modem(err));
                }
                if let Some(urc) = parse_urc(trimmed) {
                    // A URC interleaved with a command reply is queued for
                    // the worker, never mistaken for reply data.
                    urcs.push(urc.clone());
                    self.pending_urcs.push(urc);
                    continue;
                }
                lines.push(trimmed.to_string());
                continue;
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(AtError::Timeout("AT command".into()));
            }
            self.fill(remaining.as_millis() as u64).await?;
        }
    }

    /// Note a non-final line read while waiting for the `>` prompt.
    fn note_line(&mut self, trimmed: &str) {
        if let Some(urc) = parse_urc(trimmed) {
            self.pending_urcs.push(urc);
        }
    }

    /// Read one more chunk into the buffer, waiting at most `timeout_ms`.
    async fn fill(&mut self, timeout_ms: u64) -> Result<(), AtError> {
        let mut chunk = [0u8; 512];
        let n = self.transport.read(&mut chunk, timeout_ms).await?;
        if n > 0 {
            self.buffer.extend_from_slice(&chunk[..n]);
        }
        Ok(())
    }

    /// Pop one complete line (`\n` terminated; `\r` stripped) from the buffer.
    fn take_line(&mut self) -> Option<String> {
        let pos = self.buffer.iter().position(|b| *b == b'\n')?;
        let mut line: Vec<u8> = self.buffer.drain(..=pos).collect();
        while line.last() == Some(&b'\n') || line.last() == Some(&b'\r') {
            line.pop();
        }
        while line.first() == Some(&b'\r') {
            line.remove(0);
        }
        Some(String::from_utf8_lossy(&line).to_string())
    }
}

/// Recognise a final error result and return its text.
fn classify_final_error(line: &str) -> Option<String> {
    if line == "ERROR" || line.starts_with("+CMS ERROR:") || line.starts_with("+CME ERROR:") {
        return Some(line.to_string());
    }
    None
}

/// Classify a line as an unsolicited result code, if it is one.
///
/// `+CMTI: "SM",<index>` is the new-message URC; `+CDSI: "SM",<index>` is the
/// new-status-report URC. Both carry a SIM storage index the worker reads with
/// `AT+CMGR`. A direct `+CDS: <len>` is left as an `Other` line so the worker
/// can read the following PDU line; `+CMGR`/`+CMGL` lines are data, not URCs.
fn parse_urc(line: &str) -> Option<Urc> {
    if let Some(rest) = line.strip_prefix("+CMTI:") {
        let index = rest
            .split(',')
            .nth(1)
            .and_then(|v| v.trim().parse::<i64>().ok())?;
        return Some(Urc::NewMessage { index });
    }
    if let Some(rest) = line.strip_prefix("+CDSI:") {
        let index = rest
            .split(',')
            .nth(1)
            .and_then(|v| v.trim().parse::<i64>().ok())?;
        return Some(Urc::NewStatusReport { index });
    }
    if line.starts_with("+CDS:") {
        return Some(Urc::Other(line.to_string()));
    }
    None
}

/// Parse `+CSQ: <rssi>,<ber>` into dBm (`<rssi>` 0..=31 maps 113..=-51 dBm;
/// 99 means unknown).
fn parse_csq(line: &str) -> Option<i32> {
    let rest = line.strip_prefix("+CSQ:")?;
    let rssi: i32 = rest.trim().split(',').next()?.trim().parse().ok()?;
    if (0..=31).contains(&rssi) {
        Some(-113 + 2 * rssi)
    } else {
        None
    }
}

/// Parse `+CREG: <n>,<stat>`: registered when `stat` is 1 (home) or 5 (roaming).
fn parse_creg(line: &str) -> Option<bool> {
    let rest = line.strip_prefix("+CREG:")?;
    let stat = rest.trim().split(',').nth(1)?.trim().parse::<u8>().ok()?;
    Some(stat == 1 || stat == 5)
}

/// Classify a `+CMS ERROR: <code>` into permanent vs transient, following the
/// service's failure taxonomy (`DESIGN.md` §6).
///
/// Permanent means the request will not be accepted by retrying it: the
/// modem rejects the operation or the message itself (3GPP TS 27.005 codes
/// 301 "SMS service of ME reserved", 302 "operation not allowed",
/// 303 "operation not supported", 304/305 "invalid PDU/text mode
/// parameter", 321 "invalid memory index", 330 "SMSC address unknown").
/// Everything else - network, SIM and memory conditions (310-318, 320, 322,
/// 331, 332, 500) - is transient and retried on the curve.
pub fn classify_cms_error(text: &str) -> bool {
    // Returns true when the error is PERMANENT.
    let code = text
        .strip_prefix("+CMS ERROR:")
        .and_then(|rest| rest.trim().parse::<u32>().ok());
    matches!(code, Some(301 | 302 | 303 | 304 | 305 | 321 | 330))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csq_and_creg_parse() {
        assert_eq!(parse_csq("+CSQ: 21,99"), Some(-71));
        assert_eq!(parse_csq("+CSQ: 99,99"), None);
        assert_eq!(parse_creg("+CREG: 0,1"), Some(true));
        assert_eq!(parse_creg("+CREG: 0,5"), Some(true));
        assert_eq!(parse_creg("+CREG: 2,0"), Some(false));
    }

    #[test]
    fn urc_classification() {
        assert_eq!(
            parse_urc("+CMTI: \"SM\",12"),
            Some(Urc::NewMessage { index: 12 })
        );
        assert_eq!(
            parse_urc("+CDSI: \"SM\",3"),
            Some(Urc::NewStatusReport { index: 3 })
        );
        assert_eq!(parse_urc("+CMGR: 0,,42"), None);
        assert_eq!(parse_urc("OK"), None);
    }

    #[test]
    fn final_error_classification() {
        assert!(classify_final_error("ERROR").is_some());
        assert!(classify_final_error("+CMS ERROR: 321").is_some());
        assert!(classify_final_error("+CME ERROR: 10").is_some());
        assert!(classify_final_error("OK").is_none());
        assert!(classify_final_error("+CSQ: 21,99").is_none());
    }

    #[test]
    fn permanent_vs_transient_cms_error() {
        // Rejected operations / invalid parameters / unknown SMSC: permanent.
        assert!(classify_cms_error("+CMS ERROR: 302"));
        assert!(classify_cms_error("+CMS ERROR: 321"));
        assert!(classify_cms_error("+CMS ERROR: 330"));
        // Network, SIM and memory conditions are transient (retried).
        assert!(!classify_cms_error("+CMS ERROR: 310"));
        assert!(!classify_cms_error("+CMS ERROR: 331"));
        assert!(!classify_cms_error("+CMS ERROR: 332"));
        assert!(!classify_cms_error("+CMS ERROR: 500"));
    }
}
