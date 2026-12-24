// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:SMS
// SPDX-License-Identifier: Apache-2.0

//! Error types for the PDU codec and the AT session.

use thiserror::Error;

/// A PDU encode/decode failure.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PduError {
    /// The TPDU is structurally invalid.
    #[error("malformed PDU: {0}")]
    Malformed(&'static str),
    /// The TPDU ended before a required field.
    #[error("truncated PDU: {0}")]
    Truncated(&'static str),
    /// The address is not a valid E.164/national number.
    #[error("invalid address: {0}")]
    InvalidAddress(String),
    /// The TP-SCTS/TP-DT timestamp is not valid BCD.
    #[error("invalid timestamp")]
    InvalidTimestamp,
    /// The data coding scheme is not a supported text alphabet.
    #[error("unsupported data coding scheme 0x{0:02X}")]
    UnsupportedDcs(u8),
    /// The body is empty.
    #[error("empty message body")]
    EmptyBody,
    /// The body needs more parts than a UDH can number (255).
    #[error("message needs more than 255 parts")]
    TooManyParts,
    /// The body contains a character not representable in GSM 7-bit and the
    /// caller pinned the encoding.
    #[error("character not representable in GSM 7-bit")]
    UnsupportedCharacter,
}

/// An AT session failure.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AtError {
    /// The transport failed to open or read/write.
    #[error("transport: {0}")]
    Transport(String),
    /// The modem answered `ERROR` or `+CMS ERROR`.
    #[error("modem error: {0}")]
    Modem(String),
    /// The command did not complete before its timeout.
    #[error("command timed out: {0}")]
    Timeout(String),
    /// The reply could not be parsed as a valid AT response.
    #[error("unexpected reply: {0}")]
    Unexpected(String),
    /// The SIM is not ready (PIN required, PUK locked, absent).
    #[error("sim not ready: {0}")]
    SimNotReady(String),
}

impl From<PduError> for AtError {
    fn from(e: PduError) -> Self {
        AtError::Unexpected(format!("pdu: {e}"))
    }
}
