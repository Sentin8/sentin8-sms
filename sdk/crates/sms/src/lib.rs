// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:SMS
// SPDX-License-Identifier: Apache-2.0

//! # sentin8-sms
//!
//! Contract types for Sentin8:SMS - the platform's self-hosted SMS
//! delivery service.
//!
//! Consuming services (platform or vertical) enqueue a message through
//! Sentin8:Post's `sms` channel (provider `sentin8:sms`) or `POST /v1/send`,
//! and consume the payload-complete `sentin8:sms:message:*` events. The
//! event contract is the integration surface - consumers never call back
//! for state.

use serde::{Deserialize, Serialize};

/// The outbound message status vocabulary (mirrors `sms.outbound.status`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MessageStatus {
    /// Enqueued, waiting for a modem worker.
    Queued,
    /// Claimed by a worker and being submitted.
    Sending,
    /// Every part was accepted by the modem (awaiting a status report).
    Sent,
    /// Every part was reported delivered by the SMSC.
    Delivered,
    /// A part failed permanently or the retry budget was exhausted.
    Failed,
    /// The retry budget was exhausted.
    Dlq,
    /// No status report arrived before the deadline.
    Unknown,
}

impl MessageStatus {
    /// The wire string (`queued` | `sending` | `sent` | `delivered` |
    /// `failed` | `dlq` | `unknown`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Sending => "sending",
            Self::Sent => "sent",
            Self::Delivered => "delivered",
            Self::Failed => "failed",
            Self::Dlq => "dlq",
            Self::Unknown => "unknown",
        }
    }
}

/// The body encoding a message was sent with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Encoding {
    /// GSM 7-bit default alphabet (160 characters per part, 153 with UDH).
    Gsm7,
    /// UCS-2 (70 characters per part, 67 with UDH).
    Ucs2,
}

impl Encoding {
    /// The wire string (`gsm7` | `ucs2`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Gsm7 => "gsm7",
            Self::Ucs2 => "ucs2",
        }
    }
}

/// One part of an outbound message as submitted to the modem.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartRef {
    /// 1-based part number.
    pub part: i32,
    /// The TP-MR message reference the modem reported for this part.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mr: Option<i32>,
    /// `submitted` | `delivered` | `failed` | `unknown`.
    pub status: String,
}

/// A `sentin8:sms:message:*` event payload (the consumer contract).
///
/// Payload-complete by design: every event carries the message id, the
/// destination, the body, the encoding, and the timestamps - a consumer
/// reacts without calling back.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmsEvent {
    /// The outbound or inbound message id (stable across events).
    pub message_id: uuid::Uuid,
    /// The owning environment.
    pub env_id: uuid::Uuid,
    /// The modem that carried or received the message.
    pub modem_id: uuid::Uuid,
    /// The peer MSISDN (E.164 where known).
    pub peer_msisdn: String,
    /// The message body (reassembled for inbound multipart).
    pub body: String,
    /// The encoding (`gsm7` | `ucs2`).
    pub encoding: String,
    /// Number of parts the message was split into (1 for single-part).
    pub parts_total: i32,
    /// The message status at the time of the event.
    pub status: String,
    /// The failure reason when `status` is `failed` or `dlq`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// RFC 3339 timestamp of the event.
    pub at: String,
}

/// The outbound enqueue request body (`POST /v1/send`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendRequest {
    /// The destination MSISDN (E.164, for example `+14155550100`).
    pub to: String,
    /// The message body.
    pub body: String,
    /// Optional sender override (the modem's SIM number by default).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    /// Optional client idempotency key (dedupes enqueue).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
}

/// The outbound enqueue response (`POST /v1/send` 202).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendResponse {
    /// The outbound row id.
    pub id: uuid::Uuid,
    /// The row's status at enqueue (`queued`, or the existing row's status
    /// on an idempotent replay).
    pub status: String,
}

/// An outbound message projection (`GET /v1/messages` item and detail).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutboundMessage {
    /// The outbound row id.
    pub id: uuid::Uuid,
    /// The owning environment.
    pub env_id: uuid::Uuid,
    /// The modem that selected (or carries) the message.
    pub modem_id: Option<uuid::Uuid>,
    /// Destination MSISDN.
    pub to_msisdn: String,
    /// Sender override, when given.
    pub from_msisdn: Option<String>,
    /// Message body.
    pub body: String,
    /// Body encoding (`gsm7` | `ucs2`).
    pub encoding: String,
    /// Parts the message was split into.
    pub parts_total: i32,
    /// Parts submitted so far.
    pub parts_sent: i32,
    /// Per-part submission references.
    pub part_refs: Vec<PartRef>,
    /// Status (`queued` | `sending` | `sent` | `delivered` | `failed` | `dlq` | `unknown`).
    pub status: String,
    /// Attempts made.
    pub attempts: i32,
    /// Retry budget.
    pub max_attempts: i32,
    /// Last error, when any.
    pub last_error: Option<String>,
    /// RFC 3339 creation timestamp.
    pub created_at: String,
    /// RFC 3339 last update timestamp.
    pub updated_at: String,
}

/// An inbound message projection (`GET /v1/inbound` item).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InboundMessage {
    /// The inbound row id.
    pub id: uuid::Uuid,
    /// The owning environment.
    pub env_id: uuid::Uuid,
    /// The modem that received the message.
    pub modem_id: uuid::Uuid,
    /// Sender MSISDN.
    pub from_msisdn: String,
    /// Destination MSISDN (the modem's number where known).
    pub to_msisdn: Option<String>,
    /// Reassembled message body.
    pub body: String,
    /// Body encoding (`gsm7` | `ucs2`).
    pub encoding: String,
    /// Number of parts the message consisted of.
    pub parts_total: i32,
    /// The SMSC timestamp (TP-SCTS), RFC 3339.
    pub tp_scts: Option<String>,
    /// RFC 3339 receipt timestamp.
    pub received_at: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_and_encoding_wire_strings() {
        assert_eq!(MessageStatus::Queued.as_str(), "queued");
        assert_eq!(MessageStatus::Unknown.as_str(), "unknown");
        assert_eq!(Encoding::Gsm7.as_str(), "gsm7");
        assert_eq!(Encoding::Ucs2.as_str(), "ucs2");
    }

    #[test]
    fn sms_event_round_trips() {
        let ev = SmsEvent {
            message_id: uuid::Uuid::new_v4(),
            env_id: uuid::Uuid::new_v4(),
            modem_id: uuid::Uuid::new_v4(),
            peer_msisdn: "+14155550100".into(),
            body: "hello".into(),
            encoding: "gsm7".into(),
            parts_total: 1,
            status: "sent".into(),
            error: None,
            at: "2026-01-01T00:00:00Z".into(),
        };
        let json = serde_json::to_value(&ev).expect("serialize");
        assert!(json.get("error").is_none(), "absent error omitted");
        let back: SmsEvent = serde_json::from_value(json).expect("round trip");
        assert_eq!(back.message_id, ev.message_id);
        assert_eq!(back.status, "sent");
    }

    #[test]
    fn send_request_defaults_optional_fields() {
        let req: SendRequest =
            serde_json::from_str(r#"{"to":"+14155550100","body":"hi"}"#).expect("parse");
        assert!(req.from.is_none());
        assert!(req.idempotency_key.is_none());
    }
}
