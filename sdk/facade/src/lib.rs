// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:SMS
// SPDX-License-Identifier: Apache-2.0

//! sentin8-sms-sdk - per-service SDK mini-facade (SDD §3.1).
//!
//! Re-exports the Sentin8:SMS contracts crate. No logic, no features
//! (SDD-4b). Consumers import as `use sentin8_sms_sdk::sms::…`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

/// The sms crate - the `SmsEvent` consumer contract, the message status
/// vocabulary, and the outbound/inbound wire shapes.
pub mod sms {
    pub use sentin8_sms::*;
}
