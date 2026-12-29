// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:SMS
// SPDX-License-Identifier: Apache-2.0

//! The modem transport seam (`DESIGN.md` §2.1, §7).
//!
//! A transport is a byte stream to one GSM modem. Two implementations ship:
//! [`SerialTransport`] over a USB serial device (`tokio-serial`, 8N1) and
//! [`TcpTransport`] over a serial-over-TCP AT bridge (`tokio::net::TcpStream`).
//! The in-memory [`FakeModem`] in the test harness implements the same trait.
//!
//! The session owns the byte stream, so a transport is deliberately small:
//! read whatever is available, write a command line, and close. A transport
//! failure is terminal for the session - the worker tears it down and
//! reconnects.

use async_trait::async_trait;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::error::AtError;

/// A byte-stream link to one modem.
#[async_trait]
pub trait ModemTransport: Send {
    /// Read up to `buf.len()` bytes, waiting at most `timeout_ms`.
    ///
    /// Returns `Ok(0)` when the timeout elapsed with no data (an idle line is
    /// normal between replies); `Err` when the link is broken.
    async fn read(&mut self, buf: &mut [u8], timeout_ms: u64) -> Result<usize, AtError>;

    /// Write all of `data` to the modem.
    async fn write(&mut self, data: &[u8]) -> Result<(), AtError>;

    /// Close the link (idempotent).
    async fn close(&mut self) -> Result<(), AtError>;
}

/// A USB serial modem (`/dev/ttyUSB0`, `/dev/ttyACM0`, ...).
pub struct SerialTransport {
    stream: tokio_serial::SerialStream,
}

impl SerialTransport {
    /// Open a serial device at `baud` (8 data bits, no parity, 1 stop bit,
    /// no flow control - the AT modem default).
    ///
    /// `device_path` must have passed [`validate_device_path`] first: the
    /// open itself is a plain path open, so containment is checked there.
    ///
    /// # Errors
    ///
    /// Returns [`AtError::Transport`] when the device cannot be opened.
    pub fn open(device_path: &str, baud: u32) -> Result<Self, AtError> {
        validate_device_path(device_path)?;
        use tokio_serial::SerialPortBuilderExt;
        let builder = tokio_serial::new(device_path, baud)
            .data_bits(tokio_serial::DataBits::Eight)
            .parity(tokio_serial::Parity::None)
            .stop_bits(tokio_serial::StopBits::One)
            .flow_control(tokio_serial::FlowControl::None)
            .timeout(std::time::Duration::from_millis(200));
        let stream = builder
            .open_native_async()
            .map_err(|e| AtError::Transport(format!("open {device_path}: {e}")))?;
        Ok(Self { stream })
    }
}

#[async_trait]
impl ModemTransport for SerialTransport {
    async fn read(&mut self, buf: &mut [u8], timeout_ms: u64) -> Result<usize, AtError> {
        match tokio::time::timeout(
            std::time::Duration::from_millis(timeout_ms),
            self.stream.read(buf),
        )
        .await
        {
            Ok(Ok(n)) => Ok(n),
            Ok(Err(e)) => Err(AtError::Transport(format!("serial read: {e}"))),
            Err(_) => Ok(0),
        }
    }

    async fn write(&mut self, data: &[u8]) -> Result<(), AtError> {
        self.stream
            .write_all(data)
            .await
            .map_err(|e| AtError::Transport(format!("serial write: {e}")))?;
        self.stream
            .flush()
            .await
            .map_err(|e| AtError::Transport(format!("serial flush: {e}")))
    }

    async fn close(&mut self) -> Result<(), AtError> {
        let _ = self.stream.shutdown().await;
        Ok(())
    }
}

/// A serial-over-TCP AT bridge (`host:port`).
pub struct TcpTransport {
    stream: tokio::net::TcpStream,
}

impl TcpTransport {
    /// Connect to a TCP AT bridge.
    ///
    /// `addr` must have passed [`validate_tcp_addr`] first: the connect is a
    /// plain socket connect, so the egress rule is checked there.
    ///
    /// # Errors
    ///
    /// Returns [`AtError::Transport`] when the address is invalid or the
    /// connection fails.
    pub async fn connect(addr: &str) -> Result<Self, AtError> {
        validate_tcp_addr(addr).await?;
        let stream = tokio::net::TcpStream::connect(addr)
            .await
            .map_err(|e| AtError::Transport(format!("connect {addr}: {e}")))?;
        let _ = stream.set_nodelay(true);
        Ok(Self { stream })
    }
}

/// The device root a serial modem path must sit under (`SENTIN8_SMS_DEVICE_ROOT`,
/// default `/dev`).
fn device_root() -> String {
    std::env::var("SENTIN8_SMS_DEVICE_ROOT")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "/dev".to_string())
}

/// Validate a serial modem device path (DESIGN.md §5, hardening §3.22.2).
///
/// The path must be absolute, contain no `..` component, and sit under the
/// configured device root (`/dev` by default). A tenant admin can no longer
/// point the service at an arbitrary host file.
///
/// # Errors
///
/// Returns [`AtError::Transport`] when the path is not contained.
pub fn validate_device_path(path: &str) -> Result<(), AtError> {
    let root = device_root();
    if !path.starts_with('/') {
        return Err(AtError::Transport(format!(
            "serial device_path {path:?} must be absolute"
        )));
    }
    if path.split('/').any(|c| c == ".." || c == ".") {
        return Err(AtError::Transport(format!(
            "serial device_path {path:?} must not contain '.' or '..'"
        )));
    }
    let root = root.trim_end_matches('/');
    if !(path == root || path.starts_with(&format!("{root}/"))) {
        return Err(AtError::Transport(format!(
            "serial device_path {path:?} is outside the configured device root {root:?}"
        )));
    }
    Ok(())
}

/// Validate a TCP AT bridge address (DESIGN.md §5, hardening §3.22.2).
///
/// The address must be `host:port` with a numeric port, and the resolved
/// address must be admitted by the platform egress policy (a non-interior
/// address, or one the operator's `SENTIN8_EGRESS_ALLOW_CIDRS` names). A
/// tenant admin can no longer make the service dial an interior control-plane
/// address.
///
/// # Errors
///
/// Returns [`AtError::Transport`] when the address is malformed, does not
/// resolve, or resolves to a refused address.
pub async fn validate_tcp_addr(addr: &str) -> Result<(), AtError> {
    let (host, port) = addr
        .rsplit_once(':')
        .ok_or_else(|| AtError::Transport(format!("tcp_addr {addr:?} must be host:port")))?;
    if host.is_empty() {
        return Err(AtError::Transport(format!("tcp_addr {addr:?} has no host")));
    }
    if port.parse::<u16>().is_err() {
        return Err(AtError::Transport(format!(
            "tcp_addr {addr:?} port {port:?} is not a valid port"
        )));
    }
    let host_unbracketed = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = host_unbracketed.parse::<std::net::IpAddr>() {
        if !sentin8::middleware::outbound_fetch::address_allowed(ip) {
            return Err(AtError::Transport(format!(
                "tcp_addr {addr:?} resolves to {ip}, a refused (interior) address"
            )));
        }
        return Ok(());
    }
    let resolved = tokio::net::lookup_host((host_unbracketed, 0))
        .await
        .map_err(|e| AtError::Transport(format!("tcp_addr {addr:?} does not resolve: {e}")))?;
    let mut admitted = false;
    for sock in resolved {
        if sentin8::middleware::outbound_fetch::address_allowed(sock.ip()) {
            admitted = true;
        } else {
            return Err(AtError::Transport(format!(
                "tcp_addr {addr:?} resolves to {}, a refused (interior) address",
                sock.ip()
            )));
        }
    }
    if !admitted {
        return Err(AtError::Transport(format!(
            "tcp_addr {addr:?} resolves to no address"
        )));
    }
    Ok(())
}

#[async_trait]
impl ModemTransport for TcpTransport {
    async fn read(&mut self, buf: &mut [u8], timeout_ms: u64) -> Result<usize, AtError> {
        match tokio::time::timeout(
            std::time::Duration::from_millis(timeout_ms),
            self.stream.read(buf),
        )
        .await
        {
            Ok(Ok(n)) => Ok(n),
            Ok(Err(e)) => Err(AtError::Transport(format!("tcp read: {e}"))),
            Err(_) => Ok(0),
        }
    }

    async fn write(&mut self, data: &[u8]) -> Result<(), AtError> {
        self.stream
            .write_all(data)
            .await
            .map_err(|e| AtError::Transport(format!("tcp write: {e}")))?;
        self.stream
            .flush()
            .await
            .map_err(|e| AtError::Transport(format!("tcp flush: {e}")))
    }

    async fn close(&mut self) -> Result<(), AtError> {
        let _ = self.stream.shutdown().await;
        Ok(())
    }
}

/// A transport kind and its connection target, from a modem row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportSpec {
    /// A USB serial device.
    Serial {
        /// Device path (`/dev/ttyUSB0`).
        device_path: String,
        /// Baud rate.
        baud: u32,
    },
    /// A TCP AT bridge.
    Tcp {
        /// `host:port`.
        tcp_addr: String,
    },
}

impl TransportSpec {
    /// Parse a modem row's `transport` + target columns.
    ///
    /// # Errors
    ///
    /// Returns [`AtError::Transport`] when the row is missing its target.
    pub fn from_row(
        transport: &str,
        device_path: Option<&str>,
        baud: i32,
        tcp_addr: Option<&str>,
    ) -> Result<Self, AtError> {
        match transport {
            "serial" => {
                let path = device_path
                    .filter(|p| !p.is_empty())
                    .ok_or_else(|| AtError::Transport("serial modem has no device_path".into()))?;
                Ok(Self::Serial {
                    device_path: path.to_string(),
                    baud: u32::try_from(baud).unwrap_or(115200),
                })
            }
            "tcp" => {
                let addr = tcp_addr
                    .filter(|p| !p.is_empty())
                    .ok_or_else(|| AtError::Transport("tcp modem has no tcp_addr".into()))?;
                Ok(Self::Tcp {
                    tcp_addr: addr.to_string(),
                })
            }
            other => Err(AtError::Transport(format!("unknown transport {other:?}"))),
        }
    }

    /// Open the transport.
    ///
    /// # Errors
    ///
    /// Returns the transport error from opening the device or connecting.
    /// The target is validated first (device root / egress policy) so a row
    /// written before the rule existed still cannot open an unreviewed path or
    /// address.
    pub async fn open(&self) -> Result<Box<dyn ModemTransport>, AtError> {
        match self {
            Self::Serial { device_path, baud } => {
                validate_device_path(device_path)?;
                Ok(Box::new(SerialTransport::open(device_path, *baud)?))
            }
            Self::Tcp { tcp_addr } => {
                validate_tcp_addr(tcp_addr).await?;
                Ok(Box::new(TcpTransport::connect(tcp_addr).await?))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serial_device_path_must_sit_under_the_device_root() {
        // Inside /dev (the default root).
        for path in ["/dev/ttyUSB0", "/dev/ttyACM1", "/dev/serial/by-id/modem"] {
            assert!(
                validate_device_path(path).is_ok(),
                "{path} must be accepted under the device root"
            );
        }
        // Outside /dev, traversal, or relative.
        for path in [
            "/etc/passwd",
            "/dev/../etc/passwd",
            "/dev/./ttyUSB0",
            "ttyUSB0",
            "/devil/ttyUSB0",
            "/",
        ] {
            assert!(
                validate_device_path(path).is_err(),
                "{path:?} must be rejected"
            );
        }
    }

    #[tokio::test]
    async fn tcp_addr_must_be_a_valid_admitted_host_port() {
        // Malformed shapes.
        for addr in [
            "modem.local",
            "modem.local:",
            ":5555",
            "modem.local:notaport",
            "10.0.0.5:0x1",
        ] {
            assert!(
                validate_tcp_addr(addr).await.is_err(),
                "{addr:?} must be rejected"
            );
        }
        // Interior IPv4 literals are refused.
        for addr in [
            "127.0.0.1:5555",
            "10.0.0.5:5555",
            "192.168.1.5:5555",
            "169.254.169.254:80",
        ] {
            assert!(
                validate_tcp_addr(addr).await.is_err(),
                "{addr:?} (interior address) must be refused"
            );
        }
        // A public literal address is admitted.
        assert!(
            validate_tcp_addr("93.184.216.34:5555").await.is_ok(),
            "a public address must be admitted"
        );
    }
}
