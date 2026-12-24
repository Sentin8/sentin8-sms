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
    /// # Errors
    ///
    /// Returns [`AtError::Transport`] when the device cannot be opened.
    pub fn open(device_path: &str, baud: u32) -> Result<Self, AtError> {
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
    /// # Errors
    ///
    /// Returns [`AtError::Transport`] when the address is invalid or the
    /// connection fails.
    pub async fn connect(addr: &str) -> Result<Self, AtError> {
        let stream = tokio::net::TcpStream::connect(addr)
            .await
            .map_err(|e| AtError::Transport(format!("connect {addr}: {e}")))?;
        let _ = stream.set_nodelay(true);
        Ok(Self { stream })
    }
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
    pub async fn open(&self) -> Result<Box<dyn ModemTransport>, AtError> {
        match self {
            Self::Serial { device_path, baud } => {
                Ok(Box::new(SerialTransport::open(device_path, *baud)?))
            }
            Self::Tcp { tcp_addr } => Ok(Box::new(TcpTransport::connect(tcp_addr).await?)),
        }
    }
}
