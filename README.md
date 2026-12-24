# Sentin8:SMS

**Website: [sentin8.dev](https://sentin8.dev/)** - the platform overview, the security model, and every service reference.

Sentin8:SMS is the platform's SMS delivery adapter for self-hosted GSM
hardware. It owns the modem registry, the AT-command session against each
modem over a USB serial port or a TCP AT bridge, the outbound queue with
retries, inbound receipt with multipart reassembly, status-report
correlation, and the operator surface. Message content, templates, channel
selection and preferences remain with Sentin8:Post.

## 1. Summary

Sentin8:Post fans a notification out across channels and names a gateway
adapter behind each external channel. For the `sms` channel one of the
providers is `sentin8:sms` - a self-hosted GSM modem. Post hands the
rendered message to SMS over one M2M `POST /v1/send` call; SMS selects an
enabled modem in the target environment, encodes the body into one or more
PDUs, queues it, and a per-modem worker drives the AT-command session that
submits it. Inbound messages arrive as `+CMTI` unsolicited result codes and
are stored per environment and emitted on the Bus.

The service is captain-managed like every other platform service. It has no
third-party account and no external sidecar: the modem is the transport.

## 2. Motivation

**Self-hosted SMS is a real deployment constraint.** A regulated or
air-gapped operator cannot reach a carrier HTTP API. A USB GSM modem or a
serial-over-TCP bridge is the practical transport for verification codes and
operational alerts, and it must be a first-class provider next to the hosted
ones rather than an operator script.

**Modem state is target state.** A modem has a lease, a SIM, signal health,
and a storage queue; it exists on one host and belongs to one environment.
Keeping that inside Post would make the message queue carry hardware state
that outlives every message.

**AT is a protocol, not a shell.** PDU-mode encoding, UDH concatenation,
unsolicited result codes that interleave a command reply, and status-report
correlation are protocol work with their own failure modes. A dedicated
service owns the session so no handler can hold a serial port open.

## 3. Architecture & High-Level Design

```mermaid
graph TD
    subgraph POST["sentin8:post"]
        API["/v1/send"]
        REL["inbox_relay"]
        GW["sms channel adapter (provider = sentin8:sms)"]
    end
    subgraph SMS["sentin8:sms"]
        DAPI["/v1/send /v1/messages /v1/inbound"]
        REG[("sms.modems")]
        OUT[("sms.outbound")]
        IN[("sms.inbound")]
        MW["modem_worker (one per modem)"]
        SESS["AT session + PDU codec"]
        TS["SerialTransport"]
        TT["TcpTransport"]
        OB[("sms.outbox")]
    end
    BUS["sentin8:bus"]
    SEC["sentin8:secrets"]
    USB["USB GSM modem"]
    TCP["TCP AT bridge"]

    API --> REL
    REL --> GW
    GW -- "M2M post-sms / POST /v1/send" --> DAPI
    DAPI --> REG
    DAPI --> OUT
    DAPI --> IN
    MW --> OUT
    MW --> IN
    MW --> SESS
    SESS --> TS --> USB
    SESS --> TT --> TCP
    SESS -- "pin_ref" --> SEC
    MW -- "outbox" --> OB --> BUS
```

The only edge between Post and SMS is the M2M `POST /v1/send` call. Neither
service reads the other's tables, and neither is on the other's per-request
path.

## 4. API surface

| Endpoint | Method | Gate |
|---|---|---|
| `/v1/health` | GET | none - liveness; returns the platform `LiveHealth` shape (`status`, `service`, `version`, `build`, `active_connections` when mounted) |
| `/v1/send` | POST | Shield `sentin8:sms:message:send` (M2M `post-sms` or a tenant caller) - enqueue-only, 202 |
| `/v1/messages` · `/v1/messages/{id}` | GET | Shield `sentin8:sms:message:read` - outbound history + detail |
| `/v1/inbound` | GET | Shield `sentin8:sms:message:read` - inbound messages |
| `/v1/admin/ui/{page}` | GET | Shield `sentin8:sms:read` / `sentin8:sms:admin` - SDUI page definitions |
| `/v1/admin/{resource}` | GET | Shield `sentin8:sms:read` / `sentin8:sms:admin` - SDUI table rows |
| `/v1/admin/modems` | POST | Shield `sentin8:sms:modem:write` - create/update/enable/disable a modem |
| `/v1/admin/modems/probe` | POST | Shield `sentin8:sms:modem:write` - immediate signal/registration probe |

## 5. Configuration

| Variable | Default | Meaning |
|---|---|---|
| `SENTIN8_SMS_PORT` | captain-assigned | listener port |
| `SENTIN8_SMS_DATABASE_URL` | derived | the `sentin8` database |
| `SENTIN8_SMS_MAX_ATTEMPTS` | 5 | retry budget before a row is `dlq` |
| `SENTIN8_SMS_LEASE_TTL_SECS` | 30 | modem lease lifetime (renewed every third) |
| `SENTIN8_SMS_SEND_PACING_MS` | 1000 | pacing between PDU parts |
| `SENTIN8_SMS_SCAN_INTERVAL_SECS` | 30 | stored-message recovery scan interval |
| `SENTIN8_SMS_REPORT_DEADLINE_MINS` | 120 | wait for a status report before `unknown` |
| `SENTIN8_SMS_QUEUE_MAX` | 500 | per-modem queued-row cap |
| `SENTIN8_SMS_RETENTION_DAYS` | 30 | retention window for terminal outbound + inbound rows |

## 6. Key Traits and Data Structures

- `ModemTransport`: the seam for the modem link. A serial implementation and
  a TCP implementation ship; the in-memory fake implements the same trait for
  tests.
- `at::Session`: owns the line-oriented exchange over a transport. It
  classifies every line as a final result, an intermediate reply, a prompt,
  or an unsolicited result code, so a URC interleaved with a command reply
  is never lost.
- `pdu`: the wire codec - SMS-SUBMIT encode with GSM 7-bit / UCS-2 and UDH
  concatenation, SMS-DELIVER decode, SMS-STATUS-REPORT decode.
- `ModemRecord`: one modem registry row. `pin_ref` is a reference into
  Sentin8:Secrets and optional; `host` pins a serial modem to the machine
  that owns the device.
- `OutboundRecord` / `InboundRecord`: the durable message records. Their
  status drives the state machines, and their events are payload-complete so
  consumers never call back.

## 7. Rationale, Trade-offs, and Alternatives

**A separate service, not an adapter module.** Compiling the AT driver into
Sentin8:Post would put hardware state and serial I/O in Post, and its
`inbox_relay` would block on modem latency. A separate service also lets the
modem registry outlive any individual message.

**PDU mode, never text mode.** Text mode cannot carry multipart, UCS-2, or
status reports reliably, and it varies by vendor. PDU mode is one codec we
own and test against 3GPP TS 23.040 vectors.

**An in-tree codec rather than a PDU crate.** The codec is small, is the
platform's security-sensitive input surface, and is tested against spec
vectors. Keeping it in-tree avoids a young third-party dependency and a
licence/audit question.

**One worker per modem, lease-based.** A serial device has exactly one
reader and writer. The lease makes the worker exclusive across instances on
the same host and lets a crashed instance's modem be reclaimed after the TTL
without an operator action.

**Modems are environment-owned.** A modem belongs to one environment. That
removes cross-environment reply disambiguation and makes the tenant boundary
the same as every other table's.

**Rejected alternative: an external SMS gateway sidecar (Gammu/Kannel).**
A separate daemon would add a deployment artifact outside Sentin8:Captain's
supervision, a second credential store, and a component whose failure mode
the platform does not model.

**Rejected alternative: a hosted SMS provider only.** Self-hosted hardware
is the deployment constraint the service exists to cover; hosted providers
remain the other `sms` gateway providers.

## Internal Implementation & Invariants

- Every modem row belongs to one environment; there is no platform-plane
  modem row and no cross-environment modem read.
- `pin_ref` is NULL or a `secrets://` reference. A row containing a literal
  PIN is a defect.
- One worker task holds a modem lease; a lease renewal that updates zero
  rows stops the task.
- Every state transition that emits an event writes the outbox row in the
  same transaction as the state change.
- An outbound row that reached `sent` is never retried.
- The PDU codec refuses malformed input; the worker records the error and
  still deletes the SIM slot so a corrupt message cannot block the queue.

## Full documentation

- [DESIGN.md](DESIGN.md) - Detailed Design Document (wire-level and table-level).
- [BUSINESS.md](BUSINESS.md) - Business Requirements & Functionality.
- [PRODUCT.md](PRODUCT.md) - product overview and use cases.
- [SECURITY.md](SECURITY.md) - the platform security model.
