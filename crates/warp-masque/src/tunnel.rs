//! MASQUE CONNECT-IP tunnel (Phase 0 core — in progress).
//!
//! This module will establish Cloudflare's MASQUE tunnel and expose a bytestream
//! of IP packets to a userspace netstack. It is the highest-risk part of the
//! project because Cloudflare's CONNECT-IP is **not** RFC-9484-clean; the
//! reference client uses a forked connect-ip implementation. The exact wire
//! contract to reproduce (verified against the public WARP client behaviour; see
//! DESIGN.md for provenance and citations):
//!
//! ## HTTP/3 path (default)
//! - Dial QUIC/UDP to the endpoint from [`WarpConfig::endpoint_v4`]/`_v6` on port
//!   [`MASQUE_PORT`], ALPN `h3`, TLS 1.3.
//! - TLS is **mTLS with a self-signed cert**: present a 24h self-signed X.509
//!   wrapping the device P-256 key; do NOT validate the server via PKI — instead
//!   pin the server cert's public key to `endpoint_pub_key`. SNI = [`CONNECT_SNI`]
//!   (which deliberately does not match the endpoint IP).
//! - Set QUIC connection id length to [`QUIC_CONNECTION_ID_LEN`] (the backend
//!   otherwise intermittently emits PROTOCOL_VIOLATION).
//! - Open HTTP/3 with datagrams enabled and additional setting
//!   [`H3_SETTING_DATAGRAM_00`]`=1` (legacy id the official client still sends).
//! - Issue an Extended CONNECT with `:protocol =` [`CONNECT_PROTOCOL`]
//!   (**`cf-connect-ip`**, the non-standard value), `:authority`/URI from
//!   [`CONNECT_URI`], an empty `User-Agent`, and the capsule protocol enabled.
//!   Proceed even if the peer did not advertise `ENABLE_CONNECT_PROTOCOL`.
//! - On HTTP 200, IP packets flow as HTTP Datagrams: each QUIC DATAGRAM is
//!   `varint(quarter_stream_id) || varint(context_id=0) || <full IP packet>`.
//!   Context id 0 (uncompressed full packet) is the only one used.
//!
//! ## HTTP/2 fallback (`--http2`, QUIC-blocked networks)
//! - TCP+TLS (ALPN `h2`) to [`config::DEFAULT_ENDPOINT_H2_V4`] on [`MASQUE_PORT`],
//!   same mTLS identity/pinning.
//! - Extended CONNECT (RFC 8441) with `:protocol = cf-connect-ip`, plus headers
//!   `cf-connect-proto: cf-connect-ip` and `pq-enabled: false`.
//! - Datagrams are carried by the Capsule Protocol (RFC 9297): each packet is a
//!   DATAGRAM capsule (type `0x00`) whose value is `varint(context_id=0) || IP`.
//!
//! ## Addressing / MTU
//! - Our tunnel addresses are **static** from registration
//!   ([`WarpConfig::ipv4`]/`ipv6`); there is no ADDRESS_ASSIGN capsule to await.
//! - Interface MTU is [`TUNNEL_MTU`].

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

use crate::config::WarpConfig;
use crate::error::{Error, Result};
use crate::keys::DeviceKeypair;
use crate::tls::tunnel_client_config;

/// UDP/TCP port for the MASQUE endpoints.
pub const MASQUE_PORT: u16 = 443;
/// TLS SNI used for the tunnel handshake (intentionally != endpoint IP).
pub const CONNECT_SNI: &str = "consumer-masque.cloudflareclient.com";
/// Extended-CONNECT `:protocol` value — Cloudflare's non-standard variant.
pub const CONNECT_PROTOCOL: &str = "cf-connect-ip";
/// The fixed request target used for the CONNECT-IP session.
pub const CONNECT_URI: &str = "https://cloudflareaccess.com";
/// QUIC connection id length the backend expects to avoid PROTOCOL_VIOLATION.
pub const QUIC_CONNECTION_ID_LEN: usize = 20;
/// Legacy `SETTINGS_H3_DATAGRAM_00` id the official client still advertises.
pub const H3_SETTING_DATAGRAM_00: u64 = 0x276;
/// Tunnel interface MTU.
pub const TUNNEL_MTU: usize = 1280;
/// CONNECT-IP context id for a full (uncompressed) IP packet.
pub const CONTEXT_ID_FULL_PACKET: u64 = 0;
/// QUIC datagram 接收/发送缓冲大小，避免多流并发时在底层 UDP 队列丢包。
const QUIC_DGRAM_RECV_BUF: usize = 4 * 1024 * 1024;
const QUIC_DGRAM_SEND_BUF: usize = 2 * 1024 * 1024;
/// 单次隧道握手的默认总超时（拨号 + TLS + HTTP + CONNECT-IP）。
pub(crate) const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);

/// 释放时主动中止后台 Tokio 任务，避免 Drop JoinHandle 仅 detach 导致任务与通道泄漏。
pub(crate) struct AbortOnDrop(pub(crate) tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// 释放时执行一次清理回调。
pub(crate) struct OnDrop(Option<Box<dyn FnOnce() + Send>>);

impl OnDrop {
    pub(crate) fn new(f: impl FnOnce() + Send + 'static) -> Self {
        Self(Some(Box::new(f)))
    }
}

impl Drop for OnDrop {
    fn drop(&mut self) {
        if let Some(f) = self.0.take() {
            f();
        }
    }
}

/// 等待 watch 通道变为 true（或发送端关闭）。
pub(crate) async fn wait_true(rx: &mut tokio::sync::watch::Receiver<bool>) {
    loop {
        if *rx.borrow_and_update() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

/// How to reach the MASQUE endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    /// QUIC / HTTP-3 (default).
    Http3,
    /// TCP / HTTP-2 fallback for QUIC-blocked networks.
    Http2,
}

/// Resolve the QUIC/HTTP-3 endpoint socket address from a config.
///
/// Prefers IPv4 (`endpoint_v4`); falls back to `endpoint_v6`.
pub fn quic_endpoint(cfg: &WarpConfig) -> Result<SocketAddr> {
    if let Ok(v4) = cfg.endpoint_v4.trim().parse::<Ipv4Addr>() {
        return Ok(SocketAddr::new(IpAddr::V4(v4), MASQUE_PORT));
    }
    if let Ok(v6) = cfg.endpoint_v6.trim().parse::<Ipv6Addr>() {
        return Ok(SocketAddr::new(IpAddr::V6(v6), MASQUE_PORT));
    }
    Err(Error::Config(format!(
        "no usable endpoint (v4={:?}, v6={:?})",
        cfg.endpoint_v4, cfg.endpoint_v6
    )))
}

/// 创建可复用的本地 QUIC Endpoint，使用 Cloudflare 要求的 20 字节 CID 生成器。
pub(crate) fn create_quic_endpoint(ipv6: bool) -> Result<quinn::Endpoint> {
    let bind: SocketAddr = if ipv6 {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    };
    let socket = UdpSocket::bind(bind)?;

    // Cloudflare's backend intermittently emits PROTOCOL_VIOLATION unless the
    // client uses 20-byte source connection IDs, so pin the generator length.
    let mut ep_cfg = quinn::EndpointConfig::default();
    ep_cfg.cid_generator(|| {
        Box::new(quinn_proto::RandomConnectionIdGenerator::new(
            QUIC_CONNECTION_ID_LEN,
        ))
    });

    quinn::Endpoint::new(ep_cfg, None, socket, Arc::new(quinn::TokioRuntime))
        .map_err(|e| Error::Tunnel(format!("quic endpoint: {e}")))
}

fn build_quic_client_config(cfg: &WarpConfig, kp: &DeviceKeypair) -> Result<quinn::ClientConfig> {
    let crypto = tunnel_client_config(cfg, kp, &[b"h3"])?;
    let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(crypto)
        .map_err(|e| Error::Tunnel(format!("quic tls config: {e}")))?;
    let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));

    let mut transport = quinn::TransportConfig::default();
    transport.keep_alive_interval(Some(Duration::from_secs(15)));
    transport.max_idle_timeout(Some(
        quinn::IdleTimeout::try_from(Duration::from_secs(30))
            .map_err(|e| Error::Tunnel(format!("idle timeout: {e}")))?,
    ));
    transport.datagram_receive_buffer_size(Some(QUIC_DGRAM_RECV_BUF));
    transport.datagram_send_buffer_size(QUIC_DGRAM_SEND_BUF);
    client_cfg.transport_config(Arc::new(transport));
    Ok(client_cfg)
}

/// Dial the MASQUE endpoint over QUIC (HTTP/3), presenting the device's mTLS
/// identity and pinning the endpoint's public key.
///
/// A completed handshake is itself meaningful: the server enforces client-cert
/// auth during the TLS handshake, so success means the enrolled key was
/// accepted **and** the endpoint matched its pinned key. This is the Phase 0b
/// milestone that de-risks the auth model; the HTTP/3 Extended CONNECT
/// (`cf-connect-ip`) and datagram layers build on the returned connection.
pub async fn dial_quic(
    cfg: &WarpConfig,
    kp: &DeviceKeypair,
) -> Result<(quinn::Endpoint, quinn::Connection)> {
    let addr = quic_endpoint(cfg)?;
    let client_cfg = build_quic_client_config(cfg, kp)?;
    let mut endpoint = create_quic_endpoint(addr.is_ipv6())?;
    endpoint.set_default_client_config(client_cfg);

    let conn = match endpoint
        .connect(addr, CONNECT_SNI)
        .map_err(|e| Error::Tunnel(format!("connect: {e}")))
    {
        Ok(connecting) => match connecting.await {
            Ok(conn) => conn,
            Err(e) => {
                endpoint.close(0u32.into(), b"handshake failed");
                return Err(Error::Tunnel(format!("handshake: {e}")));
            }
        },
        Err(e) => {
            endpoint.close(0u32.into(), b"connect failed");
            return Err(e);
        }
    };

    Ok((endpoint, conn))
}

/// 在可选的可复用 QUIC Endpoint 上建立 HTTP/3 MASQUE 隧道。
/// 传入 `Some(ep)` 时通过 `connect_with` 复用本地 UDP 端口，避免重连频繁换端口；
/// 传入 `None` 时创建独占 Endpoint，并在释放或握手失败时立刻关闭。
pub(crate) async fn connect_h3_on(
    endpoint: Option<&quinn::Endpoint>,
    cfg: &WarpConfig,
    kp: &DeviceKeypair,
) -> Result<Tunnel> {
    let addr = quic_endpoint(cfg)?;
    let client_cfg = build_quic_client_config(cfg, kp)?;
    let assigned_v4 = parse_assigned_v4(&cfg.ipv4)?;
    let assigned_v6 = parse_assigned_v6(&cfg.ipv6);

    tokio::time::timeout(CONNECT_TIMEOUT, async move {
        let mut owned_ep: Option<(quinn::Endpoint, OnDrop)> = None;
        let ep_ref: &quinn::Endpoint = match endpoint {
            Some(ep) => ep,
            None => {
                let ep = create_quic_endpoint(addr.is_ipv6())?;
                let ep_close = ep.clone();
                let ep_guard = OnDrop::new(move || {
                    ep_close.close(0u32.into(), b"tunnel closed");
                });
                owned_ep = Some((ep, ep_guard));
                &owned_ep.as_ref().unwrap().0
            }
        };

        let quic = ep_ref
            .connect_with(client_cfg, addr, CONNECT_SNI)
            .map_err(|e| Error::Tunnel(format!("connect: {e}")))?
            .await
            .map_err(|e| Error::Tunnel(format!("handshake: {e}")))?;

        let quic_close = quic.clone();
        let quic_guard = OnDrop::new(move || {
            quic_close.close(0u32.into(), b"tunnel closed");
        });

        // Clone the connection handle for raw QUIC datagrams; h3-quinn's own
        // datagram support is a disabled feature, so it won't consume them.
        let dgram_conn = quic.clone();
        let h3_conn = h3_quinn::Connection::new(quic);

        let (mut driver, mut send_request) = h3::client::builder()
            .enable_datagram(true)
            .enable_extended_connect(true)
            .build::<_, _, bytes::Bytes>(h3_conn)
            .await
            .map_err(|e| Error::Tunnel(format!("h3 connect: {e}")))?;

        let driver_guard = AbortOnDrop(tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        }));

        // Signal death when the QUIC connection closes.
        let (dead_tx, dead_rx) = tokio::sync::watch::channel(false);
        let watch_conn = dgram_conn.clone();
        let watch_guard = AbortOnDrop(tokio::spawn(async move {
            watch_conn.closed().await;
            let _ = dead_tx.send(true);
        }));

        let req = http::Request::builder()
            .method(http::Method::CONNECT)
            .uri(CONNECT_URI)
            .header("capsule-protocol", "?1")
            .header("user-agent", "")
            .extension(h3::ext::Protocol::CF_CONNECT_IP)
            .body(())
            .map_err(|e| Error::Tunnel(format!("build request: {e}")))?;

        let mut stream = send_request
            .send_request(req)
            .await
            .map_err(|e| Error::Tunnel(format!("send extended CONNECT: {e}")))?;

        // Keep the send side open: the request stream carries the IP datagrams.
        let resp = stream
            .recv_response()
            .await
            .map_err(|e| Error::Tunnel(format!("recv response: {e}")))?;
        let status = resp.status();

        // HTTP/3 datagrams are keyed by the quarter stream id (RFC 9297 §2.4).
        let quarter_stream_id = stream.id().into_inner() / 4;

        let mut keep: Vec<Box<dyn std::any::Any + Send>> = vec![
            Box::new(driver_guard),
            Box::new(watch_guard),
            Box::new(stream),
            // h3 closes the connection once the last SendRequest is dropped.
            Box::new(send_request),
            Box::new(quic_guard),
        ];
        if let Some((ep, ep_guard)) = owned_ep {
            keep.push(Box::new(ep_guard));
            keep.push(Box::new(ep));
        }

        Ok(Tunnel::from_parts(
            TunnelIo::H3(H3Io {
                quic: dgram_conn,
                quarter_stream_id,
            }),
            status,
            assigned_v4,
            assigned_v6,
            dead_rx,
            keep,
        ))
    })
    .await
    .map_err(|_| Error::Tunnel("h3 connect timeout".into()))?
}

/// An established MASQUE CONNECT-IP tunnel.
///
/// Owns the QUIC connection and keeps the CONNECT-IP request stream + HTTP/3
/// driver alive for its lifetime. IP packets are exchanged with [`send_ip`] /
/// [`recv_ip`]; each is carried in one QUIC DATAGRAM framed per RFC 9297/9484 as
/// `varint(quarter_stream_id) || varint(context_id=0) || <IP packet>`.
///
/// [`send_ip`]: Tunnel::send_ip
/// [`recv_ip`]: Tunnel::recv_ip
pub struct Tunnel {
    io: TunnelIo,
    status: http::StatusCode,
    assigned_v4: Ipv4Addr,
    assigned_v6: Option<Ipv6Addr>,
    // Flips to `true` when the underlying transport dies, so a supervisor can
    // reconnect. Fed by a watcher on the QUIC connection (H3) or the connection
    // driver task (H2).
    dead: tokio::sync::watch::Receiver<bool>,
    // Keep-alive resources held for the tunnel's lifetime (QUIC endpoint + h3
    // driver + streams for HTTP/3; the connection driver + pump tasks for
    // HTTP/2). Dropping the tunnel tears them down.
    _keep: Vec<Box<dyn std::any::Any + Send>>,
}

impl Tunnel {
    /// Establish the tunnel over the default transport (HTTP/3).
    pub async fn connect(cfg: &WarpConfig, kp: &DeviceKeypair) -> Result<Tunnel> {
        Self::connect_with(cfg, kp, Transport::Http3).await
    }

    /// Establish the tunnel over an explicit [`Transport`] (`Http3`, or `Http2`
    /// for QUIC-blocked networks).
    pub async fn connect_with(
        cfg: &WarpConfig,
        kp: &DeviceKeypair,
        transport: Transport,
    ) -> Result<Tunnel> {
        Self::connect_via(cfg, kp, transport, None).await
    }

    /// 与 connect_with 相同，但 HTTP/2 可以经 SOCKS5 CONNECT 拨号。
    pub async fn connect_via(
        cfg: &WarpConfig,
        kp: &DeviceKeypair,
        transport: Transport,
        upstream: Option<&crate::upstream::UpstreamProxy>,
    ) -> Result<Tunnel> {
        Self::connect_via_with_endpoint(cfg, kp, transport, upstream, None).await
    }

    /// 建立隧道；HTTP/3 可复用已有 QUIC Endpoint，HTTP/2 可经上游 SOCKS5 拨号。
    pub(crate) async fn connect_via_with_endpoint(
        cfg: &WarpConfig,
        kp: &DeviceKeypair,
        transport: Transport,
        upstream: Option<&crate::upstream::UpstreamProxy>,
        quic_ep: Option<&quinn::Endpoint>,
    ) -> Result<Tunnel> {
        match transport {
            Transport::Http3 => {
                if upstream.is_some() {
                    return Err(Error::Config(
                        "上游 SOCKS5 不能承载 HTTP/3，请改用 HTTP/2".into(),
                    ));
                }
                connect_h3_on(quic_ep, cfg, kp).await
            }
            Transport::Http2 => crate::h2tunnel::connect_h2(cfg, kp, upstream).await,
        }
    }

    /// Assemble a tunnel from its I/O half, a transport-death signal, and
    /// keep-alive resources.
    pub(crate) fn from_parts(
        io: TunnelIo,
        status: http::StatusCode,
        assigned_v4: Ipv4Addr,
        assigned_v6: Option<Ipv6Addr>,
        dead: tokio::sync::watch::Receiver<bool>,
        keep: Vec<Box<dyn std::any::Any + Send>>,
    ) -> Tunnel {
        Tunnel {
            io,
            status,
            assigned_v4,
            assigned_v6,
            dead,
            _keep: keep,
        }
    }

    /// A watch receiver that flips to `true` when the transport dies. Clone it
    /// and `await` a change to supervise the tunnel.
    pub fn dead_signal(&self) -> tokio::sync::watch::Receiver<bool> {
        self.dead.clone()
    }

    /// The HTTP status the endpoint returned to the Extended CONNECT (200 = up).
    pub fn status(&self) -> http::StatusCode {
        self.status
    }

    /// The IPv4 address Cloudflare assigned us inside the tunnel.
    pub fn assigned_v4(&self) -> Ipv4Addr {
        self.assigned_v4
    }

    /// The IPv6 address Cloudflare assigned us inside the tunnel, if any.
    pub fn assigned_v6(&self) -> Option<Ipv6Addr> {
        self.assigned_v6
    }

    /// A cheap, `Send + Sync + Clone` handle for datagram I/O, detached from the
    /// tunnel's keep-alive resources. Hand these to the netstack / feeder while
    /// the owning [`Tunnel`] stays alive on the main task.
    pub fn io(&self) -> TunnelIo {
        self.io.clone()
    }

    /// The largest IP packet the tunnel can carry in one datagram.
    pub fn max_ip_packet(&self) -> usize {
        self.io.max_ip_packet()
    }

    /// Send one IP packet through the tunnel.
    pub fn send_ip(&self, packet: &[u8]) -> Result<()> {
        self.io.send_ip(packet)
    }

    /// Receive one IP packet from the tunnel.
    pub async fn recv_ip(&self) -> Result<Vec<u8>> {
        self.io.recv_ip().await
    }
}

/// Datagram I/O half of a [`Tunnel`], over either transport. Cloneable and
/// thread-safe; valid only while the owning [`Tunnel`] is alive.
#[derive(Clone)]
pub enum TunnelIo {
    /// HTTP/3 (QUIC datagrams).
    H3(H3Io),
    /// HTTP/2 fallback (capsules over the CONNECT stream).
    H2(crate::h2tunnel::H2Io),
}

impl TunnelIo {
    /// The largest IP packet the transport can carry in one datagram/capsule.
    pub fn max_ip_packet(&self) -> usize {
        match self {
            TunnelIo::H3(io) => io.max_ip_packet(),
            TunnelIo::H2(io) => io.max_ip_packet(),
        }
    }

    /// Send one IP packet through the tunnel.
    pub fn send_ip(&self, packet: &[u8]) -> Result<()> {
        match self {
            TunnelIo::H3(io) => io.send_ip(packet),
            TunnelIo::H2(io) => io.send_ip(packet),
        }
    }

    /// Receive one IP packet from the tunnel.
    pub async fn recv_ip(&self) -> Result<Vec<u8>> {
        match self {
            TunnelIo::H3(io) => io.recv_ip().await,
            TunnelIo::H2(io) => io.recv_ip().await,
        }
    }
}

/// HTTP/3 datagram I/O: IP packets framed as
/// `varint(quarter_stream_id) || varint(context_id=0) || IP` in QUIC datagrams.
#[derive(Clone)]
pub struct H3Io {
    quic: quinn::Connection,
    quarter_stream_id: u64,
}

impl H3Io {
    /// The largest IP packet that fits in one QUIC datagram (accounting for the
    /// quarter-stream-id + context-id varints).
    pub fn max_ip_packet(&self) -> usize {
        let overhead = varint_len(self.quarter_stream_id) + varint_len(0);
        self.quic
            .max_datagram_size()
            .map(|m| m.saturating_sub(overhead))
            .unwrap_or(0)
    }

    /// Send one IP packet through the tunnel.
    pub fn send_ip(&self, packet: &[u8]) -> Result<()> {
        let mut buf = Vec::with_capacity(packet.len() + 16);
        encode_varint(&mut buf, self.quarter_stream_id);
        encode_varint(&mut buf, CONTEXT_ID_FULL_PACKET);
        buf.extend_from_slice(packet);
        self.quic
            .send_datagram(bytes::Bytes::from(buf))
            .map_err(|e| {
                let reason = self
                    .quic
                    .close_reason()
                    .map(|r| format!(" (close reason: {r})"))
                    .unwrap_or_default();
                Error::Tunnel(format!("send datagram: {e}{reason}"))
            })
    }

    /// Receive one IP packet from the tunnel. Datagrams for other flows or with
    /// a non-zero context id are skipped.
    pub async fn recv_ip(&self) -> Result<Vec<u8>> {
        loop {
            let dg = self
                .quic
                .read_datagram()
                .await
                .map_err(|e| Error::Tunnel(format!("read datagram: {e}")))?;
            let mut rest = &dg[..];
            let Some(qsid) = decode_varint(&mut rest) else {
                continue;
            };
            let Some(ctx) = decode_varint(&mut rest) else {
                continue;
            };
            if qsid != self.quarter_stream_id || ctx != CONTEXT_ID_FULL_PACKET {
                continue;
            }
            return Ok(rest.to_vec());
        }
    }
}

pub(crate) fn parse_assigned_v4(s: &str) -> Result<Ipv4Addr> {
    let addr = s.trim().split('/').next().unwrap_or("").trim();
    addr.parse::<Ipv4Addr>()
        .map_err(|e| Error::Config(format!("assigned ipv4 {s:?}: {e}")))
}

pub(crate) fn parse_assigned_v6(s: &str) -> Option<Ipv6Addr> {
    s.trim().split('/').next()?.trim().parse::<Ipv6Addr>().ok()
}

// ---- QUIC variable-length integers (RFC 9000 §16) --------------------------

/// Append `v` as a QUIC varint.
pub(crate) fn encode_varint(out: &mut Vec<u8>, v: u64) {
    if v < 1 << 6 {
        out.push(v as u8);
    } else if v < 1 << 14 {
        out.extend_from_slice(&((v as u16) | 0x4000).to_be_bytes());
    } else if v < 1 << 30 {
        out.extend_from_slice(&((v as u32) | 0x8000_0000).to_be_bytes());
    } else {
        out.extend_from_slice(&(v | 0xC000_0000_0000_0000).to_be_bytes());
    }
}

/// Number of bytes `encode_varint` would use for `v`.
pub(crate) fn varint_len(v: u64) -> usize {
    if v < 1 << 6 {
        1
    } else if v < 1 << 14 {
        2
    } else if v < 1 << 30 {
        4
    } else {
        8
    }
}

/// Read a QUIC varint from the front of `buf`, advancing it. Returns None if
/// truncated.
pub(crate) fn decode_varint(buf: &mut &[u8]) -> Option<u64> {
    let first = *buf.first()?;
    let len = 1usize << (first >> 6);
    if buf.len() < len {
        return None;
    }
    let mut v = (first & 0x3f) as u64;
    for &b in &buf[1..len] {
        v = (v << 8) | b as u64;
    }
    *buf = &buf[len..];
    Some(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constants_match_protocol() {
        assert_eq!(CONNECT_PROTOCOL, "cf-connect-ip");
        assert_eq!(MASQUE_PORT, 443);
        assert_eq!(QUIC_CONNECTION_ID_LEN, 20);
        assert_eq!(TUNNEL_MTU, 1280);
    }

    #[test]
    fn varint_roundtrips_across_size_classes() {
        // QUIC varints span 0..=2^62-1.
        for v in [
            0u64,
            63,
            64,
            16383,
            16384,
            1 << 29,
            1 << 30,
            u64::from(u32::MAX),
            (1 << 62) - 1,
        ] {
            let mut buf = Vec::new();
            encode_varint(&mut buf, v);
            assert_eq!(buf.len(), varint_len(v), "len mismatch for {v}");
            let mut slice = &buf[..];
            assert_eq!(decode_varint(&mut slice), Some(v), "roundtrip for {v}");
            assert!(slice.is_empty(), "trailing bytes for {v}");
        }
    }

    #[test]
    fn decode_varint_rejects_truncated() {
        // A 4-byte varint header but only 2 bytes present.
        let mut slice: &[u8] = &[0x80, 0x00];
        assert_eq!(decode_varint(&mut slice), None);
    }

    #[test]
    fn parses_assigned_addresses() {
        assert_eq!(
            parse_assigned_v4("172.16.0.2").unwrap(),
            Ipv4Addr::new(172, 16, 0, 2)
        );
        assert_eq!(
            parse_assigned_v4("172.16.0.2/32").unwrap(),
            Ipv4Addr::new(172, 16, 0, 2)
        );
        assert!(parse_assigned_v6("2606:4700:110::1/128").is_some());
        assert!(parse_assigned_v6("").is_none());
    }
}
