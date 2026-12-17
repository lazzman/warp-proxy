//! 离线集成测试：使用本地自签 TLS + HTTP/2 Mock MASQUE 服务端，
//! 验证隧道释放、H2 流 RST/EOF 联动关连接、非 2xx 拒绝、Pool 关闭与账号移除时的取消及资源清理。

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use p256::pkcs8::{EncodePublicKey, LineEnding};
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;
use tokio::sync::Notify;

use warp_masque::netstack;
use warp_masque::tls::self_signed_identity;
use warp_masque::tunnel::{Transport, Tunnel};
use warp_masque::{DeviceKeypair, Pool, PoolOptions, WarpConfig};

#[derive(Clone)]
enum StreamAction {
    KeepOpen,
    ResetOn(Arc<Notify>),
    EofOn(Arc<Notify>),
    Status(http::StatusCode),
}

struct MockH2Server {
    addr: SocketAddr,
    pub_key_pem: String,
    active_conns: Arc<AtomicUsize>,
    total_conns: Arc<AtomicUsize>,
    conn_changed: Arc<Notify>,
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for MockH2Server {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

impl MockH2Server {
    async fn start(action: StreamAction) -> Self {
        let server_kp = DeviceKeypair::generate();
        let pub_key_pem = server_kp
            .secret()
            .public_key()
            .to_public_key_pem(LineEnding::LF)
            .expect("encode server pubkey pem");
        let server_id = self_signed_identity(&server_kp).expect("self-signed server cert");

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut server_tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("tls 1.3")
            .with_no_client_auth()
            .with_single_cert(vec![server_id.cert_der], server_id.key_der.into())
            .expect("server cert");
        server_tls.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_tls));

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");

        let active_conns = Arc::new(AtomicUsize::new(0));
        let total_conns = Arc::new(AtomicUsize::new(0));
        let conn_changed = Arc::new(Notify::new());

        let active_bg = active_conns.clone();
        let total_bg = total_conns.clone();
        let changed_bg = conn_changed.clone();

        let handle = tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                let action = action.clone();
                let active = active_bg.clone();
                let total = total_bg.clone();
                let changed = changed_bg.clone();

                tokio::spawn(async move {
                    total.fetch_add(1, Ordering::SeqCst);
                    active.fetch_add(1, Ordering::SeqCst);
                    changed.notify_waiters();

                    let _decrement = DecrementOnDrop {
                        active: active.clone(),
                        changed: changed.clone(),
                    };

                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let Ok(mut h2_conn) = h2::server::handshake(tls).await else {
                        return;
                    };

                    let mut held_streams = Vec::new();
                    while let Some(res) = h2_conn.accept().await {
                        let Ok((_req, mut respond)) = res else {
                            break;
                        };
                        match &action {
                            StreamAction::KeepOpen => {
                                let resp = http::Response::builder()
                                    .status(http::StatusCode::OK)
                                    .body(())
                                    .unwrap();
                                if let Ok(send) = respond.send_response(resp, false) {
                                    held_streams.push(send);
                                }
                            }
                            StreamAction::ResetOn(trigger) => {
                                let resp = http::Response::builder()
                                    .status(http::StatusCode::OK)
                                    .body(())
                                    .unwrap();
                                if let Ok(mut send) = respond.send_response(resp, false) {
                                    let trigger = trigger.clone();
                                    tokio::spawn(async move {
                                        trigger.notified().await;
                                        send.send_reset(h2::Reason::CANCEL);
                                    });
                                }
                            }
                            StreamAction::EofOn(trigger) => {
                                let resp = http::Response::builder()
                                    .status(http::StatusCode::OK)
                                    .body(())
                                    .unwrap();
                                if let Ok(mut send) = respond.send_response(resp, false) {
                                    let trigger = trigger.clone();
                                    tokio::spawn(async move {
                                        trigger.notified().await;
                                        let _ = send.send_data(Bytes::new(), true);
                                    });
                                }
                            }
                            StreamAction::Status(code) => {
                                let resp =
                                    http::Response::builder().status(*code).body(()).unwrap();
                                let _ = respond.send_response(resp, true);
                            }
                        }
                    }
                });
            }
        });

        Self {
            addr,
            pub_key_pem,
            active_conns,
            total_conns,
            conn_changed,
            handle,
        }
    }

    fn make_config(&self, ip_suffix: u8) -> (WarpConfig, DeviceKeypair) {
        let kp = DeviceKeypair::generate();
        let cfg = WarpConfig {
            private_key: kp.private_b64().expect("private_b64"),
            endpoint_v4: "127.0.0.1".into(),
            endpoint_v6: String::new(),
            endpoint_h2_v4: self.addr.to_string(),
            endpoint_h2_v6: String::new(),
            endpoint_pub_key: self.pub_key_pem.clone(),
            id: format!("test-dev-{ip_suffix}"),
            access_token: "tok".into(),
            ipv4: format!("100.96.0.{ip_suffix}/32"),
            ipv6: String::new(),
        };
        (cfg, kp)
    }

    async fn wait_active(&self, target: usize) {
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let notified = self.conn_changed.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if self.active_conns.load(Ordering::SeqCst) == target {
                    return;
                }
                notified.await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "timed out waiting for active_conns == {target} (currently {})",
                self.active_conns.load(Ordering::SeqCst)
            )
        });
    }

    async fn wait_total(&self, target: usize) {
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let notified = self.conn_changed.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if self.total_conns.load(Ordering::SeqCst) >= target {
                    return;
                }
                notified.await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "timed out waiting for total_conns >= {target} (currently {})",
                self.total_conns.load(Ordering::SeqCst)
            )
        });
    }
}

struct DecrementOnDrop {
    active: Arc<AtomicUsize>,
    changed: Arc<Notify>,
}

impl Drop for DecrementOnDrop {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::SeqCst);
        self.changed.notify_waiters();
    }
}

fn fast_pool_opts() -> PoolOptions {
    let mut opts = PoolOptions::basic(true);
    opts.health_interval = Duration::ZERO;
    opts.health_timeout = Duration::from_secs(60);
    opts.restart.probe_timeout = Duration::from_secs(60);
    opts
}

#[tokio::test]
async fn h2_tunnel_drop_closes_tcp_and_unblocks_netstack() {
    let srv = MockH2Server::start(StreamAction::KeepOpen).await;
    let (cfg, kp) = srv.make_config(2);

    let tunnel = Tunnel::connect_with(&cfg, &kp, Transport::Http2)
        .await
        .expect("h2 connect");
    assert_eq!(tunnel.status(), http::StatusCode::OK);
    srv.wait_active(1).await;

    let net = netstack::spawn(tunnel.io(), tunnel.assigned_v4(), tunnel.assigned_v6());
    let resolved = net.resolve("127.0.0.1").await.expect("netstack alive");
    assert_eq!(resolved, IpAddr::V4(Ipv4Addr::LOCALHOST));

    // 丢弃 Tunnel 必须立刻关闭 TCP/H2 并让 netstack 进入关闭态。
    drop(tunnel);
    srv.wait_active(0).await;

    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if net.resolve("127.0.0.1").await.is_err() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("Tunnel 释放后 netstack 应立刻停止接受新请求");

    net.shutdown();
}

#[tokio::test]
async fn h2_stream_reset_signals_dead_and_closes_tcp() {
    let trigger = Arc::new(Notify::new());
    let srv = MockH2Server::start(StreamAction::ResetOn(trigger.clone())).await;
    let (cfg, kp) = srv.make_config(3);

    let tunnel = Tunnel::connect_with(&cfg, &kp, Transport::Http2)
        .await
        .expect("h2 connect");
    let mut dead = tunnel.dead_signal();
    srv.wait_active(1).await;

    trigger.notify_one();

    tokio::time::timeout(Duration::from_secs(3), async {
        while !*dead.borrow_and_update() {
            dead.changed().await.expect("dead channel open");
        }
    })
    .await
    .expect("RST_STREAM 后 dead_signal 应立刻置 true");

    srv.wait_active(0).await;

    let dummy_ipv4 = [
        0x45, 0x00, 0x00, 0x14, 0x00, 0x00, 0x00, 0x00, 0x40, 0x11, 0x00, 0x00, 0x7f, 0x00, 0x00,
        0x01, 0x7f, 0x00, 0x00, 0x01,
    ];
    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            if tunnel.send_ip(&dummy_ipv4).is_err() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("RST_STREAM 后 writer_loop 必须退出并关闭发送队列");

    drop(tunnel);
}

#[tokio::test]
async fn h2_stream_eof_signals_dead_and_closes_tcp() {
    let trigger = Arc::new(Notify::new());
    let srv = MockH2Server::start(StreamAction::EofOn(trigger.clone())).await;
    let (cfg, kp) = srv.make_config(4);

    let tunnel = Tunnel::connect_with(&cfg, &kp, Transport::Http2)
        .await
        .expect("h2 connect");
    let mut dead = tunnel.dead_signal();
    srv.wait_active(1).await;

    trigger.notify_one();

    tokio::time::timeout(Duration::from_secs(3), async {
        while !*dead.borrow_and_update() {
            dead.changed().await.expect("dead channel open");
        }
    })
    .await
    .expect("流 EOF 后 dead_signal 应立刻置 true");

    srv.wait_active(0).await;
    drop(tunnel);
}

#[tokio::test]
async fn pool_remove_account_and_shutdown_teardown_immediately() {
    let srv = MockH2Server::start(StreamAction::KeepOpen).await;
    let (cfg1, _) = srv.make_config(10);
    let (cfg2, _) = srv.make_config(11);

    let pool = Pool::start(vec![cfg1, cfg2], fast_pool_opts())
        .await
        .expect("pool start");
    srv.wait_active(2).await;
    assert_eq!(srv.total_conns.load(Ordering::SeqCst), 2);
    assert_eq!(pool.status().accounts.len(), 2);

    pool.remove_account(1).expect("remove account 1");
    srv.wait_active(1).await;

    assert!(pool.remove_account(2).is_err());

    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(srv.active_conns.load(Ordering::SeqCst), 1);
    assert_eq!(srv.total_conns.load(Ordering::SeqCst), 2);

    pool.shutdown();
    srv.wait_active(0).await;

    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(srv.active_conns.load(Ordering::SeqCst), 0);
    assert_eq!(srv.total_conns.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn pool_drop_tears_down_tunnels_and_stops_supervisors() {
    let srv = MockH2Server::start(StreamAction::KeepOpen).await;
    let (cfg, _) = srv.make_config(12);

    let pool = Pool::start(vec![cfg], fast_pool_opts())
        .await
        .expect("pool start");
    srv.wait_active(1).await;
    assert_eq!(srv.total_conns.load(Ordering::SeqCst), 1);

    drop(pool);
    srv.wait_active(0).await;

    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(srv.active_conns.load(Ordering::SeqCst), 0);
    assert_eq!(srv.total_conns.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn pool_rejects_non_2xx_connect_and_closes_connection() {
    let srv =
        MockH2Server::start(StreamAction::Status(http::StatusCode::SERVICE_UNAVAILABLE)).await;
    let (cfg, _) = srv.make_config(13);

    let pool = Pool::start(vec![cfg], fast_pool_opts())
        .await
        .expect("pool start");
    let status = pool.status();
    assert_eq!(status.accounts.len(), 1);
    assert!(!status.accounts[0].tunnel);

    srv.wait_active(0).await;
    pool.shutdown();
}

#[tokio::test]
async fn pool_plain_reconnect_does_not_bypass_backoff_during_failure() {
    let srv =
        MockH2Server::start(StreamAction::Status(http::StatusCode::SERVICE_UNAVAILABLE)).await;
    let (cfg, _) = srv.make_config(24);

    let pool = Pool::start_deferred(fast_pool_opts(), 1).expect("start_deferred");
    pool.attach_base_account(1, cfg).await.expect("attach");

    // 等待首次建连失败并进入 [1s, 2s] 退避。
    srv.wait_total(1).await;
    srv.wait_active(0).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    let count_after_first = srv.total_conns.load(Ordering::SeqCst);
    assert_eq!(count_after_first, 1);

    // 连续触发普通 reconnect() 不得绕过退避。
    for _ in 0..10 {
        pool.reconnect(0);
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert_eq!(
        srv.total_conns.load(Ordering::SeqCst),
        1,
        "普通 reconnect() 不得绕过失败退避"
    );

    // 实质配置/传输变更 set_http2() 必须立刻唤醒退避重连。
    pool.set_http2(true);
    tokio::time::timeout(Duration::from_millis(700), async {
        loop {
            let notified = srv.conn_changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if srv.total_conns.load(Ordering::SeqCst) >= 2 {
                return;
            }
            notified.await;
        }
    })
    .await
    .expect("set_http2() 应立刻唤醒退避并触发重连");

    pool.shutdown();
    srv.wait_active(0).await;
}

#[tokio::test]
async fn pool_shutdown_cancels_inflight_h2_handshake_and_queued_dials() {
    let server_kp = DeviceKeypair::generate();
    let pub_key_pem = server_kp
        .secret()
        .public_key()
        .to_public_key_pem(LineEnding::LF)
        .expect("encode server pubkey pem");

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");

    const WORKERS: usize = 6;
    const DIAL_CAP: usize = 4;

    let stalled_active = Arc::new(AtomicUsize::new(0));
    let stalled_total = Arc::new(AtomicUsize::new(0));
    let state_changed = Arc::new(Notify::new());

    let stalled_active_bg = stalled_active.clone();
    let stalled_total_bg = stalled_total.clone();
    let state_changed_bg = state_changed.clone();

    let srv_handle = tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            let stalled_active = stalled_active_bg.clone();
            let stalled_total = stalled_total_bg.clone();
            let state_changed = state_changed_bg.clone();
            tokio::spawn(async move {
                stalled_total.fetch_add(1, Ordering::SeqCst);
                stalled_active.fetch_add(1, Ordering::SeqCst);
                state_changed.notify_waiters();

                let _dec = DecrementOnDrop {
                    active: stalled_active,
                    changed: state_changed,
                };

                let mut buf = [0u8; 4096];
                loop {
                    match tcp.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => continue,
                    }
                }
            });
        }
    });

    let pool = Pool::start_deferred(fast_pool_opts(), WORKERS).expect("start_deferred");
    for i in 1..=WORKERS {
        let kp = DeviceKeypair::generate();
        let cfg = WarpConfig {
            private_key: kp.private_b64().expect("private_b64"),
            endpoint_v4: "127.0.0.1".into(),
            endpoint_v6: String::new(),
            endpoint_h2_v4: addr.to_string(),
            endpoint_h2_v6: String::new(),
            endpoint_pub_key: pub_key_pem.clone(),
            id: format!("test-sem-dev-{i}"),
            access_token: "tok".into(),
            ipv4: format!("100.96.0.{}/32", 30 + i),
            ipv6: String::new(),
        };
        pool.attach_base_account(i, cfg).await.expect("attach");
    }

    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let notified = state_changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if stalled_active.load(Ordering::SeqCst) == DIAL_CAP {
                return;
            }
            notified.await;
        }
    })
    .await
    .expect("应有 4 个节点占满并发建连名额并卡在 TLS 握手");

    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(stalled_total.load(Ordering::SeqCst), DIAL_CAP);

    pool.shutdown();

    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let notified = state_changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if stalled_active.load(Ordering::SeqCst) == 0 {
                return;
            }
            notified.await;
        }
    })
    .await
    .expect("shutdown 应立刻取消 4 个在途 TLS 握手");

    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(
        stalled_total.load(Ordering::SeqCst),
        DIAL_CAP,
        "排队的 2 个节点在 shutdown 后不应继续拨号"
    );

    srv_handle.abort();
}
