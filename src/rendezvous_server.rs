use crate::common::*;
use crate::peer::*;
use hbb_common::{
    allow_err, bail,
    bytes::{Bytes, BytesMut},
    bytes_codec::BytesCodec,
    config,
    futures::future::join_all,
    futures_util::{
        sink::SinkExt,
        stream::{SplitSink, StreamExt},
    },
    log,
    protobuf::{Message as _, MessageField},
    rendezvous_proto::{
        register_pk_response::Result::{INVALID_ID_FORMAT, TOO_FREQUENT, UUID_MISMATCH},
        *,
    },
    sodiumoxide::crypto::{box_, box_::PublicKey, box_::SecretKey, secretbox, sign},
    tcp::{Encrypt, FramedStream},
    timeout,
    tokio::{
        self,
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        sync::{mpsc, Mutex},
        time::{interval, Duration},
    },
    tokio_util::codec::Framed,
    try_into_v4,
    udp::FramedSocket,
    AddrMangle, ResultType,
};
use ipnetwork::Ipv4Network;

use crate::jwt;
use std::{
    collections::{HashMap, VecDeque},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    sync::Arc,
    time::Instant,
};

#[derive(Clone, Debug)]
enum Data {
    Msg(Box<RendezvousMessage>, SocketAddr),
    RelayServers0(String),
    RelayServers(RelayServers),
}

const REG_TIMEOUT: i64 = 30_000;
const WS_HEARTBEAT_INTERVAL_MS: u64 = 15_000;
const WS_HEARTBEAT_TIMEOUT_MS: u64 = 45_000;
type TcpStreamSink = SplitSink<Framed<TcpStream, BytesCodec>, Bytes>;
type WsSink = SplitSink<tokio_tungstenite::WebSocketStream<TcpStream>, tungstenite::Message>;
struct SafeWsSink {
    sink: WsSink,
    encrypt: Option<Encrypt>,
}

struct SafeTcpStreamSink {
    sink: TcpStreamSink,
    encrypt: Option<Encrypt>,
}
enum Sink {
    Wss(SafeWsSink),
    Tss(SafeTcpStreamSink),
}

type SharedSink = Arc<Mutex<Option<Sink>>>;

/// Removes `key` from `map` only when the current entry still points to `target`, preventing a
/// stale connection teardown or failed send from deleting a newer connection on the same address.
async fn remove_shared_sink_if_match(
    map: &Mutex<HashMap<SocketAddr, SharedSink>>,
    key: SocketAddr,
    target: &SharedSink,
) {
    let mut guard = map.lock().await;
    if guard
        .get(&key)
        .map(|cur| Arc::ptr_eq(cur, target))
        .unwrap_or(false)
    {
        guard.remove(&key);
    }
}

/// Sends `msg` (or a WS/TCP heartbeat when `msg.is_none()`) on `shared_sink` within `timeout_ms`
/// total (covering both lock wait and write). Uses an RAII drop guard so any write error OR
/// mid-write timeout cancellation atomically clears `*guard = None` BEFORE releasing the mutex,
/// ensuring queued waiters fail in 0 ms instead of stacking timeouts or writing into a half-flushed
/// frame.
async fn send_on_shared_sink(
    shared_sink: &SharedSink,
    msg: Option<&RendezvousMessage>,
    timeout_ms: u64,
) -> bool {
    struct CancelPoison<'a> {
        guard: hbb_common::tokio::sync::MutexGuard<'a, Option<Sink>>,
        completed: bool,
    }
    impl Drop for CancelPoison<'_> {
        fn drop(&mut self) {
            if !self.completed {
                *self.guard = None;
            }
        }
    }

    matches!(
        timeout(timeout_ms, async {
            let guard = shared_sink.lock().await;
            if guard.is_none() {
                return false;
            }
            let mut poison = CancelPoison {
                guard,
                completed: false,
            };
            let ok = match poison.guard.as_mut() {
                Some(s) => match msg {
                    Some(m) => s.send(m).await,
                    None => s.send_heartbeat().await,
                },
                None => false,
            };
            if ok {
                poison.completed = true;
            }
            ok
        })
        .await,
        Ok(true)
    )
}

impl Sink {
    async fn send(&mut self, msg: &RendezvousMessage) -> bool {
        if let Ok(mut bytes) = msg.write_to_bytes() {
            match self {
                Sink::Wss(s) => {
                    if let Some(key) = s.encrypt.as_mut() {
                        bytes = key.enc(&bytes);
                    }
                    let res = s.sink.send(tungstenite::Message::Binary(bytes.into())).await;
                    let ok = res.is_ok();
                    allow_err!(res);
                    return ok;
                }
                Sink::Tss(s) => {
                    if let Some(key) = s.encrypt.as_mut() {
                        bytes = key.enc(&bytes);
                    }
                    let res = s.sink.send(Bytes::from(bytes)).await;
                    let ok = res.is_ok();
                    allow_err!(res);
                    return ok;
                }
            }
        }
        false
    }

    async fn send_heartbeat(&mut self) -> bool {
        match self {
            Sink::Wss(s) => s
                .sink
                .send(tungstenite::Message::Binary(Vec::new().into()))
                .await
                .is_ok(),
            Sink::Tss(s) => s.sink.send(Bytes::new()).await.is_ok(),
        }
    }
}
type Sender = mpsc::UnboundedSender<Data>;
type Receiver = mpsc::UnboundedReceiver<Data>;
static ROTATION_RELAY_SERVER: AtomicUsize = AtomicUsize::new(0);
type RelayServers = Vec<String>;
const CHECK_RELAY_TIMEOUT: u64 = 3_000;
static ALWAYS_USE_RELAY: AtomicBool = AtomicBool::new(false);
static MUST_LOGIN: AtomicBool = AtomicBool::new(false);
const MAX_RELAY_UUID_LEN: usize = 128;

// The peer sends this uuid to whatever relay_server names, so keep control bytes out of it.
fn validate_relay_uuid(value: &str) -> Result<(), &'static str> {
    if value.is_empty()
        || value.len() > MAX_RELAY_UUID_LEN
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err("Invalid relay UUID");
    }
    Ok(())
}

// A peer acknowledging a RequestRelay leaves both fields empty.
fn validate_quic_fingerprint(value: &str, quic: bool) -> Result<(), &'static str> {
    if value.is_empty() {
        return if quic { Err("Missing QUIC certificate fingerprint") } else { Ok(()) };
    }
    if value.len() != 64 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("Invalid QUIC certificate fingerprint");
    }
    Ok(())
}

fn validate_relay_response(uuid: &str, relay_server: &str) -> Result<(), &'static str> {
    if uuid.is_empty() && relay_server.is_empty() {
        return Ok(());
    }
    validate_relay_uuid(uuid)
}

fn relay_request_for_peer(request: RequestRelay, addr: SocketAddr) -> RequestRelay {
    RequestRelay {
        socket_addr: AddrMangle::encode(addr).into(),
        token: Default::default(),
        // The peer expects permission overrides and audit context to come from the server.
        control_permissions: MessageField::none(),
        controlled_context: MessageField::none(),
        ..request
    }
}

// An online query for about 5000 ids is the largest message a client sends here.
const DEFAULT_MAX_MESSAGE_KB: usize = 64;
// A knob that can be turned to unbounded is not a bound.
const MAX_MESSAGE_KB_CAP: usize = 64 << 10;
// tungstenite's default, so raising MAX_MESSAGE_KB does not widen a frame past it.
const WS_DEFAULT_MAX_FRAME_SIZE: usize = 16 << 20;
// Every connection pays its read buffer up front, and tungstenite's default is 128 KiB.
const WS_BUFFER_SIZE: usize = 8 << 10;
static MAX_MESSAGE: Lazy<usize> =
    Lazy::new(|| max_message_kb(&get_arg("MAX_MESSAGE_KB")) << 10);

fn max_message_kb(arg: &str) -> usize {
    match arg.parse::<usize>() {
        Ok(kb) if kb > 0 => kb.min(MAX_MESSAGE_KB_CAP),
        _ => DEFAULT_MAX_MESSAGE_KB,
    }
}

fn tcp_codec(max_message: usize) -> BytesCodec {
    let mut codec = BytesCodec::new();
    // Encrypt::enc adds an authentication tag to the serialized protobuf message.
    codec.set_max_packet_length(max_message + secretbox::MACBYTES);
    codec
}

fn decode_tcp_packet(
    bytes: &mut BytesMut,
    encrypt: Option<&mut Encrypt>,
    max_message: usize,
) -> ResultType<()> {
    if let Some(encrypt) = encrypt {
        encrypt.dec(bytes)?;
    }
    // The codec permits the MAC overhead, but plaintext must retain the configured bound.
    if bytes.len() > max_message {
        bail!("Too big packet");
    }
    Ok(())
}

fn key_from_exchange(ex: &KeyExchange, secret_key: &SecretKey) -> ResultType<secretbox::Key> {
    if ex.keys.len() != 2 {
        bail!("Handshake failed: invalid phase 2 key exchange message");
    }
    Encrypt::decode(&ex.keys[1], &ex.keys[0], secret_key)
}

// Store punch hole requests
use once_cell::sync::Lazy;
use tokio::sync::Mutex as TokioMutex; // differentiate if needed
#[derive(Clone)]
struct PunchReqEntry { tm: Instant, from_ip: String, to_ip: String, to_id: String }
static PUNCH_REQS: Lazy<TokioMutex<VecDeque<PunchReqEntry>>> = Lazy::new(|| TokioMutex::new(VecDeque::new()));
const PUNCH_REQ_DEDUPE_SEC: u64 = 60;
static PUNCH_REQ_MAX: Lazy<usize> =
    Lazy::new(|| get_arg("MAX_PUNCH_REQUESTS").parse().unwrap_or(100_000));

async fn record_punch_req(from_ip: String, to_ip: String, to_id: String) {
    let max = *PUNCH_REQ_MAX;
    if max == 0 { return; }
    let mut lock = PUNCH_REQS.lock().await;
    let mut dup = false;
    for e in lock.iter().rev().take(30) { // only check recent tail subset for speed
        if e.from_ip == from_ip && e.to_id == to_id {
            if e.tm.elapsed().as_secs() < PUNCH_REQ_DEDUPE_SEC { dup = true; }
            break;
        }
    }
    if !dup {
        if lock.len() >= max { lock.pop_front(); }
        lock.push_back(PunchReqEntry { tm: Instant::now(), from_ip, to_ip, to_id });
    }
}

#[derive(Clone)]
struct Inner {
    serial: i32,
    version: String,
    software_url: String,
    mask: Option<Ipv4Network>,
    local_ip: String,
    sk: Option<sign::SecretKey>,
    secure_tcp_pk_b: PublicKey,
    secure_tcp_sk_b: SecretKey,
}

#[derive(Clone)]
pub struct RendezvousServer {
    tcp_punch: Arc<Mutex<HashMap<SocketAddr, SharedSink>>>,
    pm: PeerMap,
    tx: Sender,
    relay_servers: Arc<RelayServers>,
    relay_servers0: Arc<RelayServers>,
    rendezvous_servers: Arc<Vec<String>>,
    inner: Arc<Inner>,
    ws_map: Arc<Mutex<HashMap<SocketAddr, SharedSink>>>,
}

enum LoopFailure {
    UdpSocket,
    Listener3,
    Listener2,
    Listener,
    ConsoleListener,
}

impl RendezvousServer {
    pub fn start(port: i32, serial: i32, key: &str, rmem: usize) -> ResultType<()> {
        Self::start_with_bind(None, port, serial, key, rmem)
    }

    #[tokio::main(flavor = "multi_thread")]
    pub async fn start_with_bind(
        bind_addr: Option<IpAddr>,
        port: i32,
        serial: i32,
        key: &str,
        rmem: usize,
    ) -> ResultType<()> {
        let (key, sk) = Self::get_server_sk(key)?;
        let nat_port = port - 1;
        let ws_port = port + 2;
        let pm = PeerMap::new().await?;
        log::info!("serial={}", serial);
        let rendezvous_servers = get_servers(&get_arg("rendezvous-servers"), "rendezvous-servers");
        let mut socket = create_udp_listener(bind_addr, port, rmem).await?;
        let (tx, mut rx) = mpsc::unbounded_channel::<Data>();
        let software_url = get_arg("software-url");
        let version = hbb_common::get_version_from_url(&software_url);
        if !version.is_empty() {
            log::info!("software_url: {}, version: {}", software_url, version);
        }
        let mask = get_arg("mask").parse().ok();
        let local_ip = if mask.is_none() {
            "".to_owned()
        } else {
            get_arg_or(
                "local-ip",
                local_ip_address::local_ip()
                    .map(|x| x.to_string())
                    .unwrap_or_default(),
            )
        };
        // For privacy use per connection key pair
        let (secure_tcp_pk_b, secure_tcp_sk_b) = box_::gen_keypair();
        let mut rs = Self {
            tcp_punch: Arc::new(Mutex::new(HashMap::new())),
            pm,
            tx: tx.clone(),
            relay_servers: Default::default(),
            relay_servers0: Default::default(),
            rendezvous_servers: Arc::new(rendezvous_servers),
            inner: Arc::new(Inner {
                serial,
                version,
                software_url,
                sk,
                mask,
                local_ip,
                secure_tcp_pk_b,
                secure_tcp_sk_b,
            }),
            ws_map: Arc::new(Mutex::new(HashMap::new())),
        };
        log::info!("mask: {:?}", rs.inner.mask);
        log::info!("local-ip: {:?}", rs.inner.local_ip);
        std::env::set_var("PORT_FOR_API", port.to_string());
        rs.parse_relay_servers(&get_arg("relay-servers"));
        let mut listener = create_tcp_listener(bind_addr, port).await?;
        let mut listener2 = create_tcp_listener(bind_addr, nat_port).await?;
        let mut listener3 = create_tcp_listener(bind_addr, ws_port).await?;
        let mut listener_console = listen_console(bind_addr, nat_port as _).await?;
        log::info!("Listening on tcp/udp {}", listener.local_addr()?);
        log::info!(
            "Listening on tcp {}, extra port for NAT test",
            listener2.local_addr()?
        );
        log::info!("Listening on websocket {}", listener3.local_addr()?);
        log::info!("MAX_MESSAGE_KB={}", *MAX_MESSAGE >> 10);
        let test_addr = get_arg("TEST_HBBS");
        if get_arg("ALWAYS_USE_RELAY").to_uppercase() == "Y" {
            ALWAYS_USE_RELAY.store(true, Ordering::SeqCst);
        }
        log::info!(
            "ALWAYS_USE_RELAY={}",
            if ALWAYS_USE_RELAY.load(Ordering::SeqCst) {
                "Y"
            } else {
                "N"
            }
        );

        let must_login = get_arg("must-login");
        log::debug!("must_login={}", must_login);
        if must_login.to_uppercase() == "Y"
            || (must_login == ""
                && std::env::var("MUST_LOGIN")
                    .unwrap_or_default()
                    .to_uppercase()
                    == "Y")
        {
            MUST_LOGIN.store(true, Ordering::SeqCst);
        }

        log::info!(
            "MUST_LOGIN={}",
            if MUST_LOGIN.load(Ordering::SeqCst) {
                "Y"
            } else {
                "N"
            }
        );
        if test_addr.to_lowercase() != "no" {
            let test_addr = if test_addr.is_empty() {
                listener.local_addr()?
            } else {
                test_addr.parse()?
            };
            tokio::spawn(async move {
                if let Err(err) = test_hbbs(test_addr).await {
                    if test_addr.is_ipv6() && test_addr.ip().is_unspecified() {
                        let mut test_addr = test_addr;
                        test_addr.set_ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
                        if let Err(err) = test_hbbs(test_addr).await {
                            log::error!("Failed to run hbbs test with {test_addr}: {err}");
                            std::process::exit(1);
                        }
                    } else {
                        log::error!("Failed to run hbbs test with {test_addr}: {err}");
                        std::process::exit(1);
                    }
                }
            });
        };
        let main_task = async move {
            loop {
                log::info!("Start");
                match rs
                    .io_loop(
                        &mut rx,
                        &mut listener,
                        &mut listener2,
                        &mut listener3,
                        &mut listener_console,
                        &mut socket,
                        &key,
                    )
                    .await
                {
                    LoopFailure::UdpSocket => {
                        drop(socket);
                        socket = create_udp_listener(bind_addr, port, rmem).await?;
                    }
                    LoopFailure::Listener => {
                        drop(listener);
                        listener = create_tcp_listener(bind_addr, port).await?;
                    }
                    LoopFailure::Listener2 => {
                        drop(listener2);
                        listener2 = create_tcp_listener(bind_addr, nat_port).await?;
                    }
                    LoopFailure::ConsoleListener => {
                        drop(listener_console.take());
                        listener_console = listen_console(bind_addr, nat_port as _).await?;
                    }
                    LoopFailure::Listener3 => {
                        drop(listener3);
                        listener3 = create_tcp_listener(bind_addr, ws_port).await?;
                    }
                }
            }
        };
        let listen_signal = listen_signal();
        tokio::select!(
            res = main_task => res,
            res = listen_signal => res,
        )
    }

    async fn io_loop(
        &mut self,
        rx: &mut Receiver,
        listener: &mut TcpListener,
        listener2: &mut TcpListener,
        listener3: &mut TcpListener,
        listener_console: &mut Option<TcpListener>,
        socket: &mut FramedSocket,
        key: &str,
    ) -> LoopFailure {
        let mut timer_check_relay = interval(Duration::from_millis(CHECK_RELAY_TIMEOUT));
        loop {
            tokio::select! {
                _ = timer_check_relay.tick() => {
                    if self.relay_servers0.len() > 1 {
                        let rs = self.relay_servers0.clone();
                        let tx = self.tx.clone();
                        tokio::spawn(async move {
                            check_relay_servers(rs, tx).await;
                        });
                    }
                }
                Some(data) = rx.recv() => {
                    match data {
                        Data::Msg(msg, addr) => { allow_err!(socket.send(msg.as_ref(), addr).await); }
                        Data::RelayServers0(rs) => { self.parse_relay_servers(&rs); }
                        Data::RelayServers(rs) => { self.relay_servers = Arc::new(rs); }
                    }
                }
                res = socket.next() => {
                    match res {
                        Some(Ok((bytes, addr))) => {
                            if let Err(err) = self.handle_udp(&bytes, addr.into(), socket, key).await {
                                log::error!("udp failure: {}", err);
                                return LoopFailure::UdpSocket;
                            }
                        }
                        Some(Err(err)) => {
                            log::error!("udp failure: {}", err);
                            return LoopFailure::UdpSocket;
                        }
                        None => {
                            // unreachable!() ?
                        }
                    }
                }
                res = listener2.accept() => {
                    match res {
                        Ok((stream, addr))  => {
                            stream.set_nodelay(true).ok();
                            self.handle_listener2(stream, addr).await;
                        }
                        Err(err) => {
                           log::error!("listener2.accept failed: {}", err);
                           return LoopFailure::Listener2;
                        }
                    }
                }
                res = accept_or_pending(listener_console.as_ref()) => {
                    match res {
                        Ok((stream, addr))  => {
                            stream.set_nodelay(true).ok();
                            self.handle_listener2(stream, addr).await;
                        }
                        Err(err) => {
                           log::error!("console listener.accept failed: {}", err);
                           return LoopFailure::ConsoleListener;
                        }
                    }
                }
                res = listener3.accept() => {
                    match res {
                        Ok((stream, addr))  => {
                            stream.set_nodelay(true).ok();
                            self.handle_listener(stream, addr, key, true).await;
                        }
                        Err(err) => {
                           log::error!("listener3.accept failed: {}", err);
                           return LoopFailure::Listener3;
                        }
                    }
                }
                res = listener.accept() => {
                    match res {
                        Ok((stream, addr)) => {
                            stream.set_nodelay(true).ok();
                            self.handle_listener(stream, addr, key, false).await;
                        }
                       Err(err) => {
                           log::error!("listener.accept failed: {}", err);
                           return LoopFailure::Listener;
                       }
                    }
                }
            }
        }
    }

    #[inline]
    async fn handle_udp(
        &mut self,
        bytes: &BytesMut,
        addr: SocketAddr,
        socket: &mut FramedSocket,
        key: &str,
    ) -> ResultType<()> {
        if let Some(resp) = crate::stun::try_build_binding_response(bytes, addr) {
            if let FramedSocket::Direct(f) = socket {
                f.send((Bytes::from(resp), addr)).await?;
            }
            return Ok(());
        }
        if let Ok(msg_in) = RendezvousMessage::parse_from_bytes(bytes) {
            match msg_in.union {
                Some(rendezvous_message::Union::RegisterPeer(rp)) => {
                    // B registered
                    if !rp.id.is_empty() && rp.id.len() <= MAX_PEER_ID_LEN {
                        log::trace!("New peer registered: {:?} {:?}", &rp.id, &addr);
                        let request_pk = self.update_addr(rp.id, addr).await;
                        let mut msg_out = RendezvousMessage::new();
                        msg_out.set_register_peer_response(RegisterPeerResponse {
                            request_pk,
                            ..Default::default()
                        });
                        socket.send(&msg_out, addr).await?;
                        if self.inner.serial > rp.serial {
                            let mut msg_out = RendezvousMessage::new();
                            msg_out.set_configure_update(ConfigUpdate {
                                serial: self.inner.serial,
                                rendezvous_servers: (*self.rendezvous_servers).clone(),
                                ..Default::default()
                            });
                            socket.send(&msg_out, addr).await?;
                        }
                    }
                }
                Some(rendezvous_message::Union::RegisterPk(rk)) => {
                    if rk.uuid.is_empty() || rk.pk.is_empty() {
                        return Ok(());
                    }
                    let response = self.handle_register_pk(rk, addr, false).await;
                    match response {
                        Err(err) => {
                            let mut msg_out = RendezvousMessage::new();
                            msg_out.set_register_pk_response(RegisterPkResponse {
                                result: err.into(),
                                ..Default::default()
                            });
                            socket.send(&msg_out, addr).await?;
                        }
                        Ok(res) => {
                            let mut msg_out = RendezvousMessage::new();
                            msg_out.set_register_pk_response(RegisterPkResponse {
                                result: res.into(),
                                ..Default::default()
                            });
                            socket.send(&msg_out, addr).await?;
                        }
                    }
                }
                Some(rendezvous_message::Union::PunchHoleRequest(_)) => {
                    // UDP PunchHoleRequest is intentionally unsupported.
                    // The supported client path sends PunchHoleRequest over TCP/WS.
                }
                Some(rendezvous_message::Union::PunchHoleSent(phs)) => {
                    // The controlled side answers a UDP punch by sending PunchHoleSent back on the
                    // UDP socket, and hbbs observes that source address to pair the two. Dropping
                    // it here breaks the entire UDP punch: the controller waits out its retries
                    // and the native KCP/QUIC transports never establish. Only a registered peer
                    // can reach this, and the reply goes to the controller that requested the
                    // punch, so this is not a reflection/amplification vector.
                    allow_err!(self.handle_hole_sent(phs, addr, None, true).await);
                }
                Some(rendezvous_message::Union::LocalAddr(la)) => {
                    allow_err!(self.handle_local_addr(la, addr, None).await);
                }
                Some(rendezvous_message::Union::ConfigureUpdate(mut cu)) => {
                    if try_into_v4(addr).ip().is_loopback() && cu.serial > self.inner.serial {
                        let mut inner: Inner = (*self.inner).clone();
                        inner.serial = cu.serial;
                        self.inner = Arc::new(inner);
                        self.rendezvous_servers = Arc::new(
                            cu.rendezvous_servers
                                .drain(..)
                                .filter(|x| {
                                    !x.is_empty()
                                        && test_if_valid_server(x, "rendezvous-server").is_ok()
                                })
                                .collect(),
                        );
                        log::info!(
                            "configure updated: serial={} rendezvous-servers={:?}",
                            self.inner.serial,
                            self.rendezvous_servers
                        );
                    }
                }
                Some(rendezvous_message::Union::SoftwareUpdate(su)) => {
                    if !self.inner.version.is_empty() && su.url != self.inner.version {
                        let mut msg_out = RendezvousMessage::new();
                        msg_out.set_software_update(SoftwareUpdate {
                            url: self.inner.software_url.clone(),
                            ..Default::default()
                        });
                        socket.send(&msg_out, addr).await?;
                    }
                }
                Some(rendezvous_message::Union::TestNatRequest(_)) => {
                    // The controller's UDP punch measures its public mapping by sending this over
                    // the very socket it will punch with, so it must be answered here (the TCP
                    // handler cannot observe the UDP source port). Reply with the port only and
                    // never the ConfigUpdate: the response then cannot exceed the request by a
                    // useful factor, so this stays unusable for UDP reflection/amplification.
                    let mut msg_out = RendezvousMessage::new();
                    msg_out.set_test_nat_response(TestNatResponse {
                        port: addr.port() as _,
                        socket_addr: AddrMangle::encode(addr).into(),
                        ..Default::default()
                    });
                    socket.send(&msg_out, addr).await?;
                }
                _ => {}
            }
        }
        Ok(())
    }

    #[inline]
    async fn handle_tcp(
        &mut self,
        bytes: &[u8],
        sink: &mut Option<Sink>,
        addr: SocketAddr,
        key: &str,
        ws: bool,
        ws_peer_id: &mut Option<String>,
        owned_shared_sink: &mut Option<SharedSink>,
    ) -> bool {
        if let Ok(msg_in) = RendezvousMessage::parse_from_bytes(bytes) {
            // log::debug!("Received TCP message from {}: {:?}", addr, msg_in);
            match msg_in.union {
                Some(rendezvous_message::Union::RegisterPeer(rp)) => {
                    // B registered
                    if !rp.id.is_empty() && rp.id.len() <= MAX_PEER_ID_LEN {
                        log::trace!("New peer registered: {:?} {:?}", &rp.id, &addr);
                        let request_pk = self.update_addr(rp.id, addr).await;
                        let mut msg_out = RendezvousMessage::new();
                        msg_out.set_register_peer_response(RegisterPeerResponse {
                            request_pk,
                            ..Default::default()
                        });
                        Self::send_to_sink(sink, msg_out).await;
                        if self.inner.serial > rp.serial {
                            let mut msg_out = RendezvousMessage::new();
                            msg_out.set_configure_update(ConfigUpdate {
                                serial: self.inner.serial,
                                rendezvous_servers: (*self.rendezvous_servers).clone(),
                                ..Default::default()
                            });
                            Self::send_to_sink(sink, msg_out).await;
                        }
                    }
                }
                Some(rendezvous_message::Union::PunchHoleRequest(ph)) => {
                    // there maybe several attempt, so sink can be none
                    if let Some(sink) = sink.take() {
                        let shared = Arc::new(Mutex::new(Some(sink)));
                        *owned_shared_sink = Some(shared.clone());
                        self.tcp_punch.lock().await.insert(try_into_v4(addr), shared);
                    }
                    allow_err!(self.handle_tcp_punch_hole_request(addr, ph, key, ws).await);
                    return true;
                }
                Some(rendezvous_message::Union::RequestRelay(rf)) => {
                    if let Err(err) = validate_relay_uuid(&rf.uuid) {
                        log::warn!(
                            "Drop RequestRelay from {addr}: {err} (length {})",
                            rf.uuid.len()
                        );
                        return false;
                    }
                    // there maybe several attempt, so sink can be none
                    if let Some(sink) = sink.take() {
                        let shared = Arc::new(Mutex::new(Some(sink)));
                        *owned_shared_sink = Some(shared.clone());
                        self.tcp_punch.lock().await.insert(try_into_v4(addr), shared);
                    }
                    if let Some(peer) = self.pm.get_in_memory(&rf.id).await {
                        let mut msg_out = RendezvousMessage::new();
                        msg_out.set_request_relay(relay_request_for_peer(rf, addr));
                        let peer_addr = peer.read().await.socket_addr;
                        self.send_to_peer(msg_out, peer_addr).await;
                    }
                    return true;
                }
                Some(rendezvous_message::Union::IceCandidate(mut ice)) => {
                    if ice.id.len() > MAX_PEER_ID_LEN
                        || ice.session_key.is_empty()
                        || ice.session_key.len() > 1024
                        || ice.candidate.len() > 16 << 10
                    {
                        return false;
                    }
                    if !ice.id.is_empty() {
                        if let Some(peer) = self.pm.get_in_memory(&ice.id).await {
                            let peer_addr = peer.read().await.socket_addr;
                            ice.socket_addr = AddrMangle::encode(addr).into();
                            let mut msg_out = RendezvousMessage::new();
                            msg_out.set_ice_candidate(ice);
                            self.send_to_peer(msg_out, peer_addr).await;
                        }
                    } else if !ice.socket_addr.is_empty() {
                        let addr_a = AddrMangle::decode(&ice.socket_addr);
                        ice.socket_addr = Default::default();
                        let mut msg_out = RendezvousMessage::new();
                        msg_out.set_ice_candidate(ice);
                        self.send_to_tcp_keep(msg_out, addr_a).await;
                    } else {
                        return false;
                    }
                    // Keep the signaling connection (and `tcp_punch` return route) open so
                    // subsequent trickled ICE candidates (especially late srflx/relay candidates)
                    // can flow in both directions.
                    return true;
                }
                Some(rendezvous_message::Union::RelayResponse(mut rr)) => {
                    if let Err(err) = validate_relay_response(&rr.uuid, &rr.relay_server)
                        .and_then(|_| validate_quic_fingerprint(&rr.quic_fingerprint, rr.quic))
                    {
                        log::warn!(
                            "Drop RelayResponse from {addr}: {err} (length {})",
                            rr.uuid.len()
                        );
                        return false;
                    }
                    let addr_b = AddrMangle::decode(&rr.socket_addr);
                    rr.socket_addr = Default::default();
                    let keep_for_ice = !rr.webrtc_sdp_answer.is_empty();
                    let id = rr.id();
                    if !id.is_empty() {
                        let pk = self.get_pk(&rr.version, id.to_owned()).await;
                        rr.set_pk(pk);
                    }
                    let mut msg_out = RendezvousMessage::new();
                    if !rr.relay_server.is_empty() {
                        if self.is_lan(addr_b) {
                            // https://github.com/rustdesk/rustdesk-server/issues/24
                            rr.relay_server = self.inner.local_ip.clone();
                        } else if rr.relay_server == self.inner.local_ip {
                            rr.relay_server = self.get_relay_server(addr.ip(), addr_b.ip());
                        }
                    }
                    msg_out.set_relay_response(rr);
                    if keep_for_ice {
                        self.send_to_tcp_keep(msg_out, addr_b).await;
                    } else {
                        allow_err!(self.send_to_tcp_sync(msg_out, addr_b).await);
                    }
                }
                Some(rendezvous_message::Union::PunchHoleSent(phs)) => {
                    allow_err!(self.handle_hole_sent(phs, addr, None, false).await);
                }
                Some(rendezvous_message::Union::LocalAddr(la)) => {
                    allow_err!(self.handle_local_addr(la, addr, None).await);
                }
                Some(rendezvous_message::Union::TestNatRequest(tar)) => {
                    let mut msg_out = RendezvousMessage::new();
                    let mut res = TestNatResponse {
                        port: addr.port() as _,
                        ..Default::default()
                    };
                    if self.inner.serial > tar.serial {
                        let mut cu = ConfigUpdate::new();
                        cu.serial = self.inner.serial;
                        cu.rendezvous_servers = (*self.rendezvous_servers).clone();
                        res.cu = MessageField::from_option(Some(cu));
                    }
                    msg_out.set_test_nat_response(res);
                    Self::send_to_sink(sink, msg_out).await;
                }
                Some(rendezvous_message::Union::RegisterPk(rk)) => {
                    let registered_id = rk.id.clone();
                    let response = self.handle_register_pk(rk, addr, ws).await;
                    match response {
                        Err(err) => {
                            let mut msg_out = RendezvousMessage::new();
                            msg_out.set_register_pk_response(RegisterPkResponse {
                                result: err.into(),
                                ..Default::default()
                            });
                            Self::send_to_sink(sink, msg_out).await;
                            return false;
                        }
                        Ok(res) => {
                            let mut msg_out = RendezvousMessage::new();
                            msg_out.set_register_pk_response(RegisterPkResponse {
                                result: res.into(),
                                ..Default::default()
                            });
                            Self::send_to_sink(sink, msg_out).await;
                            if ws {
                                // Track the peer id for heartbeat keepalive and last_reg_time refresh.
                                *ws_peer_id = Some(registered_id);
                                if let Some(sink) = sink.take() {
                                    let shared = Arc::new(Mutex::new(Some(sink)));
                                    *owned_shared_sink = Some(shared.clone());
                                    self.ws_map.lock().await.insert(try_into_v4(addr), shared);
                                }
                            }
                            return true;
                        }
                    }
                }
                Some(rendezvous_message::Union::KeyExchange(ex)) => {
                    let key = match key_from_exchange(&ex, &self.inner.secure_tcp_sk_b) {
                        Ok(key) => key,
                        Err(err) => {
                            log::warn!("Key exchange failed from {addr}: {err}");
                            return false;
                        }
                    };
                    let encrypt = match sink.as_mut() {
                        Some(Sink::Wss(s)) => &mut s.encrypt,
                        Some(Sink::Tss(s)) => &mut s.encrypt,
                        None => return false,
                    };
                    if encrypt.is_some() {
                        return false;
                    }
                    *encrypt = Some(Encrypt::new(key));
                    return true;
                }
                Some(rendezvous_message::Union::OnlineRequest(or)) => {
                    let states = self.peers_online_state(or.peers).await;
                    let mut msg_out = RendezvousMessage::new();
                    msg_out.set_online_response(OnlineResponse {
                        states: states.into(),
                        ..Default::default()
                    });
                    Self::send_to_sink(sink, msg_out).await;
                }
                _ => {}
            }
        }
        false
    }

    async fn peers_online_state(&mut self, peers: Vec<String>) -> BytesMut {
        let mut states = BytesMut::zeroed((peers.len() + 7) / 8);
        for (i, peer_id) in peers.iter().enumerate() {
            if let Some(peer) = self.pm.get_in_memory(peer_id).await {
                let elapsed = peer.read().await.last_reg_time.elapsed().as_millis() as i64;
                // bytes index from left to right
                let states_idx = i / 8;
                let bit_idx = 7 - i % 8;
                if elapsed < REG_TIMEOUT {
                    states[states_idx] |= 0x01 << bit_idx;
                }
            }
        }
        states
    }

    async fn handle_register_pk(
        &mut self,
        rk: RegisterPk,
        addr: SocketAddr,
        ws: bool,
    ) -> Result<register_pk_response::Result, register_pk_response::Result> {
        if rk.uuid.is_empty() {
            return Err(INVALID_ID_FORMAT);
        }
        // Stock clients send RegisterPk with old_id + empty pk to request an ID rename.
        if rk.pk.is_empty() {
            if rk.old_id.is_empty() {
                return Err(INVALID_ID_FORMAT);
            }
            let allow_change_id = !matches!(
                std::env::var("ALLOW_CHANGE_ID")
                    .unwrap_or_default()
                    .trim()
                    .to_ascii_lowercase()
                    .as_str(),
                "0" | "false" | "off" | "no"
            );
            if !allow_change_id {
                return Err(INVALID_ID_FORMAT);
            }
            if !hbb_common::is_valid_custom_id(&rk.id) || rk.id.len() > MAX_PEER_ID_LEN {
                return Err(INVALID_ID_FORMAT);
            }
            let ip = addr.ip().to_string();
            if !self.check_ip_blocker(&ip, &rk.id).await {
                return Err(TOO_FREQUENT);
            }
            return self.pm.change_id(&rk.old_id, &rk.id, &rk.uuid).await;
        }
        let id = rk.id;
        let ip = addr.ip().to_string();
        if id.len() < 6 || id.len() > MAX_PEER_ID_LEN {
            return Err(UUID_MISMATCH);
            //return Err(send_rk_res(socket, addr, UUID_MISMATCH).await);
        } else if !self.check_ip_blocker(&ip, &id).await {
            return Err(TOO_FREQUENT);
            //return Err(send_rk_res(socket, addr, TOO_FREQUENT).await);
        }
        let peer = self.pm.get_or(&id).await;
        let (changed, ip_changed) = {
            let peer = peer.read().await;
            if peer.uuid.is_empty() {
                (true, false)
            } else {
                if peer.uuid == rk.uuid {
                    if peer.info.ip != ip && peer.pk != rk.pk {
                        log::warn!(
                            "Peer {} ip/pk mismatch: {}/{:?} vs {}/{:?}",
                            id,
                            ip,
                            rk.pk,
                            peer.info.ip,
                            peer.pk,
                        );
                        drop(peer);
                        return Err(UUID_MISMATCH);
                        //return Err(send_rk_res(socket, addr, UUID_MISMATCH).await);
                    }
                } else {
                    log::warn!(
                        "Peer {} uuid mismatch: {:?} vs {:?}",
                        id,
                        rk.uuid,
                        peer.uuid
                    );
                    drop(peer);
                    return Err(UUID_MISMATCH);
                    //return Err(send_rk_res(socket, addr, UUID_MISMATCH).await);
                }
                let ip_changed = peer.info.ip != ip;
                (
                    peer.uuid != rk.uuid || peer.pk != rk.pk || ip_changed,
                    ip_changed,
                )
            }
        };
        let mut req_pk = peer.read().await.reg_pk;
        if req_pk.1.elapsed().as_secs() > 6 {
            req_pk.0 = 0;
        } else if req_pk.0 > 2 {
            return Err(TOO_FREQUENT);
            //return Err(send_rk_res(socket, addr, TOO_FREQUENT).await);
        }
        req_pk.0 += 1;
        req_pk.1 = Instant::now();
        peer.write().await.reg_pk = req_pk;
        if ip_changed {
            let mut lock = IP_CHANGES.lock().await;
            if let Some((tm, ips)) = lock.get_mut(&id) {
                if tm.elapsed().as_secs() > IP_CHANGE_DUR {
                    *tm = Instant::now();
                    ips.clear();
                    ips.insert(ip.clone(), 1);
                } else if let Some(v) = ips.get_mut(&ip) {
                    *v += 1;
                } else {
                    ips.insert(ip.clone(), 1);
                }
            } else {
                lock.insert(
                    id.clone(),
                    (Instant::now(), HashMap::from([(ip.clone(), 1)])),
                );
            }
        }
        if changed || ws {
            // update peer info，解决tcp过程中不更新在线时间的问题
            self.pm.update_pk(id, peer, addr, rk.uuid, rk.pk, ip).await;
        }
        Ok(register_pk_response::Result::OK)
        // let mut msg_out = RendezvousMessage::new();
        // msg_out.set_register_pk_response(RegisterPkResponse {
        //     result: register_pk_response::Result::OK.into(),
        //     ..Default::default()
        // });
        // Ok(msg_out)
    }

    #[inline]
    async fn update_addr(&mut self, id: String, socket_addr: SocketAddr) -> bool {
        let (request_pk, ip_change) = if let Some(old) = self.pm.get_in_memory(&id).await {
            let mut old = old.write().await;
            let ip = socket_addr.ip();
            let ip_change = if old.socket_addr.port() != 0 {
                ip != old.socket_addr.ip()
            } else {
                ip.to_string() != old.info.ip
            } && !ip.is_loopback();
            let request_pk = old.pk.is_empty() || ip_change;
            if !request_pk {
                old.socket_addr = socket_addr;
                old.last_reg_time = Instant::now();
            }
            let ip_change = if ip_change && old.reg_pk.0 <= 2 {
                Some(if old.socket_addr.port() == 0 {
                    old.info.ip.clone()
                } else {
                    old.socket_addr.to_string()
                })
            } else {
                None
            };
            (request_pk, ip_change)
        } else {
            (true, None)
        };
        if let Some(old) = ip_change {
            log::info!("IP change of {} from {} to {}", id, old, socket_addr);
        }
        request_pk
        // let mut msg_out = RendezvousMessage::new();
        // msg_out.set_register_peer_response(RegisterPeerResponse {
        //     request_pk,
        //     ..Default::default()
        // });
        // socket.send(&msg_out, socket_addr).await
    }

    #[inline]
    async fn handle_hole_sent<'a>(
        &mut self,
        phs: PunchHoleSent,
        addr: SocketAddr,
        socket: Option<&'a mut FramedSocket>,
        is_udp: bool,
    ) -> ResultType<()> {
        // punch hole sent from B, tell A that B is ready to be connected
        let addr_a = AddrMangle::decode(&phs.socket_addr);
        log::debug!(
            "{} punch hole response to {:?} from {:?}",
            if is_udp { "UDP" } else { "TCP" },
            &addr_a,
            &addr
        );
        let keep_for_ice = !phs.webrtc_sdp_answer.is_empty();
        let mut msg_out = RendezvousMessage::new();
        let mut p = PunchHoleResponse {
            socket_addr: AddrMangle::encode(addr).into(),
            pk: self.get_pk(&phs.version, phs.id).await,
            relay_server: phs.relay_server.clone(),
            is_udp,
            socket_addr_v6: phs.socket_addr_v6.clone(),
            webrtc_sdp_answer: phs.webrtc_sdp_answer.clone(),
            ..Default::default()
        };
        if let Ok(t) = phs.nat_type.enum_value() {
            p.set_nat_type(t);
        }
        msg_out.set_punch_hole_response(p);
        if let Some(socket) = socket {
            socket.send(&msg_out, addr_a).await?;
        } else if keep_for_ice {
            self.send_to_tcp_keep(msg_out, addr_a).await;
        } else {
            self.send_to_tcp(msg_out, addr_a).await;
        }
        Ok(())
    }

    #[inline]
    async fn handle_local_addr<'a>(
        &mut self,
        la: LocalAddr,
        addr: SocketAddr,
        socket: Option<&'a mut FramedSocket>,
    ) -> ResultType<()> {
        // relay local addrs of B to A
        let addr_a = AddrMangle::decode(&la.socket_addr);
        log::debug!(
            "{} local addrs response to {:?} from {:?}",
            if socket.is_none() { "TCP" } else { "UDP" },
            &addr_a,
            &addr
        );
        let mut msg_out = RendezvousMessage::new();
        let mut p = PunchHoleResponse {
            socket_addr: la.local_addr.clone(),
            pk: self.get_pk(&la.version, la.id).await,
            relay_server: la.relay_server,
            socket_addr_v6: la.socket_addr_v6.clone(),
            ..Default::default()
        };
        p.set_is_local(true);
        msg_out.set_punch_hole_response(p);
        if let Some(socket) = socket {
            socket.send(&msg_out, addr_a).await?;
        } else {
            self.send_to_tcp(msg_out, addr_a).await;
        }
        Ok(())
    }

    #[inline]
    async fn handle_punch_hole_request(
        &mut self,
        addr: SocketAddr,
        ph: PunchHoleRequest,
        key: &str,
        ws: bool,
    ) -> ResultType<(RendezvousMessage, Option<SocketAddr>)> {
        let mut ph = ph;
        if !key.is_empty() && ph.licence_key != key {
            log::warn!("Authentication failed from {} for peer {} - invalid key", addr, ph.id);
            let mut msg_out = RendezvousMessage::new();
            msg_out.set_punch_hole_response(PunchHoleResponse {
                failure: punch_hole_response::Failure::LICENSE_MISMATCH.into(),
                ..Default::default()
            });
            return Ok((msg_out, None));
        }
        // if secret is not empty check token by jwt
        if MUST_LOGIN.load(Ordering::SeqCst) {
            if ph.token.is_empty() {
                let mut msg_out = RendezvousMessage::new();
                msg_out.set_punch_hole_response(PunchHoleResponse {
                    other_failure: String::from("Connection failed, please login!"),
                    ..Default::default()
                });
                return Ok((msg_out, None));
            } else if !jwt::SECRET.is_empty() {
                let token = ph.token;
                let token = jwt::verify_token(token.as_str());
                if token.is_err() {
                    let mut msg_out = RendezvousMessage::new();
                    msg_out.set_punch_hole_response(PunchHoleResponse {
                        //提示重新登录
                        other_failure: String::from("Token error, please log out and log back in!"),
                        ..Default::default()
                    });
                    return Ok((msg_out, None));
                }
            }
        }
        let id = ph.id;
        // punch hole request from A, relay to B,
        // check if in same intranet first,
        // fetch local addrs if in same intranet.
        // because punch hole won't work if in the same intranet,
        // all routers will drop such self-connections.
        if let Some(peer) = self.pm.get(&id).await {
            let (elapsed, peer_addr) = {
                let r = peer.read().await;
                (r.last_reg_time.elapsed().as_millis() as i64, r.socket_addr)
            };
            if elapsed >= REG_TIMEOUT {
                let mut msg_out = RendezvousMessage::new();
                msg_out.set_punch_hole_response(PunchHoleResponse {
                    failure: punch_hole_response::Failure::OFFLINE.into(),
                    ..Default::default()
                });
                return Ok((msg_out, None));
            }

            // record punch hole request (from addr -> peer id/peer_addr)
            record_punch_req(
                try_into_v4(addr).ip().to_string(),
                try_into_v4(peer_addr).ip().to_string(),
                id.clone(),
            )
            .await;

            let mut msg_out = RendezvousMessage::new();
            let peer_is_lan = self.is_lan(peer_addr);
            let is_lan = self.is_lan(addr);
            let mut relay_server = self.get_relay_server(addr.ip(), peer_addr.ip());
            if ALWAYS_USE_RELAY.load(Ordering::SeqCst) || (peer_is_lan ^ is_lan) {
                if peer_is_lan {
                    // https://github.com/rustdesk/rustdesk-server/issues/24
                    relay_server = self.inner.local_ip.clone()
                }
                ph.nat_type = NatType::SYMMETRIC.into(); // will force relay
            }
            let same_intranet: bool = !ws
                && !ph.force_relay
                && !(ph.udp_port <= 0 && !ph.webrtc_sdp_offer.is_empty())
                && (peer_is_lan && is_lan || {
                    match (peer_addr, addr) {
                        (SocketAddr::V4(a), SocketAddr::V4(b)) => a.ip() == b.ip(),
                        (SocketAddr::V6(a), SocketAddr::V6(b)) => a.ip() == b.ip(),
                        _ => false,
                    }
                });
            let socket_addr = AddrMangle::encode(addr).into();
            if same_intranet {
                log::debug!(
                    "Fetch local addr {:?} {:?} request from {:?}",
                    id,
                    peer_addr,
                    addr
                );
                msg_out.set_fetch_local_addr(FetchLocalAddr {
                    socket_addr,
                    relay_server,
                    socket_addr_v6: ph.socket_addr_v6.clone(),
                    ..Default::default()
                });
            } else {
                log::debug!(
                    "Punch hole {:?} {:?} request from {:?}",
                    id,
                    peer_addr,
                    addr
                );
                let socket_addr_v6 = ph.socket_addr_v6.clone();
                let socket_addr_v4 = ph.socket_addr_v4.clone();
                let webrtc_sdp_offer = ph.webrtc_sdp_offer.clone();
                let udp_port = ph.udp_port;
                let force_relay = ph.force_relay;
                let upnp_port = ph.upnp_port;
                msg_out.set_punch_hole(PunchHole {
                    socket_addr,
                    nat_type: ph.nat_type,
                    relay_server,
                    udp_port,
                    force_relay,
                    upnp_port,
                    socket_addr_v6,
                    webrtc_sdp_offer,
                    socket_addr_v4,
                    ..Default::default()
                });
            }
            //
            Ok((msg_out, Some(peer_addr)))
        } else {
            let mut msg_out = RendezvousMessage::new();
            msg_out.set_punch_hole_response(PunchHoleResponse {
                failure: punch_hole_response::Failure::ID_NOT_EXIST.into(),
                ..Default::default()
            });
            Ok((msg_out, None))
        }
    }

    #[inline]
    async fn handle_online_request(
        &mut self,
        stream: &mut FramedStream,
        peers: Vec<String>,
    ) -> ResultType<()> {
        let states = self.peers_online_state(peers).await;

        let mut msg_out = RendezvousMessage::new();
        msg_out.set_online_response(OnlineResponse {
            states: states.into(),
            ..Default::default()
        });
        stream.send(&msg_out).await?;

        Ok(())
    }

    #[inline]
    async fn send_to_tcp(&mut self, msg: RendezvousMessage, addr: SocketAddr) {
        let shared = self.tcp_punch.lock().await.remove(&try_into_v4(addr));
        if let Some(shared_sink) = shared {
            tokio::spawn(async move {
                let _ = send_on_shared_sink(&shared_sink, Some(&msg), 3000).await;
                if let Ok(mut guard) = shared_sink.try_lock() {
                    *guard = None;
                }
            });
        }
    }

    #[inline]
    async fn send_to_sink(sink: &mut Option<Sink>, msg: RendezvousMessage) {
        if let Some(sink) = sink.as_mut() {
            sink.send(&msg).await;
        }
    }

    #[inline]
    async fn send_to_tcp_sync(
        &mut self,
        msg: RendezvousMessage,
        addr: SocketAddr,
    ) -> ResultType<()> {
        let shared = self.tcp_punch.lock().await.remove(&try_into_v4(addr));
        if let Some(shared_sink) = shared {
            let _ = send_on_shared_sink(&shared_sink, Some(&msg), 3000).await;
            if let Ok(mut guard) = shared_sink.try_lock() {
                *guard = None;
            }
        }
        Ok(())
    }

    #[inline]
    async fn send_to_tcp_keep(&mut self, msg: RendezvousMessage, addr: SocketAddr) {
        let key = try_into_v4(addr);
        let shared = self.tcp_punch.lock().await.get(&key).cloned();
        if let Some(shared_sink) = shared {
            if !send_on_shared_sink(&shared_sink, Some(&msg), 3000).await {
                remove_shared_sink_if_match(&self.tcp_punch, key, &shared_sink).await;
            }
        }
    }

    #[inline]
    async fn send_to_peer(&self, msg: RendezvousMessage, peer_addr: SocketAddr) {
        let ws_key = try_into_v4(peer_addr);
        let ws_sink = self.ws_map.lock().await.get(&ws_key).cloned();
        if let Some(shared_sink) = ws_sink {
            if !send_on_shared_sink(&shared_sink, Some(&msg), 3000).await {
                remove_shared_sink_if_match(&self.ws_map, ws_key, &shared_sink).await;
            }
        } else {
            self.tx.send(Data::Msg(msg.into(), peer_addr)).ok();
        }
    }

    #[inline]
    async fn handle_tcp_punch_hole_request(
        &mut self,
        addr: SocketAddr,
        ph: PunchHoleRequest,
        key: &str,
        ws: bool,
    ) -> ResultType<()> {
        let (msg, to_addr) = self.handle_punch_hole_request(addr, ph, key, ws).await?;
        if let Some(addr) = to_addr {
            self.send_to_peer(msg, addr).await;
        } else {
            self.send_to_tcp_sync(msg, addr).await?;
        }
        Ok(())
    }

    #[inline]
    async fn handle_udp_punch_hole_request(
        &mut self,
        addr: SocketAddr,
        ph: PunchHoleRequest,
        key: &str,
    ) -> ResultType<()> {
        let (msg, to_addr) = self.handle_punch_hole_request(addr, ph, key, false).await?;
        self.tx.send(Data::Msg(
            msg.into(),
            match to_addr {
                Some(addr) => addr,
                None => addr,
            },
        ))?;
        Ok(())
    }

    async fn check_ip_blocker(&self, ip: &str, id: &str) -> bool {
        let mut lock = IP_BLOCKER.lock().await;
        let now = Instant::now();
        if let Some(old) = lock.get_mut(ip) {
            let counter = &mut old.0;
            if counter.1.elapsed().as_secs() > IP_BLOCK_DUR {
                counter.0 = 0;
            } else if counter.0 > 30 {
                return false;
            }
            counter.0 += 1;
            counter.1 = now;

            let counter = &mut old.1;
            let is_new = counter.0.get(id).is_none();
            if counter.1.elapsed().as_secs() > DAY_SECONDS {
                counter.0.clear();
            } else if counter.0.len() > 300 {
                return !is_new;
            }
            if is_new {
                counter.0.insert(id.to_owned());
            }
            counter.1 = now;
        } else {
            lock.insert(ip.to_owned(), ((0, now), (Default::default(), now)));
        }
        true
    }

    fn parse_relay_servers(&mut self, relay_servers: &str) {
        let rs = get_servers(relay_servers, "relay-servers");
        self.relay_servers0 = Arc::new(rs);
        self.relay_servers = self.relay_servers0.clone();
    }

    fn get_relay_server(&self, _pa: IpAddr, _pb: IpAddr) -> String {
        if self.relay_servers.is_empty() {
            return "".to_owned();
        } else if self.relay_servers.len() == 1 {
            return self.relay_servers[0].clone();
        }
        let i = ROTATION_RELAY_SERVER.fetch_add(1, Ordering::SeqCst) % self.relay_servers.len();
        self.relay_servers[i].clone()
    }

    async fn check_cmd(&self, cmd: &str) -> String {
        use std::fmt::Write as _;

        let mut res = "".to_owned();
        let mut fds = cmd.trim().split(' ');
        match fds.next() {
            Some("h") => {
                res = format!(
                    "{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n",
                    "relay-servers(rs) <separated by ,>",
                    "reload-geo(rg)",
                    "ip-blocker(ib) [<ip>|<number>] [-]",
                    "ip-changes(ic) [<id>|<number>] [-]",
                    "punch-requests(pr) [<number>] [-]",
                    "always-use-relay(aur) [Y|N]",
                    "test-geo(tg) <ip1> <ip2>",
                    "must-login(ml) [Y|N]",
                )
            }
            Some("relay-servers" | "rs") => {
                if let Some(rs) = fds.next() {
                    self.tx.send(Data::RelayServers0(rs.to_owned())).ok();
                } else {
                    for ip in self.relay_servers.iter() {
                        let _ = writeln!(res, "{ip}");
                    }
                }
            }
            Some("ip-blocker" | "ib") => {
                let mut lock = IP_BLOCKER.lock().await;
                lock.retain(|&_, (a, b)| {
                    a.1.elapsed().as_secs() <= IP_BLOCK_DUR
                        || b.1.elapsed().as_secs() <= DAY_SECONDS
                });
                res = format!("{}\n", lock.len());
                let ip = fds.next();
                let mut start = ip.map(|x| x.parse::<i32>().unwrap_or(-1)).unwrap_or(-1);
                if start < 0 {
                    if let Some(ip) = ip {
                        if let Some((a, b)) = lock.get(ip) {
                            let _ = writeln!(
                                res,
                                "{}/{}s {}/{}s",
                                a.0,
                                a.1.elapsed().as_secs(),
                                b.0.len(),
                                b.1.elapsed().as_secs()
                            );
                        }
                        if fds.next() == Some("-") {
                            lock.remove(ip);
                        }
                    } else {
                        start = 0;
                    }
                }
                if start >= 0 {
                    let mut it = lock.iter();
                    for i in 0..(start + 10) {
                        let x = it.next();
                        if x.is_none() {
                            break;
                        }
                        if i < start {
                            continue;
                        }
                        if let Some((ip, (a, b))) = x {
                            let _ = writeln!(
                                res,
                                "{}: {}/{}s {}/{}s",
                                ip,
                                a.0,
                                a.1.elapsed().as_secs(),
                                b.0.len(),
                                b.1.elapsed().as_secs()
                            );
                        }
                    }
                }
            }
            Some("ip-changes" | "ic") => {
                let mut lock = IP_CHANGES.lock().await;
                lock.retain(|&_, v| v.0.elapsed().as_secs() < IP_CHANGE_DUR_X2 && v.1.len() > 1);
                res = format!("{}\n", lock.len());
                let id = fds.next();
                let mut start = id.map(|x| x.parse::<i32>().unwrap_or(-1)).unwrap_or(-1);
                if !(0..=10_000_000).contains(&start) {
                    if let Some(id) = id {
                        if let Some((tm, ips)) = lock.get(id) {
                            let _ = writeln!(res, "{}s {:?}", tm.elapsed().as_secs(), ips);
                        }
                        if fds.next() == Some("-") {
                            lock.remove(id);
                        }
                    } else {
                        start = 0;
                    }
                }
                if start >= 0 {
                    let mut it = lock.iter();
                    for i in 0..(start + 10) {
                        let x = it.next();
                        if x.is_none() {
                            break;
                        }
                        if i < start {
                            continue;
                        }
                        if let Some((id, (tm, ips))) = x {
                            let _ = writeln!(res, "{}: {}s {:?}", id, tm.elapsed().as_secs(), ips,);
                        }
                    }
                }
            }
            Some("punch-requests" | "pr") => {
                use std::fmt::Write as _;
                let mut lock = PUNCH_REQS.lock().await;
                let arg = fds.next();
                if let Some("-") = arg { lock.clear(); }
                else {
                    let mut start = arg.and_then(|x| x.parse::<usize>().ok()).unwrap_or(0);
                    let mut page_size = fds.next().and_then(|x| x.parse::<usize>().ok()).unwrap_or(10);
                    if page_size == 0 { page_size = 10; }
                    for (_, e) in lock.iter().enumerate().skip(start).take(page_size) {
                        let age = e.tm.elapsed();
                        let event_system = std::time::SystemTime::now() - age;
                        let event_iso = chrono::DateTime::<chrono::Utc>::from(event_system)
                            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
                        let _ = writeln!(res, "{} {} -> {}@{}", event_iso, e.from_ip, e.to_id, e.to_ip);
                    }
                }
            }
            Some("always-use-relay" | "aur") => {
                if let Some(rs) = fds.next() {
                    if rs.to_uppercase() == "Y" {
                        ALWAYS_USE_RELAY.store(true, Ordering::SeqCst);
                    } else {
                        ALWAYS_USE_RELAY.store(false, Ordering::SeqCst);
                    }
                    self.tx.send(Data::RelayServers0(rs.to_owned())).ok();
                } else {
                    let _ = writeln!(
                        res,
                        "ALWAYS_USE_RELAY: {:?}",
                        ALWAYS_USE_RELAY.load(Ordering::SeqCst)
                    );
                }
            }
            Some("test-geo" | "tg") => {
                if let Some(rs) = fds.next() {
                    if let Ok(a) = rs.parse::<IpAddr>() {
                        if let Some(rs) = fds.next() {
                            if let Ok(b) = rs.parse::<IpAddr>() {
                                res = format!("{:?}", self.get_relay_server(a, b));
                            }
                        } else {
                            res = format!("{:?}", self.get_relay_server(a, a));
                        }
                    }
                }
            }
            Some("must-login" | "ml") => {
                if let Some(rs) = fds.next() {
                    if rs.to_uppercase() == "Y" {
                        MUST_LOGIN.store(true, Ordering::SeqCst);
                    } else {
                        MUST_LOGIN.store(false, Ordering::SeqCst);
                    }
                } else {
                    let _ = writeln!(res, "MUST_LOGIN: {:?}", MUST_LOGIN.load(Ordering::SeqCst));
                }
            }
            _ => {}
        }
        res
    }

    /// Handles loopback console requests and external NAT or online-status queries.
    async fn handle_listener2(&self, stream: TcpStream, addr: SocketAddr) {
        let mut rs = self.clone();
        let ip = try_into_v4(addr).ip();
        if ip.is_loopback() {
            tokio::spawn(async move {
                let mut stream = stream;
                let mut buffer = [0; 1024];
                if let Ok(Ok(n)) = timeout(1000, stream.read(&mut buffer[..])).await {
                    if let Ok(data) = std::str::from_utf8(&buffer[..n]) {
                        let res = rs.check_cmd(data).await;
                        if let Err(err) = timeout(1000, stream.write_all(res.as_bytes()))
                            .await
                            .unwrap_or_else(|elapsed| Err(elapsed.into()))
                        {
                            log::warn!("Failed to send the console reply: {err}");
                        }
                    }
                }
            });
            return;
        }
        let mut stream = FramedStream::from(stream, addr);
        stream.codec_mut().set_max_packet_length(*MAX_MESSAGE);
        tokio::spawn(async move {
            let mut stream = stream;
            if let Some(Ok(bytes)) = stream.next_timeout(30_000).await {
                if let Ok(msg_in) = RendezvousMessage::parse_from_bytes(&bytes) {
                    match msg_in.union {
                        Some(rendezvous_message::Union::TestNatRequest(_)) => {
                            let mut msg_out = RendezvousMessage::new();
                            msg_out.set_test_nat_response(TestNatResponse {
                                port: addr.port() as _,
                                ..Default::default()
                            });
                            stream.send(&msg_out).await.ok();
                        }
                        Some(rendezvous_message::Union::OnlineRequest(or)) => {
                            allow_err!(rs.handle_online_request(&mut stream, or.peers).await);
                        }
                        _ => {}
                    }
                }
            }
        });
    }

    async fn handle_listener(&self, stream: TcpStream, addr: SocketAddr, key: &str, ws: bool) {
        log::debug!("Tcp connection from {:?}, ws: {}", addr, ws);
        let mut rs = self.clone();
        let key = key.to_owned();
        tokio::spawn(async move {
            allow_err!(rs.handle_listener_inner(stream, addr, &key, ws).await);
        });
    }

    /// Processes rendezvous messages on an accepted TCP or WebSocket connection.
    #[inline]
    async fn handle_listener_inner(
        &mut self,
        stream: TcpStream,
        mut addr: SocketAddr,
        key: &str,
        ws: bool,
    ) -> ResultType<()> {
        let mut sink;
        let mut owned_shared_sink: Option<SharedSink> = None;
        if ws {
            use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
            let callback = |req: &Request, response: Response| {
                let headers = req.headers();
                // X-Real-IP / X-Forwarded-For are trusted as-is so that the real
                // client IP is preserved when the WebSocket port runs behind a
                // reverse proxy (WSS). They are NOT validated: anyone who can reach
                // this port directly can spoof an arbitrary IP, bypassing IP-based
                // rate limiting / blocking and corrupting logged IPs. Do not expose
                // the WebSocket port directly to untrusted networks; only the
                // reverse proxy, which overwrites these headers, should be able to
                // connect to it.
                // https://github.com/rustdesk/rustdesk-server/issues/634
                let real_ip = headers
                    .get("X-Real-IP")
                    .or_else(|| headers.get("X-Forwarded-For"))
                    .and_then(|header_value| header_value.to_str().ok());
                if let Some(ip) = real_ip {
                    if let Ok(ip) = ip.parse() {
                        addr = SocketAddr::new(ip, addr.port());
                    }
                }
                Ok(response)
            };
            let ws_config = tungstenite::protocol::WebSocketConfig::default()
                .max_message_size(Some(*MAX_MESSAGE))
                .max_frame_size(Some((*MAX_MESSAGE).min(WS_DEFAULT_MAX_FRAME_SIZE)))
                .read_buffer_size(WS_BUFFER_SIZE)
                .write_buffer_size(WS_BUFFER_SIZE);
            let ws_stream = timeout(
                30_000,
                tokio_tungstenite::accept_hdr_async_with_config(stream, callback, Some(ws_config)),
            )
            .await??;
            let (a, mut b) = ws_stream.split();
            sink = Some(Sink::Wss(SafeWsSink {
                sink: a,
                encrypt: None,
            }));
            let mut ws_peer_id: Option<String> = None;
            let mut last_activity = Instant::now();
            let ws_key = try_into_v4(addr);
            loop {
                match timeout(WS_HEARTBEAT_INTERVAL_MS, b.next()).await {
                    Ok(Some(Ok(tungstenite::Message::Binary(bytes)))) => {
                        last_activity = Instant::now();
                        if bytes.is_empty() {
                            if let Some(ref peer_id) = ws_peer_id {
                                if let Some(peer) = self.pm.get_in_memory(peer_id).await {
                                    peer.write().await.last_reg_time = Instant::now();
                                }
                            }
                            continue;
                        }
                        if !self
                            .handle_tcp(
                                &bytes,
                                &mut sink,
                                addr,
                                key,
                                ws,
                                &mut ws_peer_id,
                                &mut owned_shared_sink,
                            )
                            .await
                        {
                            break;
                        }
                    }
                    Ok(Some(Ok(tungstenite::Message::Pong(_)))) => {
                        last_activity = Instant::now();
                        if let Some(ref peer_id) = ws_peer_id {
                            if let Some(peer) = self.pm.get_in_memory(peer_id).await {
                                peer.write().await.last_reg_time = Instant::now();
                            }
                        }
                    }
                    Ok(Some(Ok(tungstenite::Message::Ping(_)))) => {
                        last_activity = Instant::now();
                    }
                    Ok(Some(Ok(tungstenite::Message::Close(_))))
                    | Ok(Some(Err(_)))
                    | Ok(None) => {
                        break;
                    }
                    Ok(_) => {}
                    Err(_) => {
                        let elapsed = last_activity.elapsed().as_millis() as u64;
                        if ws_peer_id.is_none() {
                            if elapsed >= REG_TIMEOUT as u64 {
                                break;
                            }
                            continue;
                        }
                        if elapsed >= WS_HEARTBEAT_TIMEOUT_MS {
                            log::debug!(
                                "WebSocket peer {:?} timed out after {}ms",
                                ws_peer_id,
                                elapsed
                            );
                            break;
                        }
                        let hb_sink = self.ws_map.lock().await.get(&ws_key).cloned();
                        if let Some(shared_sink) = hb_sink {
                            if !send_on_shared_sink(&shared_sink, None, 3000).await {
                                remove_shared_sink_if_match(&self.ws_map, ws_key, &shared_sink)
                                    .await;
                                break;
                            }
                        } else if let Some(s) = sink.as_mut() {
                            if !matches!(timeout(3000, s.send_heartbeat()).await, Ok(true)) {
                                break;
                            }
                        } else {
                            break;
                        }
                    }
                }
            }
            if ws_peer_id.is_some() {
                if let Some(ref shared) = owned_shared_sink {
                    remove_shared_sink_if_match(&self.ws_map, ws_key, shared).await;
                    if let Ok(mut guard) = shared.try_lock() {
                        *guard = None;
                    }
                }
            }
        } else {
            let (a, mut b) = Framed::new(stream, tcp_codec(*MAX_MESSAGE)).split();
            sink = Some(Sink::Tss(SafeTcpStreamSink {
                sink: a,
                encrypt: None,
            }));
            // Keep receive state after the response sink moves into tcp_punch.
            let mut decrypt = None;
            let mut unused_ws_peer_id = None;
            // Avoid key exchange if answering on nat helper port
            if !key.is_empty() {
                self.key_exchange_phase1(addr, &mut sink).await;
            }
            while let Ok(Some(Ok(mut bytes))) = timeout(30_000, b.next()).await {
                if let Err(err) = decode_tcp_packet(&mut bytes, decrypt.as_mut(), *MAX_MESSAGE) {
                    log::warn!("Invalid TCP packet from {addr}: {err}");
                    break;
                }
                if !self
                    .handle_tcp(
                        &bytes,
                        &mut sink,
                        addr,
                        key,
                        ws,
                        &mut unused_ws_peer_id,
                        &mut owned_shared_sink,
                    )
                    .await
                {
                    break;
                }
                if decrypt.is_none() {
                    if let Some(Sink::Tss(s)) = sink.as_ref() {
                        decrypt = s.encrypt.clone();
                    }
                }
            }
        }
        if let Some(ref shared) = owned_shared_sink {
            remove_shared_sink_if_match(&self.tcp_punch, try_into_v4(addr), shared).await;
            if let Ok(mut guard) = shared.try_lock() {
                *guard = None;
            }
        }
        log::debug!("Tcp connection from {:?} closed", addr);
        Ok(())
    }

    #[inline]
    async fn get_pk(&mut self, version: &str, id: String) -> Bytes {
        if version.is_empty() || self.inner.sk.is_none() {
            Bytes::new()
        } else {
            match self.pm.get(&id).await {
                Some(peer) => {
                    let pk = peer.read().await.pk.clone();
                    sign::sign(
                        &hbb_common::message_proto::IdPk {
                            id,
                            pk,
                            ..Default::default()
                        }
                        .write_to_bytes()
                        .unwrap_or_default(),
                        self.inner.sk.as_ref().unwrap(),
                    )
                    .into()
                }
                _ => Bytes::new(),
            }
        }
    }

    #[inline]
    fn get_server_sk(key: &str) -> ResultType<(String, Option<sign::SecretKey>)> {
        let mut out_sk = None;
        let mut key = key.to_owned();
        if let Ok(sk) = base64::decode(&key) {
            if sk.len() == sign::SECRETKEYBYTES {
                log::info!("The key is a crypto private key");
                key = base64::encode(&sk[(sign::SECRETKEYBYTES / 2)..]);
                let mut tmp = [0u8; sign::SECRETKEYBYTES];
                tmp[..].copy_from_slice(&sk);
                out_sk = Some(sign::SecretKey(tmp));
            }
        }

        if key.is_empty() || key == "-" || key == "_" {
            let (pk, sk) = crate::common::gen_sk(0)?;
            out_sk = sk;
            if !key.is_empty() {
                key = pk;
            }
        }

        if !key.is_empty() {
            log::info!("Key: {}", key);
        }
        Ok((key, out_sk))
    }

    #[inline]
    fn is_lan(&self, addr: SocketAddr) -> bool {
        if let Some(network) = &self.inner.mask {
            match addr {
                SocketAddr::V4(v4_socket_addr) => {
                    return network.contains(*v4_socket_addr.ip());
                }

                SocketAddr::V6(v6_socket_addr) => {
                    if let Some(v4_addr) = v6_socket_addr.ip().to_ipv4() {
                        return network.contains(v4_addr);
                    }
                }
            }
        }
        false
    }

    async fn key_exchange_phase1(&mut self, addr: SocketAddr, sink: &mut Option<Sink>) {
        let mut msg_out = RendezvousMessage::new();
        log::debug!("KeyExchange phase 1: send our pk for this tcp connection in a message signed with our server key");
        let sk = &self.inner.sk;
        match sk {
            Some(sk) => {
                let our_pk_b = self.inner.secure_tcp_pk_b.clone();
                let sm = sign::sign(&our_pk_b.0, &sk);

                let bytes_sm = Bytes::from(sm);
                msg_out.set_key_exchange(KeyExchange {
                    keys: vec![bytes_sm],
                    ..Default::default()
                });
                log::trace!("KeyExchange phase 1 sent to {addr}");
                Self::send_to_sink(sink, msg_out).await;
            }
            None => {}
        }
    }
}

async fn check_relay_servers(rs0: Arc<RelayServers>, tx: Sender) {
    let mut futs = Vec::new();
    let rs = Arc::new(Mutex::new(Vec::new()));
    for x in rs0.iter() {
        let mut host = x.to_owned();
        if !host.contains(':') {
            host = format!("{}:{}", host, config::RELAY_PORT);
        }
        let rs = rs.clone();
        let x = x.clone();
        futs.push(tokio::spawn(async move {
            if FramedStream::new(&host, None, CHECK_RELAY_TIMEOUT)
                .await
                .is_ok()
            {
                rs.lock().await.push(x);
            }
        }));
    }
    join_all(futs).await;
    log::debug!("check_relay_servers");
    let rs = std::mem::take(&mut *rs.lock().await);
    if !rs.is_empty() {
        tx.send(Data::RelayServers(rs)).ok();
    }
}

// temp solution to solve udp socket failure
async fn test_hbbs(addr: SocketAddr) -> ResultType<()> {
    let mut addr = addr;
    if addr.ip().is_unspecified() {
        addr.set_ip(if addr.is_ipv4() {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        } else {
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        });
    }

    let mut socket = FramedSocket::new(config::Config::get_any_listen_addr(addr.is_ipv4())).await?;
    let mut msg_out = RendezvousMessage::new();
    msg_out.set_register_peer(RegisterPeer {
        id: "(:test_hbbs:)".to_owned(),
        ..Default::default()
    });
    let mut last_time_recv = Instant::now();

    let mut timer = interval(Duration::from_secs(1));
    loop {
        tokio::select! {
          _ = timer.tick() => {
              if last_time_recv.elapsed().as_secs() > 12 {
                  bail!("Timeout of test_hbbs");
              }
              socket.send(&msg_out, addr).await?;
          }
          Some(Ok((bytes, _))) = socket.next() => {
              if let Ok(msg_in) = RendezvousMessage::parse_from_bytes(&bytes) {
                 log::trace!("Recv {:?} of test_hbbs", msg_in);
                 last_time_recv = Instant::now();
              }
          }
        }
    }
}

#[inline]
async fn send_rk_res(
    socket: &mut FramedSocket,
    addr: SocketAddr,
    res: register_pk_response::Result,
) -> ResultType<()> {
    let mut msg_out = RendezvousMessage::new();
    msg_out.set_register_pk_response(RegisterPkResponse {
        result: res.into(),
        ..Default::default()
    });
    socket.send(&msg_out, addr).await
}

async fn create_udp_listener(
    bind_addr: Option<IpAddr>,
    port: i32,
    rmem: usize,
) -> ResultType<FramedSocket> {
    if let Some(bind_addr) = bind_addr {
        let addr = SocketAddr::new(bind_addr, port as _);
        return FramedSocket::new_reuse(&addr, true, rmem).await;
    }
    let addr = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port as _);
    if let Ok(s) = FramedSocket::new_reuse(&addr, true, rmem).await {
        log::debug!("listen on udp {:?}", s.local_addr());
        return Ok(s);
    }
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port as _);
    let s = FramedSocket::new_reuse(&addr, true, rmem).await?;
    log::debug!("listen on udp {:?}", s.local_addr());
    Ok(s)
}

#[inline]
async fn create_tcp_listener(bind_addr: Option<IpAddr>, port: i32) -> ResultType<TcpListener> {
    let s = listen_tcp(bind_addr, port as _).await?;
    log::debug!("listen on tcp {:?}", s.local_addr());
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hbb_common::tokio_util::codec::{Decoder, Encoder};

    #[test]
    fn encrypted_tcp_accepts_plaintext_at_message_limit() {
        let max = DEFAULT_MAX_MESSAGE_KB << 10;
        let payload = vec![42; max];
        let key = secretbox::gen_key();
        let mut sender = Encrypt::new(key.clone());
        let mut receiver = Encrypt::new(key);
        let encrypted = sender.enc(&payload);
        assert_eq!(encrypted.len(), max + secretbox::MACBYTES);

        let mut codec = tcp_codec(max);
        let mut framed = BytesMut::new();
        codec.encode(encrypted.into(), &mut framed).unwrap();
        let mut decoded = codec.decode(&mut framed).unwrap().unwrap();
        decode_tcp_packet(&mut decoded, Some(&mut receiver), max).unwrap();
        assert_eq!(decoded.as_ref(), payload.as_slice());
    }

    #[test]
    fn tcp_rejects_oversized_plaintext_and_ciphertext() {
        let max = DEFAULT_MAX_MESSAGE_KB << 10;
        let mut plaintext = BytesMut::from(vec![42; max + 1].as_slice());
        assert!(decode_tcp_packet(&mut plaintext, None, max).is_err());

        let key = secretbox::gen_key();
        let mut sender = Encrypt::new(key.clone());
        let mut receiver = Encrypt::new(key);
        let encrypted = sender.enc(&plaintext);
        let mut codec = tcp_codec(max);
        let mut framed = BytesMut::new();
        codec.encode(encrypted.clone().into(), &mut framed).unwrap();
        assert!(codec.decode(&mut framed).is_err());
        let mut encrypted = BytesMut::from(encrypted.as_slice());
        assert!(decode_tcp_packet(&mut encrypted, Some(&mut receiver), max).is_err());
    }

    #[test]
    fn key_exchange_rejects_malformed_keys_without_panicking() {
        let (server_pk, server_sk) = box_::gen_keypair();
        let (client_pk, client_sk) = box_::gen_keypair();
        let nonce = box_::Nonce([0; box_::NONCEBYTES]);
        let key = secretbox::gen_key();
        let sealed_key = box_::seal(&key.0, &nonce, &server_pk, &client_sk);
        let valid = KeyExchange {
            keys: vec![client_pk.0.to_vec().into(), sealed_key.into()],
            ..Default::default()
        };
        assert_eq!(key_from_exchange(&valid, &server_sk).unwrap(), key);

        let mut invalid = valid.clone();
        invalid.keys.pop();
        assert!(key_from_exchange(&invalid, &server_sk).is_err());
        invalid = valid.clone();
        invalid.keys[0] = vec![0; box_::PUBLICKEYBYTES - 1].into();
        assert!(key_from_exchange(&invalid, &server_sk).is_err());
        invalid = valid.clone();
        invalid.keys[1] = vec![0; secretbox::KEYBYTES + box_::MACBYTES].into();
        assert!(key_from_exchange(&invalid, &server_sk).is_err());
        invalid = valid;
        // An authenticated box can still contain a value with the wrong key length.
        invalid.keys[1] = box_::seal(&[0; 31], &nonce, &server_pk, &client_sk).into();
        assert!(key_from_exchange(&invalid, &server_sk).is_err());
    }

    #[test]
    fn max_message_kb_falls_back_to_default_and_is_capped() {
        assert_eq!(max_message_kb(""), DEFAULT_MAX_MESSAGE_KB);
        assert_eq!(max_message_kb("0"), DEFAULT_MAX_MESSAGE_KB);
        assert_eq!(max_message_kb("abc"), DEFAULT_MAX_MESSAGE_KB);
        assert_eq!(max_message_kb("256"), 256);
        assert_eq!(max_message_kb(&usize::MAX.to_string()), MAX_MESSAGE_KB_CAP);
    }

    #[test]
    fn default_message_bound_holds_an_online_query_for_5000_ids() {
        let mut msg = RendezvousMessage::new();
        msg.set_online_request(OnlineRequest {
            id: "1234567890".to_owned(),
            peers: (0..5000).map(|i| format!("{i:010}")).collect(),
            ..Default::default()
        });
        let len = msg.write_to_bytes().unwrap().len();
        assert!(len <= DEFAULT_MAX_MESSAGE_KB << 10, "{len}");
    }

    #[test]
    fn forwarded_relay_request_omits_token_permissions_and_audit_context() {
        const KEYBOARD_ENABLED: u64 = 2;
        let addr = (Ipv4Addr::LOCALHOST, 12345).into();
        let mut request = RequestRelay::new();
        request.uuid = "relay-session".into();
        request.token = "test-token".into();
        let policy = request.control_permissions.mut_or_insert_default();
        policy.permissions = KEYBOARD_ENABLED;
        let context = request.controlled_context.mut_or_insert_default();
        context.conn_audit_ref = "audit-ref".into();

        let forwarded = relay_request_for_peer(request, addr);
        assert!(forwarded.token.is_empty());
        assert!(forwarded.control_permissions.is_none());
        assert!(forwarded.controlled_context.is_none());
        assert_eq!(forwarded.uuid, "relay-session");
        assert_eq!(AddrMangle::decode(&forwarded.socket_addr), addr);
    }

    #[test]
    fn relay_uuid_validation() {
        let uuid = "e4c181d0-41c7-4ae6-8ef0-36581b6b2b12";
        assert_eq!(validate_relay_response(uuid, "relay.example"), Ok(()));
        assert_eq!(validate_relay_response("", ""), Ok(()));
        let max_len = "a".repeat(128);
        for value in [
            uuid,
            "E4C181D0-41C7-4AE6-8EF0-36581B6B2B12",
            "e4c181d041c74ae68ef036581b6b2b12",
            "01890a5d-ac96-774b-bcce-b302099a8057",
            "01ARZ3NDEKTSV4RRFFQ69G5FAV",
            "a_b-c",
            max_len.as_str(),
        ] {
            assert_eq!(validate_relay_uuid(value), Ok(()), "rejected {value:?}");
        }
        let too_long = "a".repeat(129);
        for value in [
            "",
            "\r\nPING\r\n",
            "e4c181d0-41c7-4ae6-8ef0-36581b6b2b12\n",
            "e4c181d0 41c7",
            "{e4c181d0-41c7-4ae6-8ef0-36581b6b2b12}",
            "e4c181d0\0",
            "é",
            too_long.as_str(),
        ] {
            assert!(validate_relay_uuid(value).is_err(), "accepted {value:?}");
            assert!(validate_relay_response(value, "relay.example").is_err());
        }
    }

    #[test]
    fn quic_relay_fingerprint_validation() {
        let fingerprint = "ab".repeat(32);
        assert_eq!(validate_quic_fingerprint("", false), Ok(()));
        assert!(validate_quic_fingerprint("", true).is_err());
        assert_eq!(validate_quic_fingerprint(&fingerprint, true), Ok(()));
        for invalid in ["xyz", &"ab".repeat(31), &"zz".repeat(32)] {
            assert!(validate_quic_fingerprint(invalid, true).is_err());
        }
    }

    #[hbb_common::tokio::test]
    async fn udp_listener_uses_bind_address() {
        let bind_addr = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let socket = create_udp_listener(Some(bind_addr), 0, 0).await.unwrap();
        assert_eq!(socket.local_addr().unwrap().ip(), bind_addr);
    }

    #[hbb_common::tokio::test]
    async fn punch_reqs_bounded() {
        let max = *PUNCH_REQ_MAX;
        // 31 ids keep every request just outside the 30-entry dedupe window;
        // one request at least, so MAX_PUNCH_REQUESTS=0 is exercised too
        for i in 0..(max * 2).max(1) {
            record_punch_req(
                "1.2.3.4".to_owned(),
                "5.6.7.8".to_owned(),
                format!("peer{}", i % 31),
            )
            .await;
        }
        let lock = PUNCH_REQS.lock().await;
        assert_eq!(lock.len(), max);
        if max > 0 {
            // the oldest half is evicted and the newest kept
            assert_eq!(lock.front().unwrap().to_id, format!("peer{}", max % 31));
            assert_eq!(lock.back().unwrap().to_id, format!("peer{}", (max * 2 - 1) % 31));
        }
    }

    #[hbb_common::tokio::test]
    async fn handle_tcp_keeps_connection_alive_for_ice_candidate() {
        let (tx, _rx) = mpsc::unbounded_channel();
        let (pk_b, sk_b) = box_::gen_keypair();
        let mut rs = RendezvousServer {
            tcp_punch: Arc::new(Mutex::new(HashMap::new())),
            pm: PeerMap::new().await.unwrap(),
            tx,
            relay_servers: Default::default(),
            relay_servers0: Default::default(),
            rendezvous_servers: Default::default(),
            inner: Arc::new(Inner {
                serial: 0,
                version: String::new(),
                software_url: String::new(),
                mask: None,
                local_ip: String::new(),
                sk: None,
                secure_tcp_pk_b: pk_b,
                secure_tcp_sk_b: sk_b,
            }),
            ws_map: Arc::new(Mutex::new(HashMap::new())),
        };
        let mut msg = RendezvousMessage::new();
        msg.set_ice_candidate(IceCandidate {
            id: "123456789".to_owned(),
            session_key: "sha-256 AA:BB".to_owned(),
            candidate: r#"{"candidate":"candidate:1 1 udp 1 203.0.113.5 40000 typ srflx"}"#
                .to_owned(),
            ..Default::default()
        });
        let bytes = msg.write_to_bytes().unwrap();
        let mut sink = None;
        let mut ws_peer_id = None;
        let mut owned_shared = None;
        let keep = rs
            .handle_tcp(
                &bytes,
                &mut sink,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 45000),
                "",
                false,
                &mut ws_peer_id,
                &mut owned_shared,
            )
            .await;
        assert!(keep, "IceCandidate must return true to keep trickle TCP alive");
    }

    #[hbb_common::tokio::test]
    async fn ws_request_relay_routes_via_ws_map_and_cleans_up_on_close() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let (pk_b, sk_b) = box_::gen_keypair();
        let mut rs = RendezvousServer {
            tcp_punch: Arc::new(Mutex::new(HashMap::new())),
            pm: PeerMap::new().await.unwrap(),
            tx,
            relay_servers: Default::default(),
            relay_servers0: Default::default(),
            rendezvous_servers: Default::default(),
            inner: Arc::new(Inner {
                serial: 0,
                version: String::new(),
                software_url: String::new(),
                mask: None,
                local_ip: String::new(),
                sk: None,
                secure_tcp_pk_b: pk_b,
                secure_tcp_sk_b: sk_b,
            }),
            ws_map: Arc::new(Mutex::new(HashMap::new())),
        };

        // Spin up a local WS listener to exercise real handle_listener_inner + ws_map routing.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = listener.local_addr().unwrap();
        let mut rs_server = rs.clone();
        let server_task = tokio::spawn(async move {
            let (stream, peer_addr) = listener.accept().await.unwrap();
            let _ = rs_server.handle_listener_inner(stream, peer_addr, "", true).await;
        });

        let tcp = TcpStream::connect(server_addr).await.unwrap();
        let (mut ws_client, _) =
            tokio_tungstenite::client_async(format!("ws://{server_addr}"), tcp)
                .await
                .unwrap();

        // Register a peer over WebSocket.
        let peer_id = format!("wspeer{}", std::process::id());
        let mut reg = RendezvousMessage::new();
        reg.set_register_pk(RegisterPk {
            id: peer_id.clone(),
            uuid: b"ws-test-uuid-0001".to_vec().into(),
            pk: vec![7u8; 32].into(),
            ..Default::default()
        });
        ws_client
            .send(tungstenite::Message::Binary(reg.write_to_bytes().unwrap().into()))
            .await
            .unwrap();

        // Expect RegisterPkResponse::OK.
        let resp_frame = timeout(5_000, ws_client.next()).await.unwrap().unwrap().unwrap();
        let tungstenite::Message::Binary(resp_bytes) = resp_frame else {
            panic!("expected binary RegisterPkResponse");
        };
        let resp = RendezvousMessage::parse_from_bytes(&resp_bytes).unwrap();
        assert!(matches!(
            resp.union,
            Some(rendezvous_message::Union::RegisterPkResponse(_))
        ));
        assert_eq!(rs.ws_map.lock().await.len(), 1);

        // Send an empty heartbeat frame from client; server must keep connection open.
        ws_client
            .send(tungstenite::Message::Binary(Vec::new().into()))
            .await
            .unwrap();

        // Controller sends RequestRelay for this WS-registered peer.
        let mut req = RendezvousMessage::new();
        req.set_request_relay(RequestRelay {
            id: peer_id.clone(),
            uuid: "relay-uuid-test-1234".to_owned(),
            relay_server: "relay.example.com".to_owned(),
            ..Default::default()
        });
        let mut ctrl_sink = None;
        let mut ctrl_peer_id = None;
        let mut ctrl_owned_shared = None;
        let keep = rs
            .handle_tcp(
                &req.write_to_bytes().unwrap(),
                &mut ctrl_sink,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 45001),
                "",
                true,
                &mut ctrl_peer_id,
                &mut ctrl_owned_shared,
            )
            .await;
        assert!(keep);

        // RequestRelay must arrive on the WebSocket connection, NOT via UDP tx channel.
        assert!(rx.try_recv().is_err(), "RequestRelay leaked to UDP channel");
        let relayed_frame = timeout(5_000, ws_client.next()).await.unwrap().unwrap().unwrap();
        let tungstenite::Message::Binary(relayed_bytes) = relayed_frame else {
            panic!("expected binary RequestRelay on WebSocket");
        };
        let relayed = RendezvousMessage::parse_from_bytes(&relayed_bytes).unwrap();
        match relayed.union {
            Some(rendezvous_message::Union::RequestRelay(rr)) => {
                assert_eq!(rr.uuid, "relay-uuid-test-1234");
            }
            other => panic!("expected RequestRelay, got {other:?}"),
        }

        // Simulate a concurrent heartbeat/forward holding the per-peer sink lock:
        // a simultaneous send_to_peer must wait on the sink instead of missing ws_map and leaking to UDP.
        let peer_ws_key = *rs.ws_map.lock().await.keys().next().unwrap();
        let peer_shared_sink = rs.ws_map.lock().await.get(&peer_ws_key).unwrap().clone();
        let sink_guard = peer_shared_sink.lock().await;
        let rs_concurrent = rs.clone();
        let mut req2 = RendezvousMessage::new();
        req2.set_request_relay(RequestRelay {
            id: peer_id.clone(),
            uuid: "relay-uuid-concurrent-5678".to_owned(),
            relay_server: "relay.example.com".to_owned(),
            ..Default::default()
        });
        let send_task = tokio::spawn(async move {
            rs_concurrent.send_to_peer(req2, peer_ws_key).await;
        });
        tokio::time::sleep(Duration::from_millis(25)).await;
        assert_eq!(rs.ws_map.lock().await.len(), 1);
        assert!(rx.try_recv().is_err(), "concurrent send_to_peer leaked to UDP while sink busy");
        drop(sink_guard);
        timeout(5_000, send_task).await.unwrap().unwrap();
        assert!(rx.try_recv().is_err(), "concurrent send_to_peer leaked to UDP after release");
        let relayed_frame2 = timeout(5_000, ws_client.next()).await.unwrap().unwrap().unwrap();
        let tungstenite::Message::Binary(relayed_bytes2) = relayed_frame2 else {
            panic!("expected binary RequestRelay #2 on WebSocket");
        };
        let relayed2 = RendezvousMessage::parse_from_bytes(&relayed_bytes2).unwrap();
        match relayed2.union {
            Some(rendezvous_message::Union::RequestRelay(rr)) => {
                assert_eq!(rr.uuid, "relay-uuid-concurrent-5678");
            }
            other => panic!("expected RequestRelay #2, got {other:?}"),
        }

        // Closing the WS client must clean up ws_map.
        ws_client.close(None).await.unwrap();
        timeout(5_000, server_task).await.unwrap().unwrap();
        assert!(rs.ws_map.lock().await.is_empty(), "ws_map entry leaked after WS close");
    }

    #[hbb_common::tokio::test]
    async fn shared_sink_ptr_eq_and_concurrent_tcp_keep_ice_candidates() {
        // 1. remove_shared_sink_if_match must NOT remove a newer entry on the same key.
        let map: Mutex<HashMap<SocketAddr, SharedSink>> = Mutex::new(HashMap::new());
        let key: SocketAddr = "127.0.0.1:45010".parse().unwrap();
        let old_entry: SharedSink = Arc::new(Mutex::new(None));
        let new_entry: SharedSink = Arc::new(Mutex::new(None));
        map.lock().await.insert(key, new_entry.clone());
        remove_shared_sink_if_match(&map, key, &old_entry).await;
        assert_eq!(map.lock().await.len(), 1, "old handle must not evict new entry");
        remove_shared_sink_if_match(&map, key, &new_entry).await;
        assert!(map.lock().await.is_empty(), "matching handle must be removed");

        // 2. Poisoned (None) sink fails immediately in <50ms without stacking 3s timeout.
        let poisoned: SharedSink = Arc::new(Mutex::new(None));
        let t0 = Instant::now();
        assert!(!send_on_shared_sink(&poisoned, None, 3000).await);
        assert!(t0.elapsed() < Duration::from_millis(100));

        // 3. send_to_tcp_keep delivers concurrent ICE candidates without dropping any while busy.
        let (tx, _rx) = mpsc::unbounded_channel();
        let (pk_b, sk_b) = box_::gen_keypair();
        let mut rs = RendezvousServer {
            tcp_punch: Arc::new(Mutex::new(HashMap::new())),
            pm: PeerMap::new().await.unwrap(),
            tx,
            relay_servers: Default::default(),
            relay_servers0: Default::default(),
            rendezvous_servers: Default::default(),
            inner: Arc::new(Inner {
                serial: 0,
                version: String::new(),
                software_url: String::new(),
                mask: None,
                local_ip: String::new(),
                sk: None,
                secure_tcp_pk_b: pk_b,
                secure_tcp_sk_b: sk_b,
            }),
            ws_map: Arc::new(Mutex::new(HashMap::new())),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = listener.local_addr().unwrap();
        let client_fut = TcpStream::connect(srv_addr);
        let accept_fut = listener.accept();
        let (client_res, accept_res) = hbb_common::tokio::join!(client_fut, accept_fut);
        let client_stream = client_res.unwrap();
        let (server_stream, peer_addr) = accept_res.unwrap();
        let (a, _b) = Framed::new(server_stream, tcp_codec(*MAX_MESSAGE)).split();
        let shared = Arc::new(Mutex::new(Some(Sink::Tss(SafeTcpStreamSink {
            sink: a,
            encrypt: None,
        }))));
        let tcp_key = try_into_v4(peer_addr);
        rs.tcp_punch.lock().await.insert(tcp_key, shared.clone());

        let mut client_framed = Framed::new(client_stream, tcp_codec(*MAX_MESSAGE));
        let guard = shared.lock().await;
        let mut rs1 = rs.clone();
        let mut rs2 = rs.clone();
        let mut ice1 = RendezvousMessage::new();
        ice1.set_ice_candidate(IceCandidate {
            session_key: "sk".to_owned(),
            candidate: "cand-1".to_owned(),
            ..Default::default()
        });
        let mut ice2 = RendezvousMessage::new();
        ice2.set_ice_candidate(IceCandidate {
            session_key: "sk".to_owned(),
            candidate: "cand-2".to_owned(),
            ..Default::default()
        });
        let t1 = tokio::spawn(async move { rs1.send_to_tcp_keep(ice1, tcp_key).await });
        let t2 = tokio::spawn(async move { rs2.send_to_tcp_keep(ice2, tcp_key).await });
        tokio::time::sleep(Duration::from_millis(20)).await;
        drop(guard);
        timeout(5_000, t1).await.unwrap().unwrap();
        timeout(5_000, t2).await.unwrap().unwrap();

        let mut got = Vec::new();
        for _ in 0..2 {
            let bytes = timeout(5_000, client_framed.next()).await.unwrap().unwrap().unwrap();
            let msg = RendezvousMessage::parse_from_bytes(&bytes).unwrap();
            if let Some(rendezvous_message::Union::IceCandidate(c)) = msg.union {
                got.push(c.candidate);
            }
        }
        got.sort();
        assert_eq!(got, vec!["cand-1".to_owned(), "cand-2".to_owned()]);
        assert_eq!(rs.tcp_punch.lock().await.len(), 1);
    }
}
