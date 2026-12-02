use async_speed_limit::Limiter;
use async_trait::async_trait;
use hbb_common::{
    allow_err, bail,
    bytes::{Bytes, BytesMut},
    futures_util::{sink::SinkExt, stream::StreamExt},
    log,
    protobuf::Message as _,
    rendezvous_proto::*,
    sleep,
    tcp::FramedStream,
    timeout,
    tokio::{
        self,
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        sync::{Mutex, RwLock},
        time::{interval, Duration},
    },
    AddrMangle, ResultType,
};
use sodiumoxide::crypto::sign;
use std::{
    collections::{HashMap, HashSet},
    io::prelude::*,
    io::Error,
    net::{IpAddr, SocketAddr},
    sync::atomic::{AtomicUsize, Ordering},
    sync::Arc,
};

type Usage = (usize, usize, usize, usize);
type WaitingPeer = (Arc<()>, Box<dyn StreamTrait>);

lazy_static::lazy_static! {
    static ref PEERS: Mutex<HashMap<String, WaitingPeer>> = Default::default();
    static ref USAGE: RwLock<HashMap<String, Usage>> = Default::default();
    static ref BLACKLIST: RwLock<HashSet<String>> = Default::default();
    static ref BLOCKLIST: RwLock<HashSet<String>> = Default::default();
}

static DOWNGRADE_THRESHOLD_100: AtomicUsize = AtomicUsize::new(66); // 0.66
static DOWNGRADE_START_CHECK: AtomicUsize = AtomicUsize::new(1_800_000); // in ms
static LIMIT_SPEED: AtomicUsize = AtomicUsize::new(32 * 1024 * 1024); // in bit/s
static TOTAL_BANDWIDTH: AtomicUsize = AtomicUsize::new(1024 * 1024 * 1024); // in bit/s
static SINGLE_BANDWIDTH: AtomicUsize = AtomicUsize::new(128 * 1024 * 1024); // in bit/s
// Only the relay request that opens a pair is a framed message of ours; pairing lifts this
// for a leg that stays framed.
const MAX_RELAY_REQUEST_LEN: usize = 128 << 10;
// Fixed at the handshake, so it is sized for the session a websocket leg carries once paired.
const WS_BUFFER_SIZE: usize = 64 << 10;
// tungstenite's defaults, so lifting the bound restores the transport rather than widening it.
const WS_DEFAULT_MAX_MESSAGE_SIZE: usize = 64 << 20;
const WS_DEFAULT_MAX_FRAME_SIZE: usize = 16 << 20;
const BLACKLIST_FILE: &str = "blacklist.txt";
const BLOCKLIST_FILE: &str = "blocklist.txt";
const UDP_RELAY_CHANNEL_CAP: usize = 4096;
const UDP_RELAY_TIMEOUT: Duration = Duration::from_secs(45);
const UDP_RELAY_MAX_DATAGRAM: usize = 64 << 10;
const UDP_RELAY_MAX_PAIR_ID: usize = 128;

/// 512-packet sliding anti-replay window (`8 * 64 = 512` sequence numbers).
/// A 64-packet window falsely dropped valid out-of-order datagrams during
/// high-bitrate 4K/high-FPS keyframe + RS-FEC bursts.
const REPLAY_WINDOW_WORDS: usize = 8;
const REPLAY_WINDOW_BITS: u64 = (REPLAY_WINDOW_WORDS as u64) * 64;

#[derive(Default)]
struct ReplayWindow {
    initialized: bool,
    max_seq: u64,
    bitmap: [u64; REPLAY_WINDOW_WORDS],
}

impl ReplayWindow {
    fn accept(&mut self, seq: u64) -> bool {
        if !self.initialized {
            self.initialized = true;
            self.max_seq = seq;
            self.bitmap = [0; REPLAY_WINDOW_WORDS];
            self.bitmap[0] = 1;
            return true;
        }
        if seq > self.max_seq {
            let shift = seq - self.max_seq;
            if shift >= REPLAY_WINDOW_BITS {
                self.bitmap = [0; REPLAY_WINDOW_WORDS];
            } else {
                let word_shift = (shift / 64) as usize;
                let bit_shift = (shift % 64) as u32;
                let mut next = [0u64; REPLAY_WINDOW_WORDS];
                for i in 0..REPLAY_WINDOW_WORDS {
                    let dst = i + word_shift;
                    if dst < REPLAY_WINDOW_WORDS {
                        next[dst] |= self.bitmap[i] << bit_shift;
                    }
                    if bit_shift > 0 && dst + 1 < REPLAY_WINDOW_WORDS {
                        next[dst + 1] |= self.bitmap[i] >> (64 - bit_shift);
                    }
                }
                self.bitmap = next;
            }
            self.bitmap[0] |= 1;
            self.max_seq = seq;
            return true;
        }
        let diff = self.max_seq - seq;
        if diff >= REPLAY_WINDOW_BITS {
            return false;
        }
        let word = (diff / 64) as usize;
        let mask = 1u64 << (diff % 64);
        if self.bitmap[word] & mask != 0 {
            return false;
        }
        self.bitmap[word] |= mask;
        true
    }
}

#[derive(Clone)]
struct UdpRelayEndpoint {
    addr: SocketAddr,
    socket: Arc<hbb_common::tokio::net::UdpSocket>,
}

#[derive(Default)]
struct UdpRelayPair {
    endpoint_a: Option<UdpRelayEndpoint>,
    endpoint_b: Option<UdpRelayEndpoint>,
    replay_a: ReplayWindow,
    replay_b: ReplayWindow,
    attempt: u32,
    last_seen: Option<std::time::Instant>,
}

impl UdpRelayPair {
    fn accepts_sequence(&mut self, addr: SocketAddr, sequence: u64) -> bool {
        let window = if self.endpoint_a.as_ref().is_some_and(|e| e.addr == addr) {
            &mut self.replay_a
        } else if self.endpoint_b.as_ref().is_some_and(|e| e.addr == addr) {
            &mut self.replay_b
        } else {
            return false;
        };
        window.accept(sequence)
    }
}

type UdpRelayPairs = Arc<
    std::sync::Mutex<
        HashMap<[u8; hbb_common::udp_relay::UDP_RELAY_CHANNEL_LEN], UdpRelayPair>,
    >,
>;

fn check_udp_relay_key(key: &str, rf: &RequestRelay, addr: SocketAddr) -> ResultType<()> {
    if !rf.udp {
        bail!("UDP relay offer did not request UDP from {addr}");
    }
    if !key.is_empty() && rf.licence_key != key {
        bail!("UDP relay authentication failed from {addr}");
    }
    if rf.uuid.is_empty() || rf.uuid.len() > UDP_RELAY_MAX_PAIR_ID {
        bail!("invalid UDP relay pair id");
    }
    Ok(())
}

#[cfg_attr(not(test), allow(dead_code))]
async fn udp_relay_io(
    socket: hbb_common::tokio::net::UdpSocket,
    key: String,
    total_limiter: Arc<Limiter>,
) {
    let pairs: UdpRelayPairs = Default::default();
    udp_relay_io_shared(Arc::new(socket), pairs, key, total_limiter).await;
}

async fn udp_relay_io_shared(
    socket: Arc<hbb_common::tokio::net::UdpSocket>,
    pairs: UdpRelayPairs,
    key: String,
    total_limiter: Arc<Limiter>,
) {
    use hbb_common::udp_relay::{self, UdpRelayFrameKind};

    let mut cleanup = interval(Duration::from_secs(10));
    let mut buf = vec![0u8; UDP_RELAY_MAX_DATAGRAM];
    loop {
        tokio::select! {
            result = socket.recv_from(&mut buf[..]) => {
                let (size, addr) = match result {
                    Ok(v) => v,
                    Err(err) => {
                        log::warn!("UDP relay receive error: {err}");
                        continue;
                    }
                };
                if let Some(resp) = crate::stun::try_build_binding_response(&buf[..size], addr) {
                    let _ = socket.send_to(&resp, addr).await;
                    continue;
                }
                let frame = match udp_relay::parse(&buf[..size]) {
                    Ok(frame) => frame,
                    Err(_) => continue,
                };
                let body = &buf[frame.body_offset..size];
                if frame.kind == UdpRelayFrameKind::Offer {
                    let Some(rf) = RendezvousMessage::parse_from_bytes(body).ok().and_then(|m| match m.union {
                        Some(rendezvous_message::Union::RequestRelay(rf)) => Some(rf),
                        _ => None,
                    }) else { continue };
                    if rf.udp_attempt != frame.attempt || check_udp_relay_key(&key, &rf, addr).is_err() {
                        continue;
                    }
                    let channel = udp_relay::channel_id(&rf.uuid, frame.attempt, &rf.licence_key);
                    if channel == [0; udp_relay::UDP_RELAY_CHANNEL_LEN] || channel != frame.channel {
                        continue;
                    }
                    let paired = {
                        let mut pairs = pairs.lock().unwrap();
                        if !pairs.contains_key(&channel) && pairs.len() >= UDP_RELAY_CHANNEL_CAP {
                            continue;
                        }
                        let pair = pairs.entry(channel).or_insert_with(|| UdpRelayPair {
                            attempt: frame.attempt,
                            ..Default::default()
                        });
                        if pair.attempt != frame.attempt {
                            continue;
                        }
                        let endpoint = UdpRelayEndpoint {
                            addr,
                            socket: socket.clone(),
                        };
                        if pair.endpoint_a.is_none() {
                            pair.endpoint_a = Some(endpoint);
                        } else if pair.endpoint_a.as_ref().is_some_and(|e| e.addr == addr) {
                            // Duplicate offer from the waiting side.
                        } else if pair.endpoint_b.is_none()
                            || pair.endpoint_b.as_ref().is_some_and(|e| e.addr == addr)
                        {
                            pair.endpoint_b = Some(endpoint);
                        } else {
                            continue;
                        }
                        pair.last_seen = Some(std::time::Instant::now());
                        match (pair.endpoint_a.clone(), pair.endpoint_b.clone()) {
                            (Some(a), Some(b)) => Some((a, b)),
                            _ => None,
                        }
                    };
                    if let Some((endpoint_a, endpoint_b)) = paired {
                        for (recipient, peer_addr) in [
                            (&endpoint_a, endpoint_b.addr),
                            (&endpoint_b, endpoint_a.addr),
                        ] {
                            let accept = udp_relay::encode(
                                UdpRelayFrameKind::Accept,
                                channel,
                                frame.attempt,
                                0,
                                &AddrMangle::encode(peer_addr),
                            );
                            if let Ok(accept) = accept {
                                allow_err!(recipient.socket.send_to(&accept, recipient.addr).await);
                            }
                        }
                    }
                    continue;
                }
                let peer = {
                    let mut pairs = pairs.lock().unwrap();
                    let Some(pair) = pairs.get_mut(&frame.channel) else { continue };
                    if pair.attempt != frame.attempt || !pair.accepts_sequence(addr, frame.sequence) {
                        continue;
                    }
                    pair.last_seen = Some(std::time::Instant::now());
                    let peer = if pair.endpoint_a.as_ref().is_some_and(|e| e.addr == addr) {
                        pair.endpoint_b.clone()
                    } else {
                        pair.endpoint_a.clone()
                    };
                    if frame.kind == UdpRelayFrameKind::Close {
                        pairs.remove(&frame.channel);
                    }
                    peer
                };
                let Some(peer) = peer else { continue };
                if !body.is_empty() {
                    total_limiter.consume(body.len() * 8).await;
                }
                // Zero-copy forward: `&buf[..size]` is already a verified RDU2 frame with
                // matching header, channel, attempt, sequence, and body length.
                allow_err!(peer.socket.send_to(&buf[..size], peer.addr).await);
            }
            _ = cleanup.tick() => {
                let now = std::time::Instant::now();
                pairs.lock().unwrap().retain(|_, pair| {
                    pair.last_seen
                        .map(|tm| now.duration_since(tm) < UDP_RELAY_TIMEOUT)
                        .unwrap_or(false)
                });
            }
        }
    }
}

fn parse_udp_relay_flag(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "y" | "yes" | "on"
    )
}

// The UDP relay listener stays off unless the operator opts in, so an existing hbbr
// deployment keeps exactly the TCP/WebSocket surface it had before the upgrade.
fn udp_relay_enabled() -> bool {
    parse_udp_relay_flag(&crate::common::get_arg("UDP_RELAY"))
}

#[tokio::main(flavor = "multi_thread")]
pub async fn start_with_bind(
    bind_addr: Option<IpAddr>,
    port: &str,
    key: &str,
) -> ResultType<()> {
    let key = get_server_sk(key)?;
    if let Ok(mut file) = std::fs::File::open(BLACKLIST_FILE) {
        let mut contents = String::new();
        if file.read_to_string(&mut contents).is_ok() {
            for x in contents.split('\n') {
                if let Some(ip) = x.trim().split(' ').next() {
                    BLACKLIST.write().await.insert(ip.to_owned());
                }
            }
        }
    }
    log::info!(
        "#blacklist({}): {}",
        BLACKLIST_FILE,
        BLACKLIST.read().await.len()
    );
    if let Ok(mut file) = std::fs::File::open(BLOCKLIST_FILE) {
        let mut contents = String::new();
        if file.read_to_string(&mut contents).is_ok() {
            for x in contents.split('\n') {
                if let Some(ip) = x.trim().split(' ').next() {
                    BLOCKLIST.write().await.insert(ip.to_owned());
                }
            }
        }
    }
    log::info!(
        "#blocklist({}): {}",
        BLOCKLIST_FILE,
        BLOCKLIST.read().await.len()
    );
    check_params();
    let port: u16 = port.parse()?;
    log::info!("Listening on tcp :{}", port);
    if udp_relay_enabled() {
        let udp_port = match port.checked_add(1) {
            Some(udp_port) => udp_port,
            None => bail!("UDP relay port overflows the TCP relay port {port}"),
        };
        log::info!("Listening on udp relay :{}", udp_port);
        let udp_relay_sockets = crate::common::listen_udp_relays(bind_addr, udp_port).await?;
        let udp_relay_limiter =
            Arc::new(<Limiter>::new(TOTAL_BANDWIDTH.load(Ordering::SeqCst) as _));
        let udp_relay_pairs: UdpRelayPairs = Default::default();
        let udp_relay_key = key.clone();
        for socket in udp_relay_sockets {
            tokio::spawn(udp_relay_io_shared(
                Arc::new(socket),
                udp_relay_pairs.clone(),
                udp_relay_key.clone(),
                udp_relay_limiter.clone(),
            ));
        }
    } else {
        log::info!("UDP relay disabled, set UDP_RELAY=1 to listen on tcp port + 1");
    }
    let port2 = match port.checked_add(2) {
        Some(port2) => port2,
        None => bail!("WebSocket relay port overflows the TCP relay port {port}"),
    };
    log::info!("Listening on websocket :{}", port2);
    let main_task = async move {
        loop {
            log::info!("Start");
            io_loop(
                crate::common::listen_tcp(bind_addr, port).await?,
                crate::common::listen_tcp(bind_addr, port2).await?,
                crate::common::listen_console(bind_addr, port).await?,
                &key,
            )
            .await;
        }
    };
    let listen_signal = crate::common::listen_signal();
    tokio::select!(
        res = main_task => res,
        res = listen_signal => res,
    )
}

fn check_params() {
    let tmp = crate::common::get_arg("DOWNGRADE_THRESHOLD")
        .parse::<f64>()
        .unwrap_or(0.);
    if tmp > 0. {
        DOWNGRADE_THRESHOLD_100.store((tmp * 100.) as _, Ordering::SeqCst);
    }
    log::info!(
        "DOWNGRADE_THRESHOLD: {}",
        DOWNGRADE_THRESHOLD_100.load(Ordering::SeqCst) as f64 / 100.
    );
    let tmp = crate::common::get_arg("DOWNGRADE_START_CHECK")
        .parse::<usize>()
        .unwrap_or(0);
    if tmp > 0 {
        DOWNGRADE_START_CHECK.store(tmp * 1000, Ordering::SeqCst);
    }
    log::info!(
        "DOWNGRADE_START_CHECK: {}s",
        DOWNGRADE_START_CHECK.load(Ordering::SeqCst) / 1000
    );
    let tmp = crate::common::get_arg("LIMIT_SPEED")
        .parse::<f64>()
        .unwrap_or(0.);
    if tmp > 0. {
        LIMIT_SPEED.store((tmp * 1024. * 1024.) as usize, Ordering::SeqCst);
    }
    log::info!(
        "LIMIT_SPEED: {}Mb/s",
        LIMIT_SPEED.load(Ordering::SeqCst) as f64 / 1024. / 1024.
    );
    let tmp = crate::common::get_arg("TOTAL_BANDWIDTH")
        .parse::<f64>()
        .unwrap_or(0.);
    if tmp > 0. {
        TOTAL_BANDWIDTH.store((tmp * 1024. * 1024.) as usize, Ordering::SeqCst);
    }

    log::info!(
        "TOTAL_BANDWIDTH: {}Mb/s",
        TOTAL_BANDWIDTH.load(Ordering::SeqCst) as f64 / 1024. / 1024.
    );
    let tmp = crate::common::get_arg("SINGLE_BANDWIDTH")
        .parse::<f64>()
        .unwrap_or(0.);
    if tmp > 0. {
        SINGLE_BANDWIDTH.store((tmp * 1024. * 1024.) as usize, Ordering::SeqCst);
    }
    log::info!(
        "SINGLE_BANDWIDTH: {}Mb/s",
        SINGLE_BANDWIDTH.load(Ordering::SeqCst) as f64 / 1024. / 1024.
    )
}

async fn check_cmd(cmd: &str, limiter: Limiter) -> String {
    use std::fmt::Write;

    let mut res = "".to_owned();
    let mut fds = cmd.trim().split(' ');
    match fds.next() {
        Some("h") => {
            res = format!(
                "{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n",
                "blacklist-add(ba) <ip>",
                "blacklist-remove(br) <ip>",
                "blacklist(b) <ip>",
                "blocklist-add(Ba) <ip>",
                "blocklist-remove(Br) <ip>",
                "blocklist(B) <ip>",
                "downgrade-threshold(dt) [value]",
                "downgrade-start-check(t) [value(second)]",
                "limit-speed(ls) [value(Mb/s)]",
                "total-bandwidth(tb) [value(Mb/s)]",
                "single-bandwidth(sb) [value(Mb/s)]",
                "usage(u)"
            )
        }
        Some("blacklist-add" | "ba") => {
            if let Some(ip) = fds.next() {
                for ip in ip.split('|') {
                    BLACKLIST.write().await.insert(ip.to_owned());
                }
            }
        }
        Some("blacklist-remove" | "br") => {
            if let Some(ip) = fds.next() {
                if ip == "all" {
                    BLACKLIST.write().await.clear();
                } else {
                    for ip in ip.split('|') {
                        BLACKLIST.write().await.remove(ip);
                    }
                }
            }
        }
        Some("blacklist" | "b") => {
            if let Some(ip) = fds.next() {
                res = format!("{}\n", BLACKLIST.read().await.get(ip).is_some());
            } else {
                for ip in BLACKLIST.read().await.clone().into_iter() {
                    let _ = writeln!(res, "{ip}");
                }
            }
        }
        Some("blocklist-add" | "Ba") => {
            if let Some(ip) = fds.next() {
                for ip in ip.split('|') {
                    BLOCKLIST.write().await.insert(ip.to_owned());
                }
            }
        }
        Some("blocklist-remove" | "Br") => {
            if let Some(ip) = fds.next() {
                if ip == "all" {
                    BLOCKLIST.write().await.clear();
                } else {
                    for ip in ip.split('|') {
                        BLOCKLIST.write().await.remove(ip);
                    }
                }
            }
        }
        Some("blocklist" | "B") => {
            if let Some(ip) = fds.next() {
                res = format!("{}\n", BLOCKLIST.read().await.get(ip).is_some());
            } else {
                for ip in BLOCKLIST.read().await.clone().into_iter() {
                    let _ = writeln!(res, "{ip}");
                }
            }
        }
        Some("downgrade-threshold" | "dt") => {
            if let Some(v) = fds.next() {
                if let Ok(v) = v.parse::<f64>() {
                    if v > 0. {
                        DOWNGRADE_THRESHOLD_100.store((v * 100.) as _, Ordering::SeqCst);
                    }
                }
            } else {
                res = format!(
                    "{}\n",
                    DOWNGRADE_THRESHOLD_100.load(Ordering::SeqCst) as f64 / 100.
                );
            }
        }
        Some("downgrade-start-check" | "t") => {
            if let Some(v) = fds.next() {
                if let Ok(v) = v.parse::<usize>() {
                    if v > 0 {
                        DOWNGRADE_START_CHECK.store(v * 1000, Ordering::SeqCst);
                    }
                }
            } else {
                res = format!("{}s\n", DOWNGRADE_START_CHECK.load(Ordering::SeqCst) / 1000);
            }
        }
        Some("limit-speed" | "ls") => {
            if let Some(v) = fds.next() {
                if let Ok(v) = v.parse::<f64>() {
                    if v > 0. {
                        LIMIT_SPEED.store((v * 1024. * 1024.) as _, Ordering::SeqCst);
                    }
                }
            } else {
                res = format!(
                    "{}Mb/s\n",
                    LIMIT_SPEED.load(Ordering::SeqCst) as f64 / 1024. / 1024.
                );
            }
        }
        Some("total-bandwidth" | "tb") => {
            if let Some(v) = fds.next() {
                if let Ok(v) = v.parse::<f64>() {
                    if v > 0. {
                        TOTAL_BANDWIDTH.store((v * 1024. * 1024.) as _, Ordering::SeqCst);
                        limiter.set_speed_limit(TOTAL_BANDWIDTH.load(Ordering::SeqCst) as _);
                    }
                }
            } else {
                res = format!(
                    "{}Mb/s\n",
                    TOTAL_BANDWIDTH.load(Ordering::SeqCst) as f64 / 1024. / 1024.
                );
            }
        }
        Some("single-bandwidth" | "sb") => {
            if let Some(v) = fds.next() {
                if let Ok(v) = v.parse::<f64>() {
                    if v > 0. {
                        SINGLE_BANDWIDTH.store((v * 1024. * 1024.) as _, Ordering::SeqCst);
                    }
                }
            } else {
                res = format!(
                    "{}Mb/s\n",
                    SINGLE_BANDWIDTH.load(Ordering::SeqCst) as f64 / 1024. / 1024.
                );
            }
        }
        Some("usage" | "u") => {
            let mut tmp: Vec<(String, Usage)> = USAGE
                .read()
                .await
                .iter()
                .map(|x| (x.0.clone(), *x.1))
                .collect();
            tmp.sort_by(|a, b| ((b.1).1).partial_cmp(&(a.1).1).unwrap());
            for (ip, (elapsed, total, highest, speed)) in tmp {
                if elapsed == 0 {
                    continue;
                }
                let _ = writeln!(
                    res,
                    "{}: {}s {:.2}MB {}kb/s {}kb/s {}kb/s",
                    ip,
                    elapsed / 1000,
                    total as f64 / 1024. / 1024. / 8.,
                    highest,
                    total / elapsed,
                    speed
                );
            }
        }
        _ => {}
    }
    res
}

async fn io_loop(
    listener: TcpListener,
    listener2: TcpListener,
    listener_console: Option<TcpListener>,
    key: &str,
) {
    let limiter = <Limiter>::new(TOTAL_BANDWIDTH.load(Ordering::SeqCst) as _);
    loop {
        tokio::select! {
            res = listener.accept() => {
                match res {
                    Ok((stream, addr))  => {
                        stream.set_nodelay(true).ok();
                        handle_connection(stream, addr, &limiter, key, false).await;
                    }
                    Err(err) => {
                       log::error!("listener.accept failed: {}", err);
                       break;
                    }
                }
            }
            res = listener2.accept() => {
                match res {
                    Ok((stream, addr))  => {
                        stream.set_nodelay(true).ok();
                        handle_connection(stream, addr, &limiter, key, true).await;
                    }
                    Err(err) => {
                       log::error!("listener2.accept failed: {}", err);
                       break;
                    }
                }
            }
            res = crate::common::accept_or_pending(listener_console.as_ref()) => {
                match res {
                    Ok((stream, addr))  => {
                        stream.set_nodelay(true).ok();
                        handle_connection(stream, addr, &limiter, key, false).await;
                    }
                    Err(err) => {
                       log::error!("console listener.accept failed: {}", err);
                       break;
                    }
                }
            }
        }
    }
}

/// Accepts a relay connection and routes loopback console requests separately.
async fn handle_connection(
    stream: TcpStream,
    addr: SocketAddr,
    limiter: &Limiter,
    key: &str,
    ws: bool,
) {
    let ip = hbb_common::try_into_v4(addr).ip();
    if !ws && ip.is_loopback() {
        let limiter = limiter.clone();
        tokio::spawn(async move {
            let mut stream = stream;
            let mut buffer = [0; 1024];
            if let Ok(Ok(n)) = timeout(1000, stream.read(&mut buffer[..])).await {
                if let Ok(data) = std::str::from_utf8(&buffer[..n]) {
                    let res = check_cmd(data, limiter).await;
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
    let ip = ip.to_string();
    let reported = addr.ip().to_string();
    let listed = |list: &HashSet<String>| list.contains(&ip) || list.contains(&reported);
    if listed(&*BLOCKLIST.read().await) {
        log::info!("{} blocked", ip);
        return;
    }
    let key = key.to_owned();
    let limiter = limiter.clone();
    tokio::spawn(async move {
        allow_err!(make_pair(stream, addr, &key, limiter, ws).await);
    });
}

/// Prepares a TCP or WebSocket relay stream and begins pairing.
async fn make_pair(
    stream: TcpStream,
    mut addr: SocketAddr,
    key: &str,
    limiter: Limiter,
    ws: bool,
) -> ResultType<()> {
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
        // The message bound is set in make_pair_, once the handshake is done.
        let ws_config = tungstenite::protocol::WebSocketConfig::default()
            .read_buffer_size(WS_BUFFER_SIZE)
            .write_buffer_size(WS_BUFFER_SIZE);
        let ws_stream = timeout(
            30_000,
            tokio_tungstenite::accept_hdr_async_with_config(stream, callback, Some(ws_config)),
        )
        .await??;
        make_pair_(ws_stream, addr, key, limiter).await;
    } else {
        make_pair_(FramedStream::from(stream, addr), addr, key, limiter).await;
    }
    Ok(())
}

/// Checks a configured relay key and pairs a request with a waiting connection.
async fn make_pair_(stream: impl StreamTrait, addr: SocketAddr, key: &str, limiter: Limiter) {
    let mut stream = stream;
    stream.set_max_packet_length(MAX_RELAY_REQUEST_LEN);
    if let Ok(Some(Ok(bytes))) = timeout(30_000, stream.recv()).await {
        if let Ok(msg_in) = RendezvousMessage::parse_from_bytes(&bytes) {
            if let Some(rendezvous_message::Union::RequestRelay(rf)) = msg_in.union {
                if !key.is_empty() && rf.licence_key != key {
                    log::warn!("Relay authentication failed from {} - invalid key", addr);
                    return;
                }
                if !rf.uuid.is_empty() {
                    let mut peers = PEERS.lock().await;
                    if let Some((_, mut peer)) = peers.remove(&rf.uuid) {
                        drop(peers);
                        log::info!("Relayrequest {} from {} got paired", rf.uuid, addr);
                        let id = format!("{}:{}", addr.ip(), addr.port());
                        USAGE.write().await.insert(id.clone(), Default::default());
                        if !stream.is_ws() && !peer.is_ws() {
                            peer.set_raw();
                            stream.set_raw();
                            log::info!("Both are raw");
                        } else {
                            // A leg that stays framed now carries session data.
                            peer.set_max_packet_length(usize::MAX);
                            stream.set_max_packet_length(usize::MAX);
                        }
                        if let Err(err) = relay(addr, &mut stream, &mut peer, limiter, id.clone()).await
                        {
                            log::info!("Relay of {} closed: {}", addr, err);
                        } else {
                            log::info!("Relay of {} closed", addr);
                        }
                        USAGE.write().await.remove(&id);
                    } else {
                        log::info!("New relay request {} from {}", rf.uuid, addr);
                        let generation = Arc::new(());
                        peers.insert(rf.uuid.clone(), (generation.clone(), Box::new(stream)));
                        drop(peers);
                        sleep(30.).await;
                        expire_waiter(&mut *PEERS.lock().await, &rf.uuid, &generation);
                    }
                }
            }
        }
    }
}

/// Removes a waiting connection only if it still owns the requested pair ID.
fn expire_waiter(peers: &mut HashMap<String, WaitingPeer>, id: &str, generation: &Arc<()>) {
    if peers.get(id).map(|(current, _)| Arc::ptr_eq(current, generation)).unwrap_or(false) {
        peers.remove(id);
    }
}

/// Forwards traffic in both directions while enforcing relay limits and timeouts.
async fn relay(
    addr: SocketAddr,
    stream: &mut impl StreamTrait,
    peer: &mut Box<dyn StreamTrait>,
    total_limiter: Limiter,
    id: String,
) -> ResultType<()> {
    let ip = addr.ip().to_string();
    // The dual-stack listener reports an IPv4 client as ::ffff:a.b.c.d; lists may hold either form.
    let unmapped = hbb_common::try_into_v4(addr).ip().to_string();
    let listed = |list: &HashSet<String>| list.contains(&ip) || list.contains(&unmapped);
    let mut tm = std::time::Instant::now();
    let mut elapsed = 0;
    let mut total = 0;
    let mut total_s = 0;
    let mut highest_s = 0;
    let mut downgrade: bool = false;
    let mut blacked: bool = false;
    let sb = SINGLE_BANDWIDTH.load(Ordering::SeqCst) as f64;
    let limiter = <Limiter>::new(sb);
    let blacklist_limiter = <Limiter>::new(LIMIT_SPEED.load(Ordering::SeqCst) as _);
    let downgrade_threshold =
        (sb * DOWNGRADE_THRESHOLD_100.load(Ordering::SeqCst) as f64 / 100. / 1000.) as usize; // in bit/ms
    let mut timer = interval(Duration::from_secs(3));
    let mut last_recv_time = std::time::Instant::now();
    loop {
        tokio::select! {
            res = peer.recv() => {
                if let Some(Ok(bytes)) = res {
                    last_recv_time = std::time::Instant::now();
                    let nb = bytes.len() * 8;
                    if blacked || downgrade {
                        blacklist_limiter.consume(nb).await;
                    } else {
                        limiter.consume(nb).await;
                    }
                    total_limiter.consume(nb).await;
                    total += nb;
                    total_s += nb;
                    if !bytes.is_empty() {
                        timeout(30_000, stream.send_raw(bytes.into())).await??;
                    }
                } else {
                    break;
                }
            },
            res = stream.recv() => {
                if let Some(Ok(bytes)) = res {
                    last_recv_time = std::time::Instant::now();
                    let nb = bytes.len() * 8;
                    if blacked || downgrade {
                        blacklist_limiter.consume(nb).await;
                    } else {
                        limiter.consume(nb).await;
                    }
                    total_limiter.consume(nb).await;
                    total += nb;
                    total_s += nb;
                    if !bytes.is_empty() {
                        timeout(30_000, peer.send_raw(bytes.into())).await??;
                    }
                } else {
                    break;
                }
            },
            _ = timer.tick() => {
                if last_recv_time.elapsed().as_secs() > 30 {
                    bail!("Timeout");
                }
            }
        }

        let n = tm.elapsed().as_millis() as usize;
        if n >= 1_000 {
            if listed(&*BLOCKLIST.read().await) {
                log::info!("{} blocked", ip);
                break;
            }
            blacked = listed(&*BLACKLIST.read().await);
            tm = std::time::Instant::now();
            let speed = total_s / n;
            if speed > highest_s {
                highest_s = speed;
            }
            elapsed += n;
            USAGE.write().await.insert(
                id.clone(),
                (elapsed as _, total as _, highest_s as _, speed as _),
            );
            total_s = 0;
            if elapsed > DOWNGRADE_START_CHECK.load(Ordering::SeqCst)
                && !downgrade
                && total > elapsed * downgrade_threshold
            {
                downgrade = true;
                log::info!(
                    "Downgrade {}, exceed downgrade threshold {}bit/ms in {}ms",
                    id,
                    downgrade_threshold,
                    elapsed
                );
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod udp_relay_tests {
    use super::*;
    use hbb_common::udp_relay::{self, UdpRelayFrameKind};

    const UUID: &str = "udp-relay-loopback-test";
    const ATTEMPT: u32 = 7;

    fn offer(key: &str, attempt: u32, udp: bool) -> (Bytes, [u8; 16]) {
        let mut request = RendezvousMessage::new();
        request.set_request_relay(RequestRelay {
            uuid: UUID.to_owned(),
            licence_key: key.to_owned(),
            udp,
            udp_attempt: attempt,
            ..Default::default()
        });
        let channel = udp_relay::channel_id(UUID, attempt, key);
        (
            udp_relay::encode(
                UdpRelayFrameKind::Offer,
                channel,
                attempt,
                0,
                &request.write_to_bytes().expect("serialize relay request"),
            )
            .expect("encode offer"),
            channel,
        )
    }

    #[tokio::test]
    async fn udp_relay_pairs_forwards_and_rejects_replay() {
        let relay = hbb_common::tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind relay");
        let relay_addr = relay.local_addr().expect("relay address");
        let peer_a = hbb_common::tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind peer a");
        let peer_b = hbb_common::tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind peer b");
        let peer_a_addr = peer_a.local_addr().expect("peer a address");
        let peer_b_addr = peer_b.local_addr().expect("peer b address");
        let limiter = Arc::new(<Limiter>::new((1024 * 1024) as f64));
        let task = tokio::spawn(udp_relay_io(relay, String::new(), limiter));

        let (offer, channel) = offer("", ATTEMPT, true);
        peer_a.send_to(&offer, relay_addr).await.expect("peer a offer");
        peer_b.send_to(&offer, relay_addr).await.expect("peer b offer");

        let mut buf = [0u8; 2048];
        for (peer, expected) in [(&peer_a, peer_b_addr), (&peer_b, peer_a_addr)] {
            let (size, _) = timeout(2000, peer.recv_from(&mut buf))
                .await
                .expect("accept timeout")
                .expect("accept datagram");
            let frame = udp_relay::parse(&buf[..size]).expect("accept frame");
            assert_eq!(frame.kind, UdpRelayFrameKind::Accept);
            assert_eq!(frame.channel, channel);
            assert_eq!(AddrMangle::decode(&buf[frame.body_offset..size]), expected);
        }

        let data_a = udp_relay::encode(UdpRelayFrameKind::Data, channel, ATTEMPT, 1, b"from-a")
            .expect("data frame");
        peer_a.send_to(&data_a, relay_addr).await.expect("send data a");
        let (size, _) = timeout(2000, peer_b.recv_from(&mut buf))
            .await
            .expect("data timeout")
            .expect("data datagram");
        let frame = udp_relay::parse(&buf[..size]).expect("data frame");
        assert_eq!(frame.kind, UdpRelayFrameKind::Data);
        assert_eq!(&buf[frame.body_offset..size], b"from-a");

        peer_a.send_to(&data_a, relay_addr).await.expect("replay data a");
        assert!(timeout(200, peer_b.recv_from(&mut buf))
            .await
            .is_err());

        let close = udp_relay::encode(UdpRelayFrameKind::Close, channel, ATTEMPT, 1, &[])
            .expect("close frame");
        peer_b.send_to(&close, relay_addr).await.expect("send close");
        let (size, _) = timeout(2000, peer_a.recv_from(&mut buf))
            .await
            .expect("close timeout")
            .expect("close datagram");
        assert_eq!(
            udp_relay::parse(&buf[..size]).expect("close frame").kind,
            UdpRelayFrameKind::Close
        );
        task.abort();
    }

    #[tokio::test]
    async fn udp_relay_rejects_wrong_key_attempt_and_non_udp_offer() {
        let relay = hbb_common::tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind relay");
        let relay_addr = relay.local_addr().expect("relay address");
        let peer = hbb_common::tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind peer");
        let limiter = Arc::new(<Limiter>::new((1024 * 1024) as f64));
        let task = tokio::spawn(udp_relay_io(relay, "server-key".to_owned(), limiter));
        let mut buf = [0u8; 2048];

        let (bad_key, _) = offer("wrong-key", ATTEMPT, true);
        peer.send_to(&bad_key, relay_addr).await.expect("bad key offer");
        let (not_udp, _) = offer("server-key", ATTEMPT, false);
        peer.send_to(&not_udp, relay_addr).await.expect("non-udp offer");

        let mut request = RendezvousMessage::new();
        request.set_request_relay(RequestRelay {
            uuid: UUID.to_owned(),
            licence_key: "server-key".to_owned(),
            udp: true,
            udp_attempt: ATTEMPT + 1,
            ..Default::default()
        });
        let channel = udp_relay::channel_id(UUID, ATTEMPT + 1, "server-key");
        let wrong_attempt = udp_relay::encode(
            UdpRelayFrameKind::Offer,
            channel,
            ATTEMPT,
            0,
            &request.write_to_bytes().expect("serialize relay request"),
        )
        .expect("wrong attempt offer");
        peer.send_to(&wrong_attempt, relay_addr)
            .await
            .expect("wrong attempt offer send");

        assert!(timeout(250, peer.recv_from(&mut buf))
            .await
            .is_err());
        task.abort();
    }

    #[test]
    fn udp_relay_replay_window_allows_reordering_and_blocks_duplicates() {
        let mut window = super::ReplayWindow::default();
        assert!(window.accept(5));
        assert!(window.accept(3));
        assert!(!window.accept(3));
        assert!(!window.accept(5));
        // 512-packet window accepts deep reordering during high-bitrate keyframe bursts.
        assert!(window.accept(70));
        assert!(window.accept(6));
        assert!(!window.accept(6));
        assert!(window.accept(600));
        assert!(!window.accept(88)); // 600 - 88 = 512 -> outside window
        assert!(window.accept(89));  // 600 - 89 = 511 -> inside window
        assert!(!window.accept(89));
    }

    #[tokio::test]
    async fn udp_relay_pairs_across_separate_sockets() {
        let relay_a = Arc::new(
            hbb_common::tokio::net::UdpSocket::bind("127.0.0.1:0")
                .await
                .expect("bind relay a"),
        );
        let relay_b = Arc::new(
            hbb_common::tokio::net::UdpSocket::bind("127.0.0.1:0")
                .await
                .expect("bind relay b"),
        );
        let addr_a = relay_a.local_addr().expect("relay a addr");
        let addr_b = relay_b.local_addr().expect("relay b addr");
        let peer_a = hbb_common::tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind peer a");
        let peer_b = hbb_common::tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind peer b");
        let pairs: super::UdpRelayPairs = Default::default();
        let limiter = Arc::new(<Limiter>::new((1024 * 1024) as f64));
        let task_a = tokio::spawn(super::udp_relay_io_shared(
            relay_a,
            pairs.clone(),
            String::new(),
            limiter.clone(),
        ));
        let task_b = tokio::spawn(super::udp_relay_io_shared(
            relay_b,
            pairs,
            String::new(),
            limiter,
        ));

        let (pkt, channel) = offer("client-key", ATTEMPT, true);
        peer_a.send_to(&pkt, addr_a).await.expect("peer a offer");
        peer_b.send_to(&pkt, addr_b).await.expect("peer b offer");

        let mut buf = [0u8; 2048];
        for peer in [&peer_a, &peer_b] {
            let (size, _) = timeout(2000, peer.recv_from(&mut buf))
                .await
                .expect("accept timeout")
                .expect("accept datagram");
            assert_eq!(
                udp_relay::parse(&buf[..size]).expect("accept").kind,
                UdpRelayFrameKind::Accept
            );
        }

        let data = udp_relay::encode(UdpRelayFrameKind::Data, channel, ATTEMPT, 1, b"cross")
            .expect("data frame");
        peer_a.send_to(&data, addr_a).await.expect("send data");
        let (size, _) = timeout(2000, peer_b.recv_from(&mut buf))
            .await
            .expect("data timeout")
            .expect("data datagram");
        let frame = udp_relay::parse(&buf[..size]).expect("data frame");
        assert_eq!(&buf[frame.body_offset..size], b"cross");
        task_a.abort();
        task_b.abort();
    }

    #[tokio::test]
    async fn udp_relay_answers_stun_binding_requests() {
        let relay = hbb_common::tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind relay");
        let relay_addr = relay.local_addr().expect("relay addr");
        let limiter = Arc::new(Limiter::new(100.0));
        let task = tokio::spawn(udp_relay_io(relay, String::new(), limiter));

        let peer = hbb_common::tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind peer");
        let peer_addr = peer.local_addr().expect("peer addr");
        let txid = [0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc];
        let mut req = Vec::with_capacity(20);
        req.extend_from_slice(&0x0001u16.to_be_bytes());
        req.extend_from_slice(&0u16.to_be_bytes());
        req.extend_from_slice(&[0x21, 0x12, 0xA4, 0x42]);
        req.extend_from_slice(&txid);

        peer.send_to(&req, relay_addr).await.expect("send stun");
        let mut buf = [0u8; 256];
        let (size, _) = timeout(2000, peer.recv_from(&mut buf))
            .await
            .expect("stun timeout")
            .expect("stun reply");
        assert_eq!(size, 32);
        assert_eq!(&buf[0..2], &[0x01, 0x01]);
        assert_eq!(&buf[8..20], &txid);
        let mapped_port = u16::from_be_bytes([buf[26], buf[27]]) ^ 0x2112;
        assert_eq!(mapped_port, peer_addr.port());
        task.abort();
    }
}

#[cfg(test)]
mod udp_relay_flag_tests {
    use super::{parse_udp_relay_flag, udp_relay_enabled};

    #[test]
    fn udp_relay_flag_is_opt_in() {
        for disabled in ["", "0", "false", "no", "off", "auto"] {
            assert!(!parse_udp_relay_flag(disabled), "{disabled} must not enable UDP relay");
        }
        for enabled in ["1", "true", "TRUE", " yes ", "On"] {
            assert!(parse_udp_relay_flag(enabled), "{enabled} must enable UDP relay");
        }
    }

    #[test]
    fn udp_relay_is_disabled_without_an_explicit_flag() {
        let previous = std::env::var_os("UDP_RELAY");
        std::env::remove_var("UDP_RELAY");
        assert!(!udp_relay_enabled());
        std::env::set_var("UDP_RELAY", "1");
        assert!(udp_relay_enabled());
        match previous {
            Some(value) => std::env::set_var("UDP_RELAY", value),
            None => std::env::remove_var("UDP_RELAY"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestStream {
        data: Option<BytesMut>,
        blocked: bool,
    }

    #[async_trait]
    impl StreamTrait for TestStream {
        /// Provides the test stream receive behavior.
        async fn recv(&mut self) -> Option<Result<BytesMut, Error>> {
            match self.data.take() {
                Some(data) => Some(Ok(data)),
                None => std::future::pending().await,
            }
        }
        /// Simulates a relay write for the test stream.
        async fn send_raw(&mut self, _: Bytes) -> ResultType<()> {
            if self.blocked { std::future::pending().await } else { Ok(()) }
        }
        /// Uses non-WebSocket framing for the test stream.
        fn is_ws(&self) -> bool { false }
        /// Leaves the test stream unchanged when raw mode is requested.
        fn set_raw(&mut self) {}
        fn set_max_packet_length(&mut self, _: usize) {}
    }

    /// Checks that a blocked relay write ends with a timeout in the selected direction.
    async fn check_blocked_send(from_peer: bool) {
        let mut stream = TestStream {
            data: if from_peer { None } else { Some(BytesMut::from(&b"x"[..])) },
            blocked: from_peer,
        };
        let mut peer: Box<dyn StreamTrait> = Box::new(TestStream {
            data: if from_peer { Some(BytesMut::from(&b"x"[..])) } else { None },
            blocked: !from_peer,
        });
        let result = timeout(35_000, relay(
            "127.0.0.1:1".parse().unwrap(), &mut stream, &mut peer,
            Limiter::new(1_000_000.), "blocked-send-test".to_owned(),
        )).await.expect("a blocked relay write must finish within its deadline");
        let error = result.expect_err("the blocked write must fail");
        assert!(error.downcast_ref::<tokio::time::error::Elapsed>().is_some());
    }

    /// Checks that stalled writes time out in either relay direction.
    #[tokio::test]
    async fn blocked_writes_in_both_directions_time_out() {
        tokio::join!(check_blocked_send(false), check_blocked_send(true));
    }

    #[tokio::test]
    async fn only_a_blocklisted_ipv4_client_on_the_dual_stack_listener_is_cut_off() {
        // The plain form is what `ba` is usually given; the mapped one is what `usage` shows.
        // A client not listed must outlive the first list check, which runs at 3 s.
        for (entry, client, cut_off) in [
            ("192.0.2.55", "[::ffff:192.0.2.55]:1", true),
            ("::ffff:192.0.2.55", "[::ffff:192.0.2.55]:1", true),
            ("192.0.2.55", "[::ffff:192.0.2.56]:1", false),
        ] {
            BLOCKLIST.write().await.insert(entry.to_owned());
            let mut stream = TestStream {
                data: None,
                blocked: false,
            };
            let mut peer: Box<dyn StreamTrait> = Box::new(TestStream {
                data: None,
                blocked: false,
            });
            let result = timeout(
                if cut_off { 10_000 } else { 4_000 },
                relay(
                    client.parse().unwrap(),
                    &mut stream,
                    &mut peer,
                    Limiter::new(1_000_000.),
                    "blocklist-test".to_owned(),
                ),
            )
            .await;
            BLOCKLIST.write().await.remove(entry);
            assert!(
                matches!((cut_off, &result), (true, Ok(Ok(()))) | (false, Err(_))),
                "client {client}, blocklist entry {entry}: {result:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_client_blocklisted_in_either_form_is_refused_at_accept() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        for (entry, refused) in [
            ("192.0.2.57", true),
            ("::ffff:192.0.2.57", true),
            ("192.0.2.58", false),
        ] {
            BLOCKLIST.write().await.insert(entry.to_owned());
            let mut client = TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (stream, _) = listener.accept().await.unwrap();
            let addr = "[::ffff:192.0.2.57]:1".parse().unwrap();
            handle_connection(stream, addr, &Limiter::new(1_000_000.), "", false).await;
            BLOCKLIST.write().await.remove(entry);
            let read = timeout(1_000, client.read(&mut [0; 1])).await;
            assert!(
                matches!((refused, &read), (true, Ok(Ok(0))) | (false, Err(_))),
                "blocklist entry {entry}: {read:?}"
            );
        }
    }
}

/// Returns the configured relay key or resolves a signing key to its public value.
fn get_server_sk(key: &str) -> ResultType<String> {
    let mut key = key.to_owned();
    if let Ok(sk) = base64::decode(&key) {
        if sk.len() == sign::SECRETKEYBYTES {
            log::info!("The key is a crypto private key");
            key = base64::encode(&sk[(sign::SECRETKEYBYTES / 2)..]);
        }
    }

    if key == "-" || key == "_" {
        let (pk, _) = crate::common::gen_sk(300)?;
        key = pk;
    }

    if !key.is_empty() {
        log::info!("Key: {}", key);
    }

    Ok(key)
}

#[async_trait]
trait StreamTrait: Send + Sync + 'static {
    async fn recv(&mut self) -> Option<Result<BytesMut, Error>>;
    async fn send_raw(&mut self, bytes: Bytes) -> ResultType<()>;
    fn is_ws(&self) -> bool;
    fn set_raw(&mut self);
    fn set_max_packet_length(&mut self, n: usize);
}

#[async_trait]
impl StreamTrait for FramedStream {
    async fn recv(&mut self) -> Option<Result<BytesMut, Error>> {
        self.next().await
    }

    async fn send_raw(&mut self, bytes: Bytes) -> ResultType<()> {
        self.send_bytes(bytes).await
    }

    fn is_ws(&self) -> bool {
        false
    }

    fn set_raw(&mut self) {
        self.set_raw();
    }

    fn set_max_packet_length(&mut self, n: usize) {
        self.codec_mut().set_max_packet_length(n);
    }
}

#[async_trait]
impl StreamTrait for tokio_tungstenite::WebSocketStream<TcpStream> {
    async fn recv(&mut self) -> Option<Result<BytesMut, Error>> {
        if let Some(msg) = self.next().await {
            match msg {
                Ok(msg) => {
                    match msg {
                        tungstenite::Message::Binary(bytes) => {
                            Some(Ok(bytes[..].into())) // to-do: poor performance
                        }
                        _ => Some(Ok(BytesMut::new())),
                    }
                }
                Err(err) => Some(Err(Error::new(std::io::ErrorKind::Other, err.to_string()))),
            }
        } else {
            None
        }
    }

    async fn send_raw(&mut self, bytes: Bytes) -> ResultType<()> {
        Ok(self.send(tungstenite::Message::Binary(bytes)).await?)
    }

    fn is_ws(&self) -> bool {
        true
    }

    fn set_raw(&mut self) {}

    fn set_max_packet_length(&mut self, n: usize) {
        self.set_config(|c| {
            c.max_message_size = Some(n.min(WS_DEFAULT_MAX_MESSAGE_SIZE));
            c.max_frame_size = Some(n.min(WS_DEFAULT_MAX_FRAME_SIZE));
        });
    }
}

#[cfg(test)]
mod message_size_tests {
    use super::*;
    use hbb_common::{bytes_codec::BytesCodec, tokio_util::codec::Encoder};

    async fn serve_one(ws: bool) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (stream, addr) = listener.accept().await.unwrap();
            allow_err!(make_pair(stream, addr, "", <Limiter>::new(f64::INFINITY), ws).await);
        });
        addr
    }

    fn relay_request(uuid: &str) -> Vec<u8> {
        let mut msg = RendezvousMessage::new();
        msg.set_request_relay(RequestRelay {
            uuid: uuid.to_owned(),
            ..Default::default()
        });
        msg.write_to_bytes().unwrap()
    }

    #[hbb_common::tokio::test]
    async fn relay_request_over_the_bound_is_refused_on_its_header() {
        let addr = serve_one(false).await;
        let mut client = TcpStream::connect(addr).await.unwrap();
        let payload_len = MAX_RELAY_REQUEST_LEN + 1;
        let mut frame = BytesMut::new();
        BytesCodec::new()
            .encode(Bytes::from(vec![0u8; payload_len]), &mut frame)
            .unwrap();
        client.write_all(&frame[..frame.len() - payload_len]).await.unwrap();
        let mut byte = [0u8; 1];
        let read = timeout(5_000, client.read(&mut byte))
            .await
            .expect("hbbr waited for the payload of an oversized relay request");
        assert_eq!(read.unwrap(), 0);
    }

    async fn ws_client(addr: SocketAddr) -> tokio_tungstenite::WebSocketStream<TcpStream> {
        let stream = TcpStream::connect(addr).await.unwrap();
        tokio_tungstenite::client_async(format!("ws://{addr}"), stream)
            .await
            .unwrap()
            .0
    }

    #[hbb_common::tokio::test]
    async fn ws_relay_request_over_the_bound_is_refused_on_its_header() {
        let addr = serve_one(true).await;
        let mut ws = ws_client(addr).await;
        let client = ws.get_mut();
        let mut header = vec![0x82, 0xff];
        header.extend_from_slice(&(MAX_RELAY_REQUEST_LEN as u64 + 1).to_be_bytes());
        header.extend_from_slice(&[1, 2, 3, 4]);
        client.write_all(&header).await.unwrap();
        let mut buf = [0u8; 256];
        let closed = timeout(5_000, async {
            while client.read(&mut buf).await.unwrap_or(0) > 0 {}
        })
        .await;
        assert!(closed.is_ok(), "hbbr waited for the payload of an oversized relay request");
    }

    #[hbb_common::tokio::test]
    async fn paired_legs_carry_frames_past_the_relay_request_bound() {
        let uuid = "paired-legs";
        let ws_addr = serve_one(true).await;
        let tcp_addr = serve_one(false).await;
        let mut ws = ws_client(ws_addr).await;
        ws.send(tungstenite::Message::Binary(relay_request(uuid).into()))
            .await
            .unwrap();
        // Park the websocket leg first, so the tcp leg is the one that pairs.
        timeout(5_000, async {
            while !PEERS.lock().await.contains_key(uuid) {
                sleep(0.01).await;
            }
        })
        .await
        .expect("websocket leg never parked");
        let mut tcp = FramedStream::from(TcpStream::connect(tcp_addr).await.unwrap(), tcp_addr);
        tcp.send_bytes(relay_request(uuid).into()).await.unwrap();
        let big = vec![7u8; MAX_RELAY_REQUEST_LEN * 2];
        tcp.send_bytes(big.clone().into()).await.unwrap();
        let got = timeout(5_000, ws.next())
            .await
            .expect("relay did not forward the tcp frame")
            .expect("relay closed the websocket leg")
            .unwrap();
        assert_eq!(got.into_data(), big);
        ws.send(tungstenite::Message::Binary(big.clone().into()))
            .await
            .unwrap();
        let got = tcp
            .next_timeout(5_000)
            .await
            .expect("relay did not forward the websocket message")
            .unwrap();
        assert_eq!(&got[..], &big[..]);
    }
}

#[cfg(test)]
mod waiter_tests {
    use super::*;

    struct TestStream;

    #[async_trait]
    impl StreamTrait for TestStream {
        /// Provides the test stream receive behavior.
        async fn recv(&mut self) -> Option<Result<BytesMut, Error>> { None }
        /// Simulates a relay write for the test stream.
        async fn send_raw(&mut self, _: Bytes) -> ResultType<()> { Ok(()) }
        /// Uses non-WebSocket framing for the test stream.
        fn is_ws(&self) -> bool { false }
        /// Leaves the test stream unchanged when raw mode is requested.
        fn set_raw(&mut self) {}
        fn set_max_packet_length(&mut self, _: usize) {}
    }

    /// Checks that an old timeout cannot remove a replacement waiter.
    #[test]
    fn old_waiter_cannot_expire_a_reused_pair_id() {
        let old = Arc::new(());
        let current = Arc::new(());
        let mut peers: HashMap<String, WaitingPeer> = HashMap::new();
        peers.insert("pair".to_owned(), (current.clone(), Box::new(TestStream)));
        expire_waiter(&mut peers, "pair", &old);
        assert!(peers.contains_key("pair"));
        expire_waiter(&mut peers, "pair", &current);
        assert!(!peers.contains_key("pair"));
    }
}
