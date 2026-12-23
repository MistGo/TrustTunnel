extern "C" {
    fn set_icmp_filter(fd: libc::c_int) -> libc::c_int;
    fn set_icmpv6_filter(fd: libc::c_int) -> libc::c_int;
}

use crate::forwarder::IcmpMultiplexer;
use crate::settings::Settings;
use crate::{datagram_pipe, downstream, forwarder, icmp_utils, log_utils, net_utils, utils};
use async_trait::async_trait;
use bytes::Bytes;
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, HashMap, LinkedList};
use std::io;
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr};
use std::ops::Bound;
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::{Arc, Mutex};
use tokio::io::unix::AsyncFd;
use tokio::sync::{mpsc, RwLock};
use tokio::time::Instant;

pub(crate) struct IcmpForwarder {
    shared: Arc<ForwarderShared>,
    /// Waiting for notification from [`ForwarderShared::deadline_waker_tx`]
    deadline_waker_rx: Arc<tokio::sync::Notify>,
}

#[derive(Clone)]
struct ReplyWaiter {
    original_peer: IpAddr,
    waker_tx: mpsc::Sender<(IpAddr, icmp_utils::Message)>,
}

type EchoKey = (icmp_utils::Echo, IpAddr);

#[derive(Default)]
struct Listeners {
    /// Keyed by echo parameters and the target peer so identical pings from
    /// different clients or to different hosts do not overwrite each other.
    reply_waiters: HashMap<EchoKey, Vec<ReplyWaiter>>,
    deadlines: BTreeMap<Instant, LinkedList<EchoKey>>,
}

#[derive(Default)]
struct Sockets {
    v4: Option<RawPacketStream>,
    v6: Option<RawPacketStream>,
}

struct ForwarderShared {
    core_settings: Arc<Settings>,
    sockets: RwLock<Sockets>,
    listeners: Mutex<Listeners>,
    /// Wakes [`IcmpForwarder::deadline_waker_rx`]
    deadline_waker_tx: Arc<tokio::sync::Notify>,
}

struct PipeShared {
    forwarder_shared: Arc<ForwarderShared>,
}

struct IcmpSource {
    rx: mpsc::Receiver<(IpAddr, icmp_utils::Message)>,
    id: log_utils::IdChain<u64>,
}

struct IcmpSink {
    shared: Arc<PipeShared>,
    tx: mpsc::Sender<(IpAddr, icmp_utils::Message)>,
}

impl IcmpForwarder {
    pub fn new(core_settings: Arc<Settings>) -> Self {
        let deadline_waker = Arc::new(tokio::sync::Notify::new());
        Self {
            shared: Arc::new(ForwarderShared {
                core_settings,
                sockets: Default::default(),
                listeners: Default::default(),
                deadline_waker_tx: deadline_waker.clone(),
            }),
            deadline_waker_rx: deadline_waker,
        }
    }

    pub fn make_multiplexer(&self, id: log_utils::IdChain<u64>) -> io::Result<IcmpMultiplexer> {
        let (tx, rx) = mpsc::channel(
            self.shared
                .core_settings
                .icmp
                .as_ref()
                .unwrap()
                .recv_message_queue_capacity,
        );
        let shared = Arc::new(PipeShared {
            forwarder_shared: self.shared.clone(),
        });
        Ok((
            Box::new(IcmpSource { rx, id }),
            Box::new(IcmpSink { shared, tx }),
        ))
    }

    pub async fn listen(&self) -> io::Result<()> {
        self.init_sockets().await?;

        loop {
            let maintenance = self.maintain_listeners();
            tokio::pin!(maintenance);

            let wait_v4 = self.listen_v4();
            tokio::pin!(wait_v4);

            let wait_v6 = self.listen_v6();
            tokio::pin!(wait_v6);

            let (peer, reply) = tokio::select! {
                r = maintenance => match r {
                    Ok(_) => unreachable!(),
                    Err(e) => return Err(e),
                },
                r = wait_v4 => r?,
                r = wait_v6 => r?,
            };

            trace!("Received message: peer={} message={:?}", peer, &reply);
            let request = match reply.responded_echo_request() {
                None => {
                    debug!(
                        "Failed to extract echo request, dropping message: peer={}, message={:?}",
                        peer, reply
                    );
                    continue;
                }
                Some(x) => x,
            };

            let key = (request.clone(), peer);
            let waiter = {
                let mut listeners = self.shared.listeners.lock().unwrap();
                let waiter = listeners
                    .reply_waiters
                    .get_mut(&key)
                    .and_then(|waiters| waiters.pop());
                if listeners.reply_waiters.get(&key).is_some_and(Vec::is_empty) {
                    listeners.reply_waiters.remove(&key);
                }
                waiter
            };
            let Some(waiter) = waiter else {
                debug!("Reply waiter not found: peer={}, reply={:?}", peer, reply);
                continue;
            };
            match waiter.waker_tx.try_send((peer, reply)) {
                Ok(_) => (),
                Err(mpsc::error::TrySendError::Closed((peer, message))) => {
                    debug!(
                        "Listener closed: peer={} request={:?} reply={:?}",
                        peer, request, message
                    );
                }
                Err(mpsc::error::TrySendError::Full((peer, message))) => {
                    debug!(
                        "Dropping message due to queue overflow: peer={} request={:?} reply={:?}",
                        peer, request, message
                    );
                }
            }
        }
    }

    async fn init_sockets(&self) -> io::Result<()> {
        let mut sockets = self.shared.sockets.write().await;
        sockets.v4 = Some(RawPacketStream::new(
            libc::IPPROTO_ICMP,
            &self
                .shared
                .core_settings
                .icmp
                .as_ref()
                .unwrap()
                .interface_name,
        )?);

        sockets.v6 = if self.shared.core_settings.ipv6_available {
            Some(RawPacketStream::new(
                libc::IPPROTO_ICMPV6,
                &self
                    .shared
                    .core_settings
                    .icmp
                    .as_ref()
                    .unwrap()
                    .interface_name,
            )?)
        } else {
            None
        };

        Ok(())
    }

    async fn maintain_listeners(&self) -> io::Result<()> {
        loop {
            let closest_deadline = self
                .shared
                .listeners
                .lock()
                .unwrap()
                .deadlines
                .keys()
                .next()
                .cloned();
            match closest_deadline {
                None => self.deadline_waker_rx.notified().await,
                Some(x) => tokio::time::sleep_until(x).await,
            }

            let mut listeners = self.shared.listeners.lock().unwrap();
            let now = Instant::now();
            let expired: Vec<_> = listeners
                .deadlines
                .range((Bound::Unbounded, Bound::Included(now)))
                .map(|(k, _)| *k)
                .collect();
            for deadline in expired {
                if let Some(requests) = listeners.deadlines.remove(&deadline) {
                    for key in requests {
                        let waiter = match listeners.reply_waiters.get_mut(&key) {
                            None => continue,
                            Some(waiters) => {
                                let waiter = waiters.pop();
                                if waiters.is_empty() {
                                    listeners.reply_waiters.remove(&key);
                                }
                                waiter
                            }
                        };
                        if let Some(waiter) = waiter {
                            debug!(
                                "Request expired: peer={} request={:?}",
                                waiter.original_peer, key.0
                            );
                        }
                    }
                }
            }
        }
    }

    async fn listen_v4(&self) -> io::Result<(IpAddr, icmp_utils::Message)> {
        loop {
            let (peer, packet) =
                Self::listen_socket(self.shared.sockets.read().await.v4.as_ref().unwrap()).await?;

            match icmp_utils::v4::Message::deserialize(packet.clone()) {
                Ok(x) => break Ok((peer, icmp_utils::Message::from(x))),
                Err(e) => {
                    debug!(
                        "Dropping malformed ICMPv4 message: {:?}, {}",
                        e,
                        utils::hex_dump(&packet)
                    );
                    continue;
                }
            }
        }
    }

    async fn listen_v6(&self) -> io::Result<(IpAddr, icmp_utils::Message)> {
        if let Some(socket) = self.shared.sockets.read().await.v6.as_ref() {
            loop {
                let (peer, packet) = Self::listen_socket(socket).await?;
                match icmp_utils::v6::Message::deserialize(packet) {
                    Ok(x) => break Ok((peer, icmp_utils::Message::from(x))),
                    Err(e) => {
                        debug!("Dropping malformed ICMPv6 message: {:?}", e);
                        continue;
                    }
                }
            }
        } else {
            futures::future::pending().await
        }
    }

    async fn listen_socket(sock: &RawPacketStream) -> io::Result<(IpAddr, Bytes)> {
        loop {
            let mut guard = sock.inner.readable().await?;
            let (peer, packet) = match guard.try_io(|x| net_utils::recv_from(x.as_raw_fd(), None)) {
                Ok(x) => x?,
                Err(_would_block) => continue,
            };
            trace!(
                "Received ICMP: peer={} bytes={:?}",
                peer,
                utils::hex_dump(&packet)
            );

            if peer.is_ipv4() {
                match net_utils::skip_ipv4_header(packet) {
                    None => debug!("Dropping ICMPv4 packet with invalid IP header"),
                    Some((proto, payload)) if proto == libc::IPPROTO_ICMP => {
                        return Ok((peer, payload))
                    }
                    Some((proto, payload)) => debug!(
                        "Dropping non-ICMP packet: proto={}, payload={}",
                        proto,
                        utils::hex_dump(&payload)
                    ),
                }
            } else {
                return Ok((peer, packet));
            }
        }
    }
}

#[async_trait]
impl datagram_pipe::Source for IcmpSource {
    type Output = forwarder::IcmpDatagram;

    fn id(&self) -> log_utils::IdChain<u64> {
        self.id.clone()
    }

    async fn read(&mut self) -> io::Result<forwarder::IcmpDatagram> {
        let (peer, message) = self
            .rx
            .recv()
            .await
            .ok_or_else(|| io::Error::from(ErrorKind::UnexpectedEof))?;

        Ok(forwarder::IcmpDatagram {
            meta: forwarder::IcmpDatagramMeta { peer },
            message,
        })
    }
}

#[async_trait]
impl datagram_pipe::Sink for IcmpSink {
    type Input = downstream::IcmpDatagram;

    async fn write(
        &mut self,
        datagram: downstream::IcmpDatagram,
    ) -> io::Result<datagram_pipe::SendStatus> {
        let peer_ip = datagram.meta.peer;
        if !self
            .shared
            .forwarder_shared
            .core_settings
            .allow_private_network_connections
            && !net_utils::is_global_ip(&peer_ip)
        {
            debug!("Dropping ICMP to non-routable destination: {}", peer_ip);
            return Ok(datagram_pipe::SendStatus::Dropped);
        }

        let echo = match datagram.message.to_echo() {
            None => {
                debug!("Only echo request messages can be sent to peer");
                return Ok(datagram_pipe::SendStatus::Dropped);
            }
            Some(x) => x,
        };

        let forwarder_shared = self.shared.forwarder_shared.clone();
        let sockets = forwarder_shared.sockets.read().await;
        let socket = {
            let socket = if datagram.meta.peer.is_ipv4() {
                sockets.v4.as_ref()
            } else {
                sockets.v6.as_ref()
            };

            match socket {
                None => return Ok(datagram_pipe::SendStatus::Dropped),
                Some(x) => x,
            }
        };

        let deadline = Instant::now()
            + forwarder_shared
                .core_settings
                .icmp
                .as_ref()
                .unwrap()
                .request_timeout;
        let key: EchoKey = (echo.clone(), datagram.meta.peer);
        {
            // Register the waiter before sending so a reply arriving on a fast
            // path cannot be dropped as "waiter not found".
            let mut listeners = forwarder_shared.listeners.lock().unwrap();
            listeners
                .reply_waiters
                .entry(key.clone())
                .or_default()
                .push(ReplyWaiter {
                    original_peer: datagram.meta.peer,
                    waker_tx: self.tx.clone(),
                });

            match listeners.deadlines.entry(deadline) {
                Entry::Vacant(e) => {
                    e.insert(LinkedList::from([key]));
                    if listeners.deadlines.len() == 1 {
                        forwarder_shared.deadline_waker_tx.notify_one();
                    }
                }
                Entry::Occupied(mut e) => {
                    e.get_mut().push_back(key);
                }
            }
        }

        let serialized = datagram.message.serialize();
        socket
            .send_to(datagram.meta.peer, datagram.ttl, &serialized)
            .await?;

        Ok(datagram_pipe::SendStatus::Sent)
    }
}

struct RawPacketStream {
    inner: AsyncFd<OwnedFd>,
    /// Serializes `set_socket_ttl` + `sendto` so concurrent requests with
    /// different TTL values cannot overwrite each other's TTL.
    send_lock: Mutex<()>,
}

impl RawPacketStream {
    pub fn new(protocol: libc::c_int, if_name: &str) -> io::Result<Self> {
        let family = match protocol {
            libc::IPPROTO_ICMP => libc::AF_INET,
            libc::IPPROTO_ICMPV6 => libc::AF_INET6,
            _ => unreachable!(),
        };

        let fd = unsafe {
            #[cfg(any(target_os = "linux", target_os = "freebsd"))]
            let fd = libc::socket(family, libc::SOCK_RAW, protocol);
            #[cfg(target_os = "macos")]
            let fd = libc::socket(family, libc::SOCK_DGRAM, protocol);
            fd
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // OwnedFd closes the descriptor on every error path and lets AsyncFd
        // deregister it before close on drop.
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        let raw_fd = owned.as_raw_fd();

        let flags = unsafe { libc::fcntl(raw_fd, libc::F_GETFL) };
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        if unsafe { libc::fcntl(raw_fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            return Err(io::Error::last_os_error());
        }

        net_utils::bind_to_interface(raw_fd, family, if_name)?;

        if family == libc::AF_INET && 0 != unsafe { set_icmp_filter(raw_fd) } {
            return Err(io::Error::last_os_error());
        }
        if family == libc::AF_INET6 && 0 != unsafe { set_icmpv6_filter(raw_fd) } {
            return Err(io::Error::last_os_error());
        }

        let socket = AsyncFd::new(owned)?;
        Ok(Self {
            inner: socket,
            send_lock: Mutex::new(()),
        })
    }

    pub async fn send_to(&self, dst: IpAddr, ttl: u8, packet: &Bytes) -> io::Result<()> {
        let (sockaddr, sockaddr_len) = net_utils::socket_addr_to_libc(&SocketAddr::from((dst, 0)));
        loop {
            let mut guard = self.inner.writable().await?;
            // This lock is only held across synchronous syscalls, never across
            // an await point.
            let _send_guard = self.send_lock.lock().unwrap();
            let result = guard.try_io(|inner| {
                let fd = inner.as_raw_fd();
                net_utils::set_socket_ttl(fd, dst.is_ipv4(), ttl)?;
                let r = unsafe {
                    libc::sendto(
                        fd,
                        packet.as_ptr() as *const libc::c_void,
                        packet.len(),
                        0,
                        &sockaddr as *const _ as *const libc::sockaddr,
                        sockaddr_len,
                    )
                };
                if r < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(())
                }
            });
            match result {
                Ok(Ok(())) => return Ok(()),
                Ok(Err(e))
                    if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) =>
                {
                    continue
                }
                Ok(Err(e)) => return Err(e),
                Err(_would_block) => continue,
            }
        }
    }
}
