//! Nonblocking UDP socket operations and the portable batch fallback.

use std::{
    io,
    net::{SocketAddr, UdpSocket as StdUdpSocket},
    sync::Arc,
    task::{Context, Poll},
};

use socket2::SockRef;

use crate::{BatchRecv, BatchSend, EcnCapabilities, RecvMeta, Result, Transmit, UdpError, cmsg};

/// A nonblocking datagram path owned by an external dispatcher, such as ICE.
/// Implementations must enforce their own source and destination policy on
/// every packet, including probes. Never forward STUN traffic to QUIC.
pub trait PacketIo: std::fmt::Debug + Send + Sync + 'static {
    /// Stable bound address with a nonzero UDP port.
    fn local_addr(&self) -> SocketAddr;
    /// Take one complete datagram or return None if the queue is empty.
    /// Report terminal dispatcher failure as an error.
    fn try_recv(&self) -> io::Result<Option<(Vec<u8>, SocketAddr)>>;
    /// Send one complete datagram. Return WouldBlock for transient congestion.
    fn try_send(&self, destination: SocketAddr, bytes: &[u8]) -> io::Result<()>;
    /// Register the runtime waker and return Ready while data or a terminal
    /// error is available. This must be cancellation safe and level triggered.
    fn poll_readable(&self, cx: &mut Context<'_>) -> Poll<()>;
}

#[derive(Debug)]
enum Backend {
    Native(StdUdpSocket),
    External(Arc<dyn PacketIo>),
}

#[derive(Debug)]
pub struct UdpSocket {
    inner: Backend,
    local_addr: SocketAddr,
    capabilities: cmsg::Capabilities,
}

impl UdpSocket {
    pub fn bind(addr: SocketAddr) -> Result<Self> {
        Self::from_std(StdUdpSocket::bind(addr)?)
    }

    /// Adopts a bound, unconnected UDP socket and sets it to nonblocking mode.
    /// On Windows, ICMP reset notifications for previous datagrams are
    /// disabled on the socket, including its duplicates.
    /// Relinquish all other readers before transferring ownership.
    pub fn from_std(inner: StdUdpSocket) -> Result<Self> {
        let local_addr = inner.local_addr()?;
        if local_addr.port() == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "socket must be bound",
            )
            .into());
        }
        match inner.peer_addr() {
            Ok(_) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "socket must be unconnected",
                )
                .into());
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotConnected => {}
            Err(error) => return Err(error.into()),
        }
        inner.set_nonblocking(true)?;
        #[cfg(windows)]
        cmsg::disable_udp_resets(&inner)?;
        let capabilities = cmsg::configure(&inner);
        Ok(Self {
            inner: Backend::Native(inner),
            local_addr,
            capabilities,
        })
    }

    /// Use a dispatcher instead of a native socket. Kernel-specific options
    /// are unavailable and return Unsupported.
    pub fn from_io(io: Arc<dyn PacketIo>) -> Result<Self> {
        let local_addr = io.local_addr();
        if local_addr.port() == 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "unbound packet path").into());
        }
        Ok(Self {
            inner: Backend::External(io),
            local_addr,
            capabilities: cmsg::Capabilities::PORTABLE,
        })
    }

    fn native(&self) -> io::Result<&StdUdpSocket> {
        match &self.inner {
            Backend::Native(socket) => Ok(socket),
            Backend::External(_) => Err(io::ErrorKind::Unsupported.into()),
        }
    }

    /// Returns the external dispatcher, if configured.
    pub fn packet_io(&self) -> Option<&dyn PacketIo> {
        match &self.inner {
            Backend::External(io) => Some(io.as_ref()),
            Backend::Native(_) => None,
        }
    }

    fn external_recv(
        &self,
        io: &dyn PacketIo,
        capacity: usize,
    ) -> Result<Option<(Vec<u8>, RecvMeta)>> {
        let Some((bytes, remote)) = io.try_recv()? else {
            return Ok(None);
        };
        let len = bytes.len();
        if len > capacity {
            // Discard oversized input without delivering a truncated QUIC packet.
            return Ok(None);
        }
        Ok(Some((
            bytes,
            RecvMeta {
                local: Some(self.local_addr),
                remote,
                len,
                interface: None,
                ecn: None,
                segment_size: None,
            },
        )))
    }

    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.local_addr)
    }

    /// Returns a cloned standard UDP socket for runtime integrations that
    /// need native readiness registration without changing the fallback API.
    pub fn try_clone_std(&self) -> Result<StdUdpSocket> {
        Ok(self.native()?.try_clone()?)
    }

    /// Checks kernel receive readiness without consuming a datagram.
    ///
    /// Runtime adapters may clear cached readiness only on `WouldBlock`.
    /// Other errors (including truncation on Windows) must be handled by
    /// their normal receive path, rather than interpreted as an empty socket.
    pub fn peek_for_readiness(&self) -> std::io::Result<()> {
        self.native()?.peek_from(&mut [0; 1]).map(|_| ())
    }

    /// Requests the operating-system receive buffer size in bytes.
    pub fn set_recv_buffer_size(&self, size: usize) -> Result<()> {
        Ok(SockRef::from(self.native()?).set_recv_buffer_size(size)?)
    }

    /// Returns the effective operating-system receive buffer size in bytes.
    pub fn recv_buffer_size(&self) -> Result<usize> {
        Ok(SockRef::from(self.native()?).recv_buffer_size()?)
    }

    /// Requests the operating-system send buffer size in bytes.
    pub fn set_send_buffer_size(&self, size: usize) -> Result<()> {
        Ok(SockRef::from(self.native()?).set_send_buffer_size(size)?)
    }

    /// Returns the effective operating-system send buffer size in bytes.
    pub fn send_buffer_size(&self) -> Result<usize> {
        Ok(SockRef::from(self.native()?).send_buffer_size()?)
    }

    pub const fn ecn_capabilities(&self) -> EcnCapabilities {
        self.capabilities.ecn
    }

    /// Returns whether received datagrams include their destination address.
    pub const fn destination_ip_supported(&self) -> bool {
        self.capabilities.destination_ip
    }

    /// Returns whether received datagrams include a local interface index.
    pub const fn interface_discovery_supported(&self) -> bool {
        self.capabilities.interface
    }

    /// Returns whether this socket can send UDP GSO payloads.
    pub const fn gso_supported(&self) -> bool {
        self.capabilities.gso
    }

    /// Returns whether this socket can receive UDP GRO payloads.
    pub const fn gro_supported(&self) -> bool {
        self.capabilities.gro
    }

    /// Receives one kernel message, returning `None` if the socket is empty.
    /// With Linux GRO enabled, the buffer must fit the aggregate payload.
    /// [`RecvMeta::segment_size`] identifies the individual datagrams.
    pub fn recv(&self, buffer: &mut [u8]) -> Result<Option<RecvMeta>> {
        if let Some(io) = self.packet_io() {
            let Some((bytes, meta)) = self.external_recv(io, buffer.len())? else {
                return Ok(None);
            };
            buffer[..meta.len].copy_from_slice(&bytes);
            return Ok(Some(meta));
        }
        #[cfg(any(target_os = "linux", target_vendor = "apple", windows))]
        {
            Ok(cmsg::recv(
                self.native()?,
                #[cfg(windows)]
                self.capabilities.receive_message,
                self.local_addr,
                buffer,
            )?)
        }
        #[cfg(not(any(target_os = "linux", target_vendor = "apple", windows)))]
        {
            match self.native()?.recv_from(buffer) {
                Ok((len, remote)) => Ok(Some(RecvMeta {
                    local: Some(self.local_addr),
                    remote,
                    interface: None,
                    ecn: None,
                    segment_size: None,
                    len,
                })),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(None),
                Err(error) => Err(error.into()),
            }
        }
    }

    /// Appends received datagrams to `batch` without blocking.
    /// `buffer_size` limits each datagram's payload. Linux GRO can deliver
    /// multiple datagrams per receive slot and exceed `max_datagrams`.
    pub fn recv_batch(
        &self,
        batch: &mut BatchRecv,
        max_datagrams: usize,
        buffer_size: usize,
    ) -> Result<usize> {
        let receive_capacity = batch.adaptive_receive_capacity(max_datagrams);
        // Each GRO slot requires a full 65,535-byte buffer. Bound scratch
        // space to 512 KiB per batch, even when each slot holds many packets.
        #[cfg(target_os = "linux")]
        let receive_capacity = if self.capabilities.gro {
            receive_capacity.min(8)
        } else {
            receive_capacity
        };
        if let Some(io) = self.packet_io() {
            let mut received = 0;
            for _ in 0..receive_capacity {
                match self.external_recv(io, buffer_size) {
                    Ok(Some((bytes, meta))) => {
                        batch.push(bytes, meta);
                        received += 1;
                    }
                    Ok(None) => break,
                    Err(_) if received > 0 => break,
                    Err(e) => return Err(e),
                }
            }
            batch.record_receive_batch(receive_capacity, received);
            return Ok(received);
        }
        #[cfg(any(target_os = "linux", target_vendor = "apple"))]
        if receive_capacity == 1 {
            #[cfg(target_os = "linux")]
            if self.capabilities.gro {
                // A single kernel message may contain multiple full datagrams.
                // Reuse the aggregate buffer and apply the caller's limit to
                // each segment independently, as on the recvmmsg path.
                let mut buffer = batch.take_gro_buffer();
                let result = self.recv(&mut buffer);
                let received = if let Ok(Some(meta)) = &result {
                    batch.copy_gro_message(&buffer, meta, buffer_size)
                } else {
                    0
                };
                batch.gro_buffers.push(buffer);
                batch.record_receive_batch(1, usize::from(result?.is_some()));
                return Ok(received);
            }
            let mut buffer = batch.take_buffer(buffer_size);
            let received = if let Some(meta) = self.recv(&mut buffer)? {
                batch.push_received(buffer, meta)
            } else {
                batch.recycle_buffer(buffer);
                0
            };
            batch.record_receive_batch(1, received);
            return Ok(received);
        }
        #[cfg(any(target_os = "linux", target_vendor = "apple", windows))]
        {
            let received = cmsg::recv_batch(
                self.native()?,
                #[cfg(windows)]
                self.capabilities.receive_message,
                #[cfg(target_os = "linux")]
                self.capabilities.gro,
                self.local_addr,
                batch,
                receive_capacity,
                buffer_size,
            )?;
            // Linux GRO can return a whole burst in one recvmmsg slot.
            // Size the next syscall from occupied slots, while reporting
            // all individual datagrams to the endpoint.
            #[cfg(target_os = "linux")]
            let (received, messages) = received;
            #[cfg(not(target_os = "linux"))]
            let messages = received;
            batch.record_receive_batch(receive_capacity, messages);
            Ok(received)
        }
        #[cfg(not(any(target_os = "linux", target_vendor = "apple", windows)))]
        {
            let mut received = 0;
            for _ in 0..receive_capacity {
                let mut buffer = batch.take_buffer(buffer_size);
                match self.recv(&mut buffer)? {
                    Some(meta) => {
                        received += batch.push_received(buffer, meta);
                    }
                    None => {
                        batch.recycle_buffer(buffer);
                        break;
                    }
                }
            }
            batch.record_receive_batch(receive_capacity, received);
            Ok(received)
        }
    }

    pub fn send(&self, transmit: &Transmit) -> Result<usize> {
        if let Some(io) = self.packet_io() {
            if transmit.segment_size.is_some()
                || transmit.source.is_some_and(|addr| addr != self.local_addr)
            {
                return Err(io::Error::from(io::ErrorKind::Unsupported).into());
            }
            io.try_send(transmit.destination, &transmit.contents)?;
            return Ok(transmit.contents.len());
        }
        #[cfg(any(target_os = "linux", target_vendor = "apple", windows))]
        {
            Ok(cmsg::send(
                self.native()?,
                #[cfg(windows)]
                self.capabilities.receive_message,
                self.local_addr,
                transmit,
            )?)
        }
        #[cfg(not(any(target_os = "linux", target_vendor = "apple", windows)))]
        {
            Ok(self
                .native()?
                .send_to(&transmit.contents, transmit.destination)?)
        }
    }

    pub fn send_batch(&self, batch: &BatchSend) -> Result<usize> {
        #[cfg(any(target_os = "linux", target_vendor = "apple", windows))]
        if self.packet_io().is_none() && batch.len() != 1 {
            return Ok(cmsg::send_batch(
                self.native()?,
                #[cfg(windows)]
                self.capabilities.receive_message,
                #[cfg(windows)]
                self.capabilities.gso,
                self.local_addr,
                batch,
            )?);
        }
        let mut sent = 0;
        for transmit in batch.iter() {
            loop {
                match self.send(transmit) {
                    Ok(_) => {
                        sent += 1;
                        break;
                    }
                    Err(UdpError::Io(error)) if error.kind() == io::ErrorKind::Interrupted => {
                        continue;
                    }
                    Err(UdpError::Io(error)) if error.kind() == io::ErrorKind::WouldBlock => {
                        return Ok(sent);
                    }
                    Err(_) if sent > 0 => return Ok(sent),
                    Err(error) => return Err(error),
                }
            }
        }
        Ok(sent)
    }
}

#[cfg(test)]
mod adoption_tests {
    use super::*;

    #[test]
    fn adopts_only_bound_unconnected_sockets_and_preserves_queued_datagrams() {
        let socket = StdUdpSocket::bind("127.0.0.1:0").unwrap();
        let address = socket.local_addr().unwrap();
        let sender = StdUdpSocket::bind("127.0.0.1:0").unwrap();
        sender.send_to(b"queued", address).unwrap();
        socket
            .set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        assert_eq!(socket.peek_from(&mut [0; 64]).unwrap().0, 6);
        let adopted = UdpSocket::from_std(socket).unwrap();
        assert_eq!(adopted.local_addr().unwrap(), address);
        let mut bytes = [0u8; 64];
        let meta = adopted.recv(&mut bytes).unwrap().unwrap();
        assert_eq!(&bytes[..meta.len], b"queued");
        sender.connect(address).unwrap();
        let crate::UdpError::Io(error) = UdpSocket::from_std(sender).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        let unbound =
            socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None).unwrap();
        assert!(UdpSocket::from_std(unbound.into()).is_err());
    }
}
