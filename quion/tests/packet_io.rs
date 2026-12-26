#![cfg(all(
    feature = "runtime-tokio",
    any(feature = "rustls-ring", feature = "rustls-aws-lc-rs")
))]

mod common;

use quion::{ClientConfig, Endpoint, PacketIo, ServerConfig};
use std::{
    collections::VecDeque,
    io,
    net::SocketAddr,
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker},
    time::Duration,
};

#[derive(Default, Debug)]
struct Queue {
    packets: VecDeque<Vec<u8>>,
    closed: bool,
    waker: Option<Waker>,
}

#[derive(Debug)]
struct Path {
    local: SocketAddr,
    peer: SocketAddr,
    incoming: Arc<Mutex<Queue>>,
    outgoing: Arc<Mutex<Queue>>,
}

impl PacketIo for Path {
    fn local_addr(&self) -> SocketAddr {
        self.local
    }
    fn try_recv(&self) -> io::Result<Option<(Vec<u8>, SocketAddr)>> {
        let mut q = self.incoming.lock().unwrap();
        if q.closed {
            // The dispatcher owns error classification. A code that is
            // recoverable on a native socket must still terminate this path.
            #[cfg(windows)]
            return Err(io::Error::from_raw_os_error(
                windows_sys::Win32::Networking::WinSock::WSAEMSGSIZE,
            ));
            #[cfg(not(windows))]
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        Ok(q.packets.pop_front().map(|bytes| (bytes, self.peer)))
    }
    fn try_send(&self, destination: SocketAddr, bytes: &[u8]) -> io::Result<()> {
        if destination != self.peer {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let wake = {
            let mut q = self.outgoing.lock().unwrap();
            q.packets.push_back(bytes.to_vec());
            q.waker.take()
        };
        if let Some(w) = wake {
            w.wake()
        }
        Ok(())
    }
    fn poll_readable(&self, cx: &mut Context<'_>) -> Poll<()> {
        let mut q = self.incoming.lock().unwrap();
        if !q.closed && q.packets.is_empty() {
            q.waker = Some(cx.waker().clone());
            Poll::Pending
        } else {
            Poll::Ready(())
        }
    }
}

#[tokio::test]
async fn external_path_drives_both_roles_without_a_kernel_socket() {
    tokio::time::timeout(Duration::from_secs(4), async {
        let (_dir, cert, key) = common::test_certificate();
        let a = "192.0.2.1:443".parse().unwrap();
        let b = "192.0.2.2:9001".parse().unwrap();
        let incoming = Arc::new(Mutex::new(Queue::default()));
        let outgoing = Arc::new(Mutex::new(Queue::default()));
        let server = Endpoint::server_from_io(
            ServerConfig::builder()
                .with_single_cert_from_pem_files(&cert, &key)
                .unwrap()
                .build()
                .unwrap(),
            Arc::new(Path {
                local: a,
                peer: b,
                incoming: incoming.clone(),
                outgoing: outgoing.clone(),
            }),
        )
        .unwrap();
        let driver = server.spawn_default_server_udp_driver(65535).unwrap();
        let client = Endpoint::client_from_io(
            Default::default(),
            Arc::new(Path {
                local: b,
                peer: a,
                incoming: outgoing,
                outgoing: incoming.clone(),
            }),
        )
        .unwrap();
        assert_eq!(
            client.socket_recv_buffer_size().unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
        client.set_default_client_config(
            ClientConfig::builder()
                .with_root_certificates_from_pem_file(&cert)
                .unwrap()
                .build(),
        );
        let c = client.connect(a, "localhost").unwrap().await.unwrap();
        let s = server.accept().await.unwrap().await.unwrap();
        let (mut send, mut recv) = c.open_bi().await.unwrap();
        send.write_all(b"hello").await.unwrap();
        send.finish().unwrap();
        let (mut tx, mut rx) = s.accept_bi().await.unwrap();
        assert_eq!(rx.read_to_end(5).await.unwrap(), b"hello");
        tx.write_all(b"world").await.unwrap();
        tx.finish().unwrap();
        assert_eq!(recv.read_to_end(5).await.unwrap(), b"world");
        let wake = {
            let mut q = incoming.lock().unwrap();
            q.closed = true;
            q.waker.take()
        };
        if let Some(waker) = wake {
            waker.wake();
        }
        assert!(server.accept().await.is_none());
        assert!(s.is_closed());
        assert!(driver.stop().await.is_err());
        client.abort();
    })
    .await
    .unwrap();
}
