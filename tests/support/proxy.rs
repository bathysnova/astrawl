//! A TCP relay which can silently stop forwarding, like a dead link: sockets
//! stay open and nothing tells either side.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;

pub struct Proxy {
    addr: SocketAddr,
    freeze: watch::Sender<()>,
    cut: Arc<AtomicBool>,
    server: JoinHandle<()>,
}

impl Proxy {
    /// Relays a random local port to `upstream`, given as `host:port`.
    pub async fn start(upstream: String) -> Self {
        Self::serve(upstream, false).await
    }

    /// Same as [`Self::start`], but the first connection is accepted and then
    /// left without a single byte relayed, as a stuck handshake.
    pub async fn start_stuck_once(upstream: String) -> Self {
        Self::serve(upstream, true).await
    }

    async fn serve(upstream: String, stuck_once: bool) -> Self {
        let stuck = Arc::new(AtomicBool::new(stuck_once));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind proxy");
        let addr = listener.local_addr().expect("proxy address");
        let (freeze, _) = watch::channel(());
        let sender = freeze.clone();
        let cut = Arc::new(AtomicBool::new(false));
        let down = cut.clone();
        let server = tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                // Subscribed now, so that only later freezes apply.
                let frozen = sender.subscribe();
                if stuck.swap(false, Ordering::SeqCst) || down.load(Ordering::SeqCst) {
                    tokio::spawn(async move {
                        let _open = client;
                        std::future::pending::<()>().await;
                    });
                    continue;
                }
                tokio::spawn(relay(client, upstream.clone(), frozen));
            }
        });
        Self {
            addr,
            freeze,
            cut,
            server,
        }
    }

    /// The `host:port` a client connects to.
    pub fn address(&self) -> String {
        self.addr.to_string()
    }

    /// Stops forwarding on the current connections. New ones work normally.
    pub fn freeze(&self) {
        self.freeze.send_replace(());
    }

    /// Stops forwarding altogether, until [`Self::restore`].
    pub fn cut(&self) {
        self.cut.store(true, Ordering::SeqCst);
        self.freeze();
    }

    /// Relays new connections again: those cut stay silent.
    pub fn restore(&self) {
        self.cut.store(false, Ordering::SeqCst);
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.server.abort();
    }
}

async fn relay(mut client: TcpStream, upstream: String, mut frozen: watch::Receiver<()>) {
    let Ok(mut server) = TcpStream::connect(upstream).await else {
        return;
    };
    let (mut from_client, mut from_server) = ([0; 4096], [0; 4096]);
    loop {
        tokio::select! {
            _ = frozen.changed() => break,
            read = client.read(&mut from_client) => match read {
                Ok(n) if n > 0 => if server.write_all(&from_client[..n]).await.is_err() { return },
                _ => return,
            },
            read = server.read(&mut from_server) => match read {
                Ok(n) if n > 0 => if client.write_all(&from_server[..n]).await.is_err() { return },
                _ => return,
            },
        }
    }
    // Holds both sockets open without ever reading or writing again.
    std::future::pending::<()>().await;
}
