//! TLS listeners that hand requests to axum routers.

use axum::Router;
use axum::response::IntoResponse;
use http_body_util::{BodyExt, Limited};
use hyper::StatusCode;
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::Notify;
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;
use tracing::debug;
use zt_wire::Key32;

/// The Ed25519 identity key of the client certificate, if one was shown.
#[derive(Clone, Copy, Debug)]
pub struct PeerIdentity(pub Option<Key32>);

/// The TCP peer address.
#[derive(Clone, Copy, Debug)]
pub struct RemoteAddr(pub SocketAddr);

/// The connection a request came in on.
#[derive(Clone, Debug)]
pub struct Connection {
    opened: Instant,
    retired: Arc<Notify>,
}

impl Connection {
    fn new() -> Self {
        Self {
            opened: Instant::now(),
            retired: Arc::new(Notify::new()),
        }
    }

    /// How long ago it was accepted.
    pub fn age(&self) -> Duration {
        self.opened.elapsed()
    }

    /// Lets the requests it carries finish, then ends it. The client opens a
    /// new connection for its next request.
    pub fn retire(&self) {
        self.retired.notify_one();
    }
}

/// The most a request body may hold: axum's default extractor limit, which
/// every handler already relies on.
pub const MAX_BODY: usize = 2 * 1024 * 1024;

/// How long a request body may take to arrive once its headers are in
/// (the headers themselves have 15 s). Then the answer is 408.
pub const BODY_TIMEOUT: Duration = Duration::from_secs(20);

/// Accepts TLS connections on `listener` and serves `router` on each, with
/// [`PeerIdentity`], [`RemoteAddr`] and [`Connection`] in every request's extensions.
///
/// Every request body is read in full before the handler runs, also when
/// the handler takes none. Otherwise a handler could answer before the body
/// arrived, the connection would be closed with the body still unread, and
/// the kernel would reset it, so a client may lose the answer (seen in the
/// lab: Windows clients sending headers and body in separate TLS records).
pub async fn serve(
    listener: TcpListener,
    tls: Arc<tokio_rustls::rustls::ServerConfig>,
    router: Router,
) {
    let acceptor = TlsAcceptor::from(tls);
    loop {
        let (tcp, remote) = match listener.accept().await {
            Ok(x) => x,
            Err(e) => {
                debug!(error = %e, "accept failed");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let connection = Connection::new();
        let acceptor = acceptor.clone();
        let router = router.clone();
        tokio::spawn(async move {
            let _ = tcp.set_nodelay(true);
            let tls =
                match tokio::time::timeout(Duration::from_secs(10), acceptor.accept(tcp)).await {
                    Ok(Ok(s)) => s,
                    Ok(Err(e)) => {
                        debug!(%remote, error = %e, "TLS handshake failed");
                        return;
                    }
                    Err(_) => {
                        debug!(%remote, "TLS handshake timed out");
                        return;
                    }
                };
            let identity = tls
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|c| c.first())
                .and_then(zt_tls::ed25519_key_of);
            let retired = connection.retired.clone();
            let svc = hyper::service::service_fn(
                move |mut req: hyper::Request<hyper::body::Incoming>| {
                    req.extensions_mut().insert(PeerIdentity(identity));
                    req.extensions_mut().insert(RemoteAddr(remote));
                    req.extensions_mut().insert(connection.clone());
                    let router = router.clone();
                    async move {
                        let (parts, body) = req.into_parts();
                        let read = Limited::new(body, MAX_BODY).collect();
                        let body = match tokio::time::timeout(BODY_TIMEOUT, read).await {
                            Ok(Ok(b)) => axum::body::Body::from(b.to_bytes()),
                            Ok(Err(e)) if e.is::<http_body_util::LengthLimitError>() => {
                                return Ok(StatusCode::PAYLOAD_TOO_LARGE.into_response());
                            }
                            Ok(Err(_)) => return Ok(StatusCode::BAD_REQUEST.into_response()),
                            Err(_) => return Ok(StatusCode::REQUEST_TIMEOUT.into_response()),
                        };
                        router
                            .oneshot(hyper::Request::from_parts(parts, body))
                            .await
                    }
                },
            );
            let mut builder = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
            builder
                .http1()
                .header_read_timeout(Duration::from_secs(15))
                .timer(hyper_util::rt::TokioTimer::new());
            let conn = builder.serve_connection_with_upgrades(TokioIo::new(tls), svc);
            tokio::pin!(conn);
            let ended = tokio::select! {
                ended = conn.as_mut() => ended,
                () = retired.notified() => {
                    conn.as_mut().graceful_shutdown();
                    conn.await
                }
            };
            if let Err(e) = ended {
                debug!(%remote, error = %e, "connection ended with an error");
            }
        });
    }
}
