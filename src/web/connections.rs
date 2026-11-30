//! What a connection of either listener may wait for (Tomcat: `connectionTimeout`, 20 s). Neither axum nor
//! axum-server sets any of it: without this a client may hold a connection open for ever without sending a
//! request.
//!
//! - TLS handshake: 10 s, axum-server's own default.
//! - First byte after the accept (after the handshake on TLS): [`Prompt`]. hyper-util reads the first bytes
//!   itself to tell HTTP/2 from HTTP/1 and has no timeout for that.
//! - HTTP/1 request head: hyper's header-read timeout, counted from the first byte and again from the end of
//!   each exchange, so it closes an idle keep-alive connection too.
//! - HTTP/2: a peer that does not answer a ping in time is dropped. hyper has no idle timeout for a live one.
//!
//! Not bounded here: a request body that stalls (the handler reading it decides; see the vault upload) and a
//! client that stops reading a response.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use axum_server::accept::Accept;
use hyper_util::rt::{TokioExecutor, TokioTimer};
use hyper_util::server::conn::auto::Builder;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Sleep;

/// The timeout in milliseconds. A static so that a test can shorten it.
pub static HEADER_READ_MILLIS: AtomicU64 = AtomicU64::new(20_000);

fn timeout() -> Duration {
    Duration::from_millis(HEADER_READ_MILLIS.load(Ordering::Relaxed))
}

/// Sets hyper's own timeouts on a listener's connections.
pub fn bound(builder: &mut Builder<TokioExecutor>) {
    builder.http1().timer(TokioTimer::new()).header_read_timeout(timeout());
    builder
        .http2()
        .timer(TokioTimer::new())
        .keep_alive_interval(Some(timeout()))
        .keep_alive_timeout(timeout());
}

/// An acceptor whose connections must send their first byte within the timeout.
#[derive(Clone)]
pub struct Prompt<A>(pub A);

impl<A, I, S> Accept<I, S> for Prompt<A>
where
    A: Accept<I, S>,
    A::Future: Send + 'static,
{
    type Stream = FirstByte<A::Stream>;
    type Service = A::Service;
    type Future = Pin<Box<dyn Future<Output = io::Result<(Self::Stream, Self::Service)>> + Send>>;

    fn accept(&self, stream: I, service: S) -> Self::Future {
        let accepting = self.0.accept(stream, service);
        Box::pin(async move {
            let (stream, service) = accepting.await?;
            let deadline = Some(Box::pin(tokio::time::sleep(timeout())));
            Ok((FirstByte { stream, deadline }, service))
        })
    }
}

/// A connection that fails with `TimedOut` when nothing was read from it by its deadline.
pub struct FirstByte<T> {
    stream: T,
    /// Gone once something was read.
    deadline: Option<Pin<Box<Sleep>>>,
}

impl<T: AsyncRead + Unpin> AsyncRead for FirstByte<T> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buffer: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let read = Pin::new(&mut self.stream).poll_read(cx, buffer);
        if read.is_ready() {
            self.deadline = None;
            return read;
        }
        let deadline = self.deadline.as_mut();
        match deadline.map(|deadline| deadline.as_mut().poll(cx)) {
            Some(Poll::Ready(())) => Poll::Ready(Err(io::ErrorKind::TimedOut.into())),
            _ => Poll::Pending,
        }
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for FirstByte<T> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}
