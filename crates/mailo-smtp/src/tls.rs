//! TLS over any kinetio stream, driven through kinetio-http-tls's sans-I/O
//! rustls connection.

use std::io;
use std::task::{Context, Poll, ready};

use kinetio::io::{AsyncRead, AsyncWrite};
use kinetio_http_tls::Connection;

/// Size of the buffer that ciphertext is read into.
const READ_CHUNK: usize = 16 * 1024 + 512;

/// A TLS session over `S`. Implements the same traits as `S`, so the SMTP
/// code runs unchanged after STARTTLS.
pub struct TlsStream<S> {
    inner: S,
    tls: Connection,
    /// Ciphertext read from `inner`, reused.
    rbuf: Vec<u8>,
    /// How much of `tls.outgoing()` has been sent.
    sent: usize,
    /// Plaintext already handed to the caller.
    taken: usize,
    eof: bool,
}

impl<S> std::fmt::Debug for TlsStream<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsStream").field("tls", &self.tls).finish_non_exhaustive()
    }
}

fn tls_err(e: kinetio_http_tls::rustls::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e)
}

impl<S: AsyncRead + AsyncWrite> TlsStream<S> {
    /// Run the handshake as `tls` over `inner`.
    pub async fn handshake(inner: S, tls: Connection) -> io::Result<TlsStream<S>> {
        let mut s = TlsStream { inner, tls, rbuf: Vec::with_capacity(READ_CHUNK), sent: 0, taken: 0, eof: false };
        std::future::poll_fn(|cx| s.poll_handshake(cx)).await?;
        Ok(s)
    }

    fn poll_handshake(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            ready!(self.poll_send(cx))?;
            if !self.tls.is_handshaking() {
                return Poll::Ready(Ok(()));
            }
            if ready!(self.poll_recv(cx))? == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "connection closed during the TLS handshake",
                )));
            }
        }
    }

    /// Send what the TLS layer has queued.
    fn poll_send(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            let out = self.tls.outgoing();
            let Some(rest) = out.get(self.sent..).filter(|r| !r.is_empty()) else {
                out.clear();
                self.sent = 0;
                return self.inner.poll_flush(cx);
            };
            let n = ready!(self.inner.poll_write(cx, rest))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.sent += n;
        }
    }

    /// Read ciphertext once and feed it to the TLS layer. Returns the
    /// bytes read (0 at end of stream).
    fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        self.rbuf.resize(READ_CHUNK, 0);
        let r = self.inner.poll_read(cx, &mut self.rbuf);
        let n = match r {
            Poll::Ready(Ok(n)) => n,
            other => {
                self.rbuf.clear();
                return other;
            }
        };
        let res = self.rbuf.get(..n).map_or(Ok(()), |data| self.tls.read_tls(data));
        self.rbuf.clear();
        if let Err(e) = res {
            // Try to tell the peer why, then fail.
            let _ = self.poll_send(cx);
            return Poll::Ready(Err(tls_err(e)));
        }
        Poll::Ready(Ok(n))
    }

    /// The stream underneath.
    pub fn get_ref(&self) -> &S {
        &self.inner
    }
}

impl<S: AsyncRead + AsyncWrite> AsyncRead for TlsStream<S> {
    fn poll_read(&mut self, cx: &mut Context<'_>, dst: &mut [u8]) -> Poll<io::Result<usize>> {
        loop {
            let plain = self.tls.plaintext();
            let avail = plain.get(self.taken..).unwrap_or_default();
            if !avail.is_empty() {
                let n = avail.len().min(dst.len());
                if let (Some(d), Some(s)) = (dst.get_mut(..n), avail.get(..n)) {
                    d.copy_from_slice(s);
                }
                self.taken += n;
                if self.taken >= plain.len() {
                    plain.clear();
                    self.taken = 0;
                }
                return Poll::Ready(Ok(n));
            }
            if self.eof || self.tls.peer_closed() || dst.is_empty() {
                return Poll::Ready(Ok(0));
            }
            // Answer anything the TLS layer needs (key updates) first.
            ready!(self.poll_send(cx))?;
            if ready!(self.poll_recv(cx))? == 0 {
                self.eof = true;
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite> AsyncWrite for TlsStream<S> {
    fn poll_write(&mut self, cx: &mut Context<'_>, src: &[u8]) -> Poll<io::Result<usize>> {
        // Keep at most one record's worth queued before pushing it out.
        if self.tls.outgoing().len() > READ_CHUNK {
            ready!(self.poll_send(cx))?;
        }
        if !self.tls.write(src) {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "TLS connection is not usable")));
        }
        Poll::Ready(Ok(src.len()))
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_send(cx)
    }

    fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.tls.send_close_notify();
        ready!(self.poll_send(cx))?;
        self.inner.poll_shutdown(cx)
    }
}
