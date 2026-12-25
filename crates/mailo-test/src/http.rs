//! An HTTP server for standing in for provider APIs.

use std::cell::RefCell;
use std::fmt;
use std::io;
use std::rc::Rc;

use crate::net::{Listening, Stream, listen, read_line, write};

/// Largest request body read.
const MAX_BODY: usize = 256 * 1024 * 1024;

/// One request as a [`FakeHttp`] saw it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Request {
    /// Which connection it came on, from 1.
    pub connection: usize,
    /// `GET`, `POST`...
    pub method: String,
    /// The path and query.
    pub target: String,
    /// Header fields in order.
    pub headers: Vec<(String, String)>,
    /// The body.
    pub body: Vec<u8>,
}

impl Request {
    /// The first header field named `name`, in any letter case.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
}

/// What a [`FakeHttp`] answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    status: u16,
    headers: String,
    body: Vec<u8>,
    fault: Option<HttpFault>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HttpFault {
    Silent,
    Close,
}

impl Reply {
    /// An empty reply with this status.
    pub fn new(status: u16) -> Reply {
        Reply { status, headers: String::new(), body: Vec::new(), fault: None }
    }

    /// Never answer, to run into time limits.
    pub fn silent() -> Reply {
        Reply { fault: Some(HttpFault::Silent), ..Reply::new(0) }
    }

    /// Close the connection without an answer.
    pub fn close() -> Reply {
        Reply { fault: Some(HttpFault::Close), ..Reply::new(0) }
    }

    /// Add a header field.
    #[must_use]
    pub fn header(mut self, name: &str, value: &str) -> Reply {
        self.headers.push_str(name);
        self.headers.push_str(": ");
        self.headers.push_str(value);
        self.headers.push_str("\r\n");
        self
    }

    /// Set the body.
    #[must_use]
    pub fn body(mut self, body: impl Into<Vec<u8>>) -> Reply {
        self.body = body.into();
        self
    }
}

type Answer = Box<dyn FnMut(&Request) -> Reply>;

struct State {
    seen: RefCell<Vec<Request>>,
    answer: RefCell<Answer>,
}

/// An HTTP/1.1 server on loopback that records requests and answers with
/// a closure. Point a provider sender's base URL at [`url`](Self::url).
///
/// ```
/// # kinetio::block_on(async {
/// use mailo_test::{FakeHttp, Reply};
/// let api = FakeHttp::start(|_| Reply::new(429).header("Retry-After", "30"))?;
/// // ... send through a provider with `api.url()` as its base URL ...
/// assert!(api.requests().is_empty());
/// # Ok::<(), std::io::Error>(())
/// # }).unwrap();
/// ```
pub struct FakeHttp {
    state: Rc<State>,
    net: Listening,
}

impl fmt::Debug for FakeHttp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FakeHttp").field("url", &self.url()).finish_non_exhaustive()
    }
}

impl FakeHttp {
    /// Start a server that answers each request with `answer`.
    pub fn start(answer: impl FnMut(&Request) -> Reply + 'static) -> io::Result<FakeHttp> {
        let state = Rc::new(State { seen: RefCell::default(), answer: RefCell::new(Box::new(answer)) });
        let shared = Rc::clone(&state);
        let net = listen(move |s, n| serve(Rc::clone(&shared), s, n))?;
        Ok(FakeHttp { state, net })
    }

    /// `http://127.0.0.1:port`, without a trailing slash.
    pub fn url(&self) -> String {
        format!("http://{}", self.net.addr)
    }

    /// The requests so far, oldest first.
    pub fn requests(&self) -> Vec<Request> {
        self.state.seen.borrow().clone()
    }

    /// Connections opened so far.
    pub fn connections(&self) -> usize {
        self.net.connections.get()
    }
}

async fn serve(state: Rc<State>, mut s: Stream, connection: usize) -> io::Result<()> {
    let mut line = Vec::new();
    while read_line(&mut s, &mut line).await?.is_some() {
        let first = String::from_utf8_lossy(&line).into_owned();
        let mut words = first.split(' ').map(str::to_owned);
        let mut r = Request {
            connection,
            method: words.next().unwrap_or_default(),
            target: words.next().unwrap_or_default(),
            ..Request::default()
        };
        while read_line(&mut s, &mut line).await?.is_some() && !line.is_empty() {
            if let Some((k, v)) = String::from_utf8_lossy(&line).split_once(':') {
                r.headers.push((k.to_owned(), v.trim().to_owned()));
            }
        }
        if r.header("transfer-encoding").is_some() {
            return write(&mut s, b"HTTP/1.1 411 Length Required\r\nContent-Length: 0\r\n\r\n").await;
        }
        let len: usize = r.header("content-length").and_then(|v| v.parse().ok()).unwrap_or(0);
        if len > MAX_BODY {
            return write(&mut s, b"HTTP/1.1 413 Content Too Large\r\nContent-Length: 0\r\n\r\n").await;
        }
        r.body.resize(len, 0);
        s.read_exact(&mut r.body).await?;
        let reply = (state.answer.borrow_mut())(&r);
        state.seen.borrow_mut().push(r);
        match reply.fault {
            Some(HttpFault::Silent) => std::future::pending().await,
            Some(HttpFault::Close) => return Ok(()),
            None => {}
        }
        let mut out = format!("HTTP/1.1 {} Reply\r\n{}", reply.status, reply.headers).into_bytes();
        // These carry neither a body nor its length.
        if !matches!(reply.status, 100..=199 | 204 | 304) {
            out.extend_from_slice(format!("Content-Length: {}\r\n\r\n", reply.body.len()).as_bytes());
            out.extend_from_slice(&reply.body);
        } else {
            out.extend_from_slice(b"\r\n");
        }
        write(&mut s, &out).await?;
    }
    Ok(())
}
