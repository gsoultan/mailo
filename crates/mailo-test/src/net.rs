//! What the fake servers share: a listener, its connections, lines.

use std::cell::Cell;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::rc::Rc;

use kinetio::io::{BufStream, PollStream};
use kinetio::net::{TcpListener, TcpStream};
use kinetio::{JoinHandle, JoinSet};

pub(crate) type Stream = BufStream<PollStream<TcpStream>>;

/// The name clients connect to. Not `localhost`: on Windows that tries
/// ::1 first, and the refused connection there takes seconds.
pub(crate) const HOST: &str = "127.0.0.1";
/// Longest line read.
const LINE: usize = 1024 * 1024;

/// A task that ends with this value.
pub(crate) struct Task(JoinHandle<()>);

impl Task {
    pub(crate) fn spawn(f: impl Future<Output = ()> + 'static) -> Task {
        Task(kinetio::spawn(f))
    }
}

impl Drop for Task {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// A listening server.
pub(crate) struct Listening {
    pub(crate) addr: SocketAddr,
    pub(crate) connections: Rc<Cell<usize>>,
    _task: Task,
}

/// Serve every connection with `f`, given the connection's number (from 1).
/// A connection closes when its future ends, with or without an error.
pub(crate) fn listen<F, Fut>(f: F) -> io::Result<Listening>
where
    F: Fn(Stream, usize) -> Fut + 'static,
    Fut: Future<Output = io::Result<()>> + 'static,
{
    let l = TcpListener::bind((HOST, 0))?;
    let addr = l.local_addr()?;
    let connections = Rc::new(Cell::new(0));
    let count = Rc::clone(&connections);
    let task = Task::spawn(async move {
        let mut open = JoinSet::new();
        while let Ok((s, _)) = l.accept().await {
            let _ = s.set_nodelay(true);
            count.set(count.get() + 1);
            open.spawn(f(BufStream::new(PollStream::new(s)), count.get()));
        }
    });
    Ok(Listening { addr, connections, _task: task })
}

/// Read a line, without its CRLF or LF. `None` at the end of the stream.
pub(crate) async fn read_line(s: &mut Stream, line: &mut Vec<u8>) -> io::Result<Option<()>> {
    line.clear();
    if s.read_line(line, LINE).await? == 0 {
        return Ok(None);
    }
    while let Some(b'\r' | b'\n') = line.last() {
        line.pop();
    }
    Ok(Some(()))
}

pub(crate) async fn write(s: &mut Stream, data: &[u8]) -> io::Result<()> {
    s.write_all(data).await?;
    s.flush().await
}
