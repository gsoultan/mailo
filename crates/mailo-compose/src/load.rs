//! Templates over HTTP.

use std::error::Error as StdError;
use std::fmt;
use std::time::Duration;

use kinetio::time::timeout;
use kinetio_http_tls::ClientConfig;
use mailo_http::{Endpoint, HttpClient, Options, Request};
use mailo_send::{RetryConfig, Retryable, retry};
use mailo_template::Functions;

use crate::Template;

/// Redirects followed.
const REDIRECTS: usize = 5;

/// Why a template could not be loaded.
#[derive(Debug)]
#[non_exhaustive]
pub enum LoadError {
    /// The URL, or where it redirects to, is not one that may be loaded.
    Url(&'static str),
    /// The request failed.
    Http(mailo_http::Error),
    /// It took longer than allowed.
    Timeout,
    /// The server answered with something other than 200.
    Status {
        /// The HTTP status.
        status: u16,
        /// The delay the server asked for.
        retry_after: Option<Duration>,
    },
    /// The template is larger than allowed.
    TooLarge,
    /// The template is not UTF-8 text.
    NotText,
    /// There are no AWS credentials, or they cannot be used.
    Credentials(Box<dyn StdError + Send + Sync>, bool),
    /// It was loaded, but is not a valid template.
    Template(mailo_template::Error),
}

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("cannot load the template: ")?;
        match self {
            LoadError::Url(why) => f.write_str(why),
            LoadError::Http(e) => write!(f, "{e}"),
            LoadError::Timeout => f.write_str("it took too long"),
            LoadError::Status { status, .. } => write!(f, "the server answered {status}"),
            LoadError::TooLarge => f.write_str("it is too large"),
            LoadError::NotText => f.write_str("it is not UTF-8 text"),
            LoadError::Credentials(e, _) => write!(f, "{e}"),
            LoadError::Template(e) => write!(f, "{e}"),
        }
    }
}

impl StdError for LoadError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match self {
            LoadError::Http(e) => e.source(),
            LoadError::Credentials(e, _) => e.source(),
            _ => None,
        }
    }
}

impl From<mailo_http::Error> for LoadError {
    fn from(e: mailo_http::Error) -> Self {
        LoadError::Http(e)
    }
}

impl Retryable for LoadError {
    fn is_retryable(&self) -> bool {
        use mailo_http::Error as H;
        match self {
            LoadError::Http(e) => matches!(e, H::Io(_) | H::Timeout | H::Protocol(_)),
            LoadError::Timeout => true,
            LoadError::Status { status, .. } => matches!(status, 408 | 429 | 500..),
            LoadError::Credentials(_, transient) => *transient,
            _ => false,
        }
    }

    fn retry_after(&self) -> Option<Duration> {
        match self {
            LoadError::Status { retry_after, .. } => *retry_after,
            _ => None,
        }
    }
}

/// Loads templates over HTTPS.
///
/// The URL may come from someone you do not trust: by default only `https`
/// is allowed, and only servers with a public address, so that nobody can
/// read from your own network through you. That holds for redirects as
/// well. The template itself still decides what the mail says.
///
/// Load a template once and keep it, rather than before every message.
///
/// ```no_run
/// use mailo_compose::Loader;
/// # async fn run() -> Result<(), mailo_compose::LoadError> {
/// let template = Loader::new().url("https://example.com/welcome.html").await?;
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct Loader {
    allow_http: bool,
    allow_private: bool,
    pub(crate) max_size: usize,
    pub(crate) timeout: Duration,
    pub(crate) retry: RetryConfig,
    pub(crate) tls: Option<ClientConfig>,
    pub(crate) functions: Functions,
}

impl Default for Loader {
    fn default() -> Self {
        Loader::new()
    }
}

impl Loader {
    /// The defaults: 8 MiB, 10 seconds, 3 retries.
    pub fn new() -> Loader {
        Loader {
            allow_http: false,
            allow_private: false,
            max_size: 8 * 1024 * 1024,
            timeout: Duration::from_secs(10),
            retry: RetryConfig::default(),
            tls: None,
            functions: Functions::new(),
        }
    }

    /// Allow `http://` too. Anyone on the way can then change the mail.
    #[must_use]
    pub fn allow_http(mut self) -> Self {
        self.allow_http = true;
        self
    }

    /// Allow servers on this host and on private networks. Only for URLs
    /// you choose yourself.
    #[must_use]
    pub fn allow_private(mut self) -> Self {
        self.allow_private = true;
        self
    }

    /// The largest template accepted, in bytes.
    #[must_use]
    pub fn max_size(mut self, bytes: usize) -> Self {
        self.max_size = bytes;
        self
    }

    /// The time one attempt may take, redirects included.
    #[must_use]
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// When to try again.
    #[must_use]
    pub fn retry(mut self, retry: RetryConfig) -> Self {
        self.retry = retry;
        self
    }

    /// TLS settings and trusted roots, instead of the system's.
    #[must_use]
    pub fn tls(mut self, tls: ClientConfig) -> Self {
        self.tls = Some(tls);
        self
    }

    /// Functions of your own for the templates to call. Whoever writes a
    /// template can call them with any arguments.
    #[must_use]
    pub fn functions(mut self, functions: Functions) -> Self {
        self.functions = functions;
        self
    }

    pub(crate) fn options(&self) -> Options {
        Options {
            timeout: self.timeout,
            max_body: self.max_size,
            // Give up on a longer one at once.
            max_drain: self.max_size.saturating_add(1),
            tls: self.tls.clone(),
            public_only: !self.allow_private,
            ..Options::default()
        }
    }

    /// Load and parse the template at `url`.
    pub async fn url(&self, url: &str) -> Result<Template, LoadError> {
        retry(&self.retry, async || match timeout(self.timeout, self.fetch(url)).await {
            Ok(r) => r,
            Err(_) => Err(LoadError::Timeout),
        })
        .await
    }

    async fn fetch(&self, url: &str) -> Result<Template, LoadError> {
        let mut url = url.to_owned();
        for _ in 0..=REDIRECTS {
            // `Endpoint` knows the scheme in lower case only.
            if let Some(scheme) = url.find("://").and_then(|i| url.get_mut(..i)) {
                scheme.make_ascii_lowercase();
            }
            let (origin, path, query) = split(&url, self.allow_http)?;
            let ep = Endpoint::parse(origin).map_err(|_| LoadError::Url("the URL is malformed"))?;
            let mut http = HttpClient::new(ep, self.options());
            let path = [path.as_bytes()];
            let req = Request { method: "GET", path: &path, query: query.as_bytes(), headers: &[], body: &[] };
            let r = http.request(&req).await?;
            if !matches!(r.status, 301 | 302 | 303 | 307 | 308) {
                return template(&r, &self.functions);
            }
            url = follow(origin, http.location())?;
        }
        Err(LoadError::Url("the URL redirects too often"))
    }
}

/// The template in a response.
pub(crate) fn template(r: &mailo_http::Reply<'_>, functions: &Functions) -> Result<Template, LoadError> {
    match r.status {
        200 if r.truncated => Err(LoadError::TooLarge),
        200 => {
            let src = std::str::from_utf8(r.body).map_err(|_| LoadError::NotText)?;
            // As an editor on Windows may have saved it.
            Template::parse_with(src.strip_prefix('\u{feff}').unwrap_or(src), functions).map_err(LoadError::Template)
        }
        status => Err(LoadError::Status { status, retry_after: r.retry_after }),
    }
}

/// Scheme and authority, path, and query of `url`.
fn split(url: &str, allow_http: bool) -> Result<(&str, &str, &str), LoadError> {
    let url = url.split('#').next().unwrap_or(url);
    let scheme = match url.split_once("://").map(|(s, _)| s) {
        Some("https") => "https://",
        Some("http") if allow_http => "http://",
        Some("http") => return Err(LoadError::Url("only https URLs are allowed")),
        _ => return Err(LoadError::Url("the URL is not an http or https URL")),
    };
    let host_end =
        url.get(scheme.len()..).and_then(|r| r.find(['/', '?', '\\'])).map_or(url.len(), |i| scheme.len() + i);
    let (origin, rest) = url.split_at_checked(host_end).ok_or(LoadError::Url("the URL is malformed"))?;
    let (path, query) = rest.split_once('?').unwrap_or((rest, ""));
    if !path.is_empty() && !path.starts_with('/') {
        return Err(LoadError::Url("the URL is malformed"));
    }
    Ok((origin, path, query))
}

/// Where a redirect from `origin` leads. Only absolute URLs and paths are
/// understood, which is what servers send.
fn follow(origin: &str, location: &[u8]) -> Result<String, LoadError> {
    let to = std::str::from_utf8(location).map_err(|_| LoadError::Url("the URL redirects to nowhere"))?;
    if let Some(rest) = to.strip_prefix("//") {
        let scheme = origin.split_once("//").map_or("", |(s, _)| s);
        Ok(format!("{scheme}//{rest}"))
    } else if to.starts_with('/') {
        Ok(format!("{origin}{to}"))
    } else if to.contains("://") {
        Ok(to.to_owned())
    } else {
        Err(LoadError::Url("the URL redirects to nowhere"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls() {
        let ok = |u| split(u, true).ok();
        assert_eq!(ok("https://a.b/c/?d=e/f#g"), Some(("https://a.b", "/c/", "d=e/f")));
        assert_eq!(ok("http://a.b:81?x"), Some(("http://a.b:81", "", "x")));
        assert_eq!(ok("https://a.b"), Some(("https://a.b", "", "")));
        for bad in ["", "a.b/c", "file:///etc/passwd", "ftp://a", "https://a.b\\@c/"] {
            assert!(split(bad, true).is_err(), "{bad}");
        }
        assert!(split("http://a.b/", false).is_err());
        // Not a way to hide the host.
        assert!(ok("https://good.com@evil.com/").is_some_and(|(o, ..)| Endpoint::parse(o).is_err()));
    }

    #[test]
    fn redirects() {
        let to = |l: &str| follow("https://a.b:8", l.as_bytes()).ok();
        assert_eq!(to("/x?y").as_deref(), Some("https://a.b:8/x?y"));
        assert_eq!(to("//c/x").as_deref(), Some("https://c/x"));
        assert_eq!(to("http://c/").as_deref(), Some("http://c/"));
        assert_eq!(to("x"), None);
        assert_eq!(to(""), None);
    }
}
