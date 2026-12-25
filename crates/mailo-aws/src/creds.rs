//! The AWS default credential chain, on kinetio and mailo-http.
//!
//! Order, as the AWS SDKs use it:
//!
//! 1. Environment: `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`,
//!    `AWS_SESSION_TOKEN`.
//! 2. Web identity from the environment (`AWS_WEB_IDENTITY_TOKEN_FILE`
//!    and `AWS_ROLE_ARN`: EKS IRSA), through STS
//!    `AssumeRoleWithWebIdentity`.
//! 3. The shared profile (`AWS_PROFILE`, else `default`) from
//!    `~/.aws/credentials` and `~/.aws/config`: static keys,
//!    `credential_process`, `role_arn` with `source_profile`,
//!    `credential_source` or `web_identity_token_file` (STS
//!    `AssumeRole`).
//! 4. Container credentials: `AWS_CONTAINER_CREDENTIALS_RELATIVE_URI`
//!    (ECS) or `AWS_CONTAINER_CREDENTIALS_FULL_URI` with
//!    `AWS_CONTAINER_AUTHORIZATION_TOKEN[_FILE]` (EKS Pod Identity).
//! 5. EC2 instance metadata, IMDSv2 (session token first), unless
//!    `AWS_EC2_METADATA_DISABLED=true`.
//!
//! Credentials are cached and refreshed five minutes before they expire.
//! If a refresh fails while the old ones are still valid, the old ones are
//! used. Every network call has a time limit.

use std::fmt;
use std::time::Duration;

use mailo_http::{Endpoint, HttpClient, Options, Request, push_header};

use crate::sigv4::{self, Signer};
use crate::text;

/// An access key, its secret and, for temporary credentials, a session
/// token and expiry.
#[derive(Clone, PartialEq, Eq)]
pub struct Credentials {
    /// `AKIA...` or `ASIA...`.
    pub access_key_id: String,
    /// The secret key.
    pub secret_access_key: String,
    /// The session token of temporary credentials.
    pub session_token: Option<String>,
    /// When temporary credentials expire (Unix seconds).
    pub expires: Option<i64>,
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("access_key_id", &self.access_key_id)
            .field("session_token", &self.session_token.as_ref().map(|_| "..."))
            .field("expires", &self.expires)
            .finish_non_exhaustive()
    }
}

impl Credentials {
    /// Long-term credentials.
    pub fn new(access_key_id: impl Into<String>, secret_access_key: impl Into<String>) -> Credentials {
        Credentials {
            access_key_id: access_key_id.into(),
            secret_access_key: secret_access_key.into(),
            session_token: None,
            expires: None,
        }
    }

    fn fresh(&self, now: i64, margin: i64) -> bool {
        self.expires.is_none_or(|e| e - margin > now)
    }
}

/// Why no credentials could be had.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// No source in the chain had credentials.
    NotFound,
    /// A source is configured but wrongly (a profile with no keys, an
    /// unknown `credential_source`, a container URI that is not allowed).
    Config(String),
    /// A file could not be read.
    Io(std::io::Error),
    /// A credential endpoint could not be reached.
    Http(mailo_http::Error),
    /// A credential endpoint answered with an error.
    Status {
        /// Which source.
        source: &'static str,
        /// HTTP status.
        status: u16,
        /// The response body, cut to 1 KiB.
        body: String,
    },
    /// A response could not be read.
    Parse(&'static str),
    /// `credential_process` failed.
    Process(String),
    /// A request could not be signed.
    Sign(sigv4::SignError),
}

impl Error {
    /// Whether asking again later may succeed.
    pub fn is_transient(&self) -> bool {
        match self {
            Error::Http(_) => true,
            Error::Status { status, .. } => *status == 429 || *status >= 500,
            _ => false,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::NotFound => f.write_str("no AWS credentials found"),
            Error::Config(m) => write!(f, "AWS configuration: {m}"),
            Error::Io(e) => write!(f, "AWS configuration file: {e}"),
            Error::Http(e) => write!(f, "AWS credential endpoint: {e}"),
            Error::Status { source, status, body } => write!(f, "{source} answered {status}: {body}"),
            Error::Parse(m) => write!(f, "AWS credential response: {m}"),
            Error::Process(m) => write!(f, "credential_process: {m}"),
            Error::Sign(e) => write!(f, "signing: {e}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<mailo_http::Error> for Error {
    fn from(e: mailo_http::Error) -> Self {
        Error::Http(e)
    }
}

/// Where environment variables and files come from; replaceable for
/// tests.
pub trait Env {
    /// An environment variable.
    fn var(&self, name: &str) -> Option<String>;
    /// A whole file.
    fn read(&self, path: &str) -> std::io::Result<String>;
}

/// The process environment and file system.
#[derive(Debug, Clone, Copy, Default)]
pub struct OsEnv;

impl Env for OsEnv {
    fn var(&self, name: &str) -> Option<String> {
        std::env::var(name).ok().filter(|v| !v.is_empty())
    }
    fn read(&self, path: &str) -> std::io::Result<String> {
        std::fs::read_to_string(path)
    }
}

/// Time limits for credential sources.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timeouts {
    /// Instance metadata (short: off EC2 it never answers).
    pub imds: Duration,
    /// Container endpoints and STS.
    pub http: Duration,
    /// `credential_process`.
    pub process: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Timeouts { imds: Duration::from_secs(1), http: Duration::from_secs(5), process: Duration::from_secs(30) }
    }
}

/// Refresh this long before expiry.
const MARGIN: i64 = 300;
/// Deepest `source_profile` chain followed.
const MAX_DEPTH: usize = 4;

/// One profile's settings, from both files.
#[derive(Debug, Default, Clone)]
struct Profile {
    entries: Vec<(String, String)>,
}

impl Profile {
    fn get(&self, k: &str) -> Option<&str> {
        self.entries.iter().rev().find(|(key, _)| key.eq_ignore_ascii_case(k)).map(|(_, v)| v.as_str())
    }
}

/// The credential chain, with its cache. Keep one (per core) and call
/// [`Provider::credentials`] before each signing.
pub struct Provider {
    env: Box<dyn Env>,
    fixed: Option<Credentials>,
    cached: Option<Credentials>,
    timeouts: Timeouts,
    /// Extra trusted roots for HTTPS credential endpoints (tests).
    tls: Option<mailo_http::Options>,
}

impl fmt::Debug for Provider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Provider").field("cached", &self.cached).finish_non_exhaustive()
    }
}

impl Default for Provider {
    fn default() -> Self {
        Provider::chain()
    }
}

/// A one-off HTTP exchange for a credential source.
struct Fetched {
    status: u16,
    body: String,
}

impl Provider {
    /// The default chain over the process environment.
    pub fn chain() -> Provider {
        Provider::with_env(OsEnv)
    }

    /// The default chain over another environment.
    pub fn with_env(env: impl Env + 'static) -> Provider {
        Provider { env: Box::new(env), fixed: None, cached: None, timeouts: Timeouts::default(), tls: None }
    }

    /// Always these credentials.
    pub fn fixed(c: Credentials) -> Provider {
        Provider { fixed: Some(c), ..Provider::chain() }
    }

    /// Change the time limits.
    pub fn set_timeouts(&mut self, t: Timeouts) {
        self.timeouts = t;
    }

    /// HTTP settings (TLS roots) for HTTPS credential endpoints.
    pub fn set_http_options(&mut self, o: mailo_http::Options) {
        self.tls = Some(o);
    }

    /// The region: `AWS_REGION`, `AWS_DEFAULT_REGION`, then the profile's
    /// `region`.
    pub fn region(&self) -> Option<String> {
        if let Some(r) = self.env.var("AWS_REGION").or_else(|| self.env.var("AWS_DEFAULT_REGION")) {
            return Some(r);
        }
        let name = self.profile_name();
        self.profile(&name).ok().flatten().and_then(|p| p.get("region").map(str::to_owned))
    }

    /// Current credentials: the cached ones while they have five minutes
    /// left, otherwise fetched again from the chain.
    pub async fn credentials(&mut self) -> Result<&Credentials, Error> {
        if let Some(c) = &self.fixed {
            return Ok(c);
        }
        let now = mailo_time::now();
        if !self.cached.as_ref().is_some_and(|c| c.fresh(now, MARGIN)) {
            match self.resolve().await {
                Ok(c) => self.cached = Some(c),
                // Keep using credentials that are still valid.
                Err(e) if !self.cached.as_ref().is_some_and(|c| c.fresh(now, 0)) => return Err(e),
                Err(_) => {}
            }
        }
        self.cached.as_ref().ok_or(Error::NotFound)
    }

    /// Forget the cached credentials (after the service rejected them).
    pub fn invalidate(&mut self) {
        self.cached = None;
    }

    fn profile_name(&self) -> String {
        self.env.var("AWS_PROFILE").or_else(|| self.env.var("AWS_DEFAULT_PROFILE")).unwrap_or_else(|| "default".into())
    }

    fn home(&self) -> Option<String> {
        self.env.var("HOME").or_else(|| self.env.var("USERPROFILE"))
    }

    /// The named profile from both files, or `None` if neither has it.
    fn profile(&self, name: &str) -> Result<Option<Profile>, Error> {
        let home = self.home();
        let creds = self
            .env
            .var("AWS_SHARED_CREDENTIALS_FILE")
            .or_else(|| home.as_ref().map(|h| format!("{h}/.aws/credentials")));
        let config = self.env.var("AWS_CONFIG_FILE").or_else(|| home.as_ref().map(|h| format!("{h}/.aws/config")));
        let mut p = Profile::default();
        let mut found = false;
        // The config file names profiles `[profile x]` (but `[default]`);
        // the credentials file `[x]`. The credentials file wins.
        for (path, in_config) in [(config, true), (creds, false)] {
            let Some(path) = path else { continue };
            let text = match self.env.read(&path) {
                Ok(t) => t,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(Error::Io(e)),
            };
            text::ini(&text, |section, k, v| {
                let ok = if in_config {
                    section == name && name == "default"
                        || section
                            .strip_prefix("profile")
                            .is_some_and(|r| r.trim() == name && r.starts_with([' ', '\t']))
                } else {
                    section == name
                };
                if ok {
                    found = true;
                    p.entries.push((k.to_owned(), v.to_owned()));
                }
            });
        }
        Ok(found.then_some(p))
    }

    async fn resolve(&self) -> Result<Credentials, Error> {
        // 1. Environment.
        if let (Some(id), Some(secret)) = (self.env.var("AWS_ACCESS_KEY_ID"), self.env.var("AWS_SECRET_ACCESS_KEY")) {
            return Ok(Credentials {
                access_key_id: id,
                secret_access_key: secret,
                session_token: self.env.var("AWS_SESSION_TOKEN"),
                expires: None,
            });
        }
        // 2. Web identity from the environment.
        if let (Some(file), Some(role)) = (self.env.var("AWS_WEB_IDENTITY_TOKEN_FILE"), self.env.var("AWS_ROLE_ARN")) {
            let session = self.env.var("AWS_ROLE_SESSION_NAME");
            return self.web_identity(&file, &role, session.as_deref(), self.region()).await;
        }
        // 3. The shared profile.
        let name = self.profile_name();
        if let Some(p) = self.profile(&name)? {
            return Box::pin(self.use_profile(&name, &p, 0)).await;
        }
        if self.env.var("AWS_PROFILE").is_some() {
            return Err(Error::Config(format!("profile {name:?} not found")));
        }
        // 4. Container credentials.
        if let Some(c) = self.container().await? {
            return Ok(c);
        }
        // 5. Instance metadata.
        if self.env.var("AWS_EC2_METADATA_DISABLED").is_some_and(|v| v.eq_ignore_ascii_case("true")) {
            return Err(Error::NotFound);
        }
        self.imds().await
    }

    async fn use_profile(&self, name: &str, p: &Profile, depth: usize) -> Result<Credentials, Error> {
        if depth > MAX_DEPTH {
            return Err(Error::Config("source_profile chain too long".into()));
        }
        let region = p.get("region").map(str::to_owned).or_else(|| self.region());
        if let Some(role) = p.get("role_arn") {
            if let Some(file) = p.get("web_identity_token_file") {
                return self.web_identity(file, role, p.get("role_session_name"), region).await;
            }
            let base = if let Some(src) = p.get("source_profile") {
                let sp = if src == name {
                    // A profile may name itself to use its own static keys.
                    Profile { entries: p.entries.iter().filter(|(k, _)| k != "role_arn").cloned().collect() }
                } else {
                    self.profile(src)?.ok_or_else(|| Error::Config(format!("source_profile {src:?} not found")))?
                };
                Box::pin(self.use_profile(src, &sp, depth + 1)).await?
            } else if let Some(cs) = p.get("credential_source") {
                match cs {
                    "Environment" => {
                        let (Some(id), Some(secret)) =
                            (self.env.var("AWS_ACCESS_KEY_ID"), self.env.var("AWS_SECRET_ACCESS_KEY"))
                        else {
                            return Err(Error::Config(
                                "credential_source Environment: no keys in the environment".into(),
                            ));
                        };
                        Credentials {
                            access_key_id: id,
                            secret_access_key: secret,
                            session_token: self.env.var("AWS_SESSION_TOKEN"),
                            expires: None,
                        }
                    }
                    "Ec2InstanceMetadata" => self.imds().await?,
                    "EcsContainer" => self.container().await?.ok_or(Error::NotFound)?,
                    other => return Err(Error::Config(format!("unknown credential_source {other:?}"))),
                }
            } else {
                return Err(Error::Config(format!("profile {name:?} has role_arn but no source")));
            };
            return self.assume_role(&base, role, p, region).await;
        }
        if let (Some(id), Some(secret)) = (p.get("aws_access_key_id"), p.get("aws_secret_access_key")) {
            return Ok(Credentials {
                access_key_id: id.to_owned(),
                secret_access_key: secret.to_owned(),
                session_token: p.get("aws_session_token").map(str::to_owned),
                expires: None,
            });
        }
        if let Some(cmd) = p.get("credential_process") {
            return self.process(cmd).await;
        }
        if p.get("sso_session").is_some() || p.get("sso_start_url").is_some() {
            return Err(Error::Config(format!(
                "profile {name:?} uses IAM Identity Center (SSO), which is not supported yet"
            )));
        }
        Err(Error::Config(format!("profile {name:?} has no credentials")))
    }

    fn opts(&self, t: Duration) -> Options {
        let mut o = self.tls.clone().unwrap_or_default();
        o.timeout = t;
        o.max_body = 64 * 1024;
        o
    }

    async fn fetch(&self, url: &str, method: &str, headers: &[u8], body: &[u8], t: Duration) -> Result<Fetched, Error> {
        // Scheme and authority make the endpoint; the path goes as it is
        // (a trailing `/` matters to instance metadata).
        let (base, path) = split_url(url);
        let ep = Endpoint::parse(base).map_err(Error::Http)?;
        let mut c = HttpClient::new(ep, self.opts(t));
        let hs: [&[u8]; 1] = [headers];
        let ps: [&[u8]; 1] = [path.as_bytes()];
        let r = c.request(&Request { method, path: &ps, query: &[], headers: &hs, body }).await?;
        let cut = r.body.get(..1024).unwrap_or(r.body);
        Ok(Fetched {
            status: r.status,
            body: String::from_utf8_lossy(if r.status < 300 { r.body } else { cut }).into_owned(),
        })
    }

    async fn web_identity(
        &self,
        file: &str,
        role: &str,
        session: Option<&str>,
        region: Option<String>,
    ) -> Result<Credentials, Error> {
        let token = self.env.read(file).map_err(Error::Io)?;
        let mut form = Vec::new();
        form.extend_from_slice(b"Action=AssumeRoleWithWebIdentity&Version=2011-06-15&RoleArn=");
        sigv4::uri_encode(role.as_bytes(), &mut form);
        form.extend_from_slice(b"&RoleSessionName=");
        let default = format!("mailo-{}", mailo_time::now());
        sigv4::uri_encode(session.unwrap_or(&default).as_bytes(), &mut form);
        form.extend_from_slice(b"&WebIdentityToken=");
        sigv4::uri_encode(token.trim().as_bytes(), &mut form);
        let url = self.sts_url(region.as_deref());
        let mut h = Vec::new();
        push_header(&mut h, "Content-Type", b"application/x-www-form-urlencoded").map_err(Error::Http)?;
        let r = self.fetch(&url, "POST", &h, &form, self.timeouts.http).await?;
        sts_credentials("sts AssumeRoleWithWebIdentity", r)
    }

    async fn assume_role(
        &self,
        base: &Credentials,
        role: &str,
        p: &Profile,
        region: Option<String>,
    ) -> Result<Credentials, Error> {
        let mut form = Vec::new();
        form.extend_from_slice(b"Action=AssumeRole&Version=2011-06-15&RoleArn=");
        sigv4::uri_encode(role.as_bytes(), &mut form);
        form.extend_from_slice(b"&RoleSessionName=");
        let default = format!("mailo-{}", mailo_time::now());
        sigv4::uri_encode(p.get("role_session_name").unwrap_or(&default).as_bytes(), &mut form);
        if let Some(x) = p.get("external_id") {
            form.extend_from_slice(b"&ExternalId=");
            sigv4::uri_encode(x.as_bytes(), &mut form);
        }
        if let Some(d) = p.get("duration_seconds") {
            form.extend_from_slice(b"&DurationSeconds=");
            sigv4::uri_encode(d.as_bytes(), &mut form);
        }
        let region = region.unwrap_or_else(|| "us-east-1".into());
        let url = self.sts_url(Some(&region));
        let (root, path) = split_url(&url);
        let ep = Endpoint::parse(root).map_err(Error::Http)?;
        let host = ep.authority();
        let ct: &[u8] = b"application/x-www-form-urlencoded";
        let mut h = Vec::new();
        push_header(&mut h, "Content-Type", ct).map_err(Error::Http)?;
        let mut signer = Signer::new(&region, "sts");
        let req = sigv4::Request {
            method: "POST",
            host: &host,
            path: if path.is_empty() { "/" } else { path },
            query: "",
            headers: &[("content-type", ct)],
            payload: &form,
        };
        signer.sign(base, mailo_time::now(), &req, &mut h).map_err(Error::Sign)?;
        let r = self.fetch(&url, "POST", &h, &form, self.timeouts.http).await?;
        sts_credentials("sts AssumeRole", r)
    }

    fn sts_url(&self, region: Option<&str>) -> String {
        if let Some(u) = self.env.var("AWS_ENDPOINT_URL_STS").or_else(|| self.env.var("AWS_ENDPOINT_URL")) {
            return u;
        }
        match region {
            Some(r) => format!("https://sts.{r}.amazonaws.com/"),
            None => "https://sts.amazonaws.com/".into(),
        }
    }

    async fn container(&self) -> Result<Option<Credentials>, Error> {
        let url = if let Some(rel) = self.env.var("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI") {
            format!("http://169.254.170.2{rel}")
        } else if let Some(full) = self.env.var("AWS_CONTAINER_CREDENTIALS_FULL_URI") {
            if !container_uri_allowed(&full) {
                return Err(Error::Config(format!(
                    "container credentials URI {full:?} is not HTTPS or a local address"
                )));
            }
            full
        } else {
            return Ok(None);
        };
        let mut h = Vec::new();
        let token = match self.env.var("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE") {
            Some(f) => Some(self.env.read(&f).map_err(Error::Io)?.trim().to_owned()),
            None => self.env.var("AWS_CONTAINER_AUTHORIZATION_TOKEN"),
        };
        if let Some(t) = token {
            push_header(&mut h, "Authorization", t.as_bytes()).map_err(Error::Http)?;
        }
        let r = self.fetch(&url, "GET", &h, b"", self.timeouts.http).await?;
        json_credentials("container credentials", r).map(Some)
    }

    async fn imds(&self) -> Result<Credentials, Error> {
        let base = self.env.var("AWS_EC2_METADATA_SERVICE_ENDPOINT").unwrap_or_else(|| "http://169.254.169.254".into());
        let base = base.trim_end_matches('/');
        let t = self.timeouts.imds;
        let mut h = Vec::new();
        push_header(&mut h, "X-aws-ec2-metadata-token-ttl-seconds", b"21600").map_err(Error::Http)?;
        let r = self.fetch(&format!("{base}/latest/api/token"), "PUT", &h, b"", t).await?;
        if r.status != 200 {
            return Err(Error::Status { source: "instance metadata token", status: r.status, body: r.body });
        }
        h.clear();
        push_header(&mut h, "X-aws-ec2-metadata-token", r.body.trim().as_bytes()).map_err(Error::Http)?;
        let r = self.fetch(&format!("{base}/latest/meta-data/iam/security-credentials/"), "GET", &h, b"", t).await?;
        if r.status == 404 {
            return Err(Error::NotFound);
        }
        if r.status != 200 {
            return Err(Error::Status { source: "instance metadata", status: r.status, body: r.body });
        }
        let role = r.body.lines().next().unwrap_or("").trim().to_owned();
        if role.is_empty() || !role.bytes().all(|c| c.is_ascii_alphanumeric() || b"+=,.@_-".contains(&c)) {
            return Err(Error::Parse("instance metadata role name"));
        }
        let r =
            self.fetch(&format!("{base}/latest/meta-data/iam/security-credentials/{role}"), "GET", &h, b"", t).await?;
        json_credentials("instance metadata", r)
    }

    async fn process(&self, cmd: &str) -> Result<Credentials, Error> {
        let cmd = cmd.to_owned();
        let limit = self.timeouts.process;
        let out = kinetio::spawn_blocking(move || run_process(&cmd, limit)).await?;
        if !out.contains("\"Version\"") {
            return Err(Error::Process("output has no Version".into()));
        }
        let get = |k| text::json_str(&out, k);
        let (Some(id), Some(secret)) = (get("AccessKeyId"), get("SecretAccessKey")) else {
            return Err(Error::Process("output has no AccessKeyId or SecretAccessKey".into()));
        };
        let expires = match get("Expiration") {
            Some(e) => Some(text::iso8601(&e).ok_or(Error::Parse("credential_process Expiration"))?),
            None => None,
        };
        Ok(Credentials { access_key_id: id, secret_access_key: secret, session_token: get("SessionToken"), expires })
    }
}

/// `scheme://authority` and the path (possibly empty) of `url`.
fn split_url(url: &str) -> (&str, &str) {
    let after = url.find("://").map_or(0, |i| i + 3);
    let split = url.get(after..).and_then(|r| r.find('/')).map_or(url.len(), |i| after + i);
    (url.get(..split).unwrap_or(url), url.get(split..).unwrap_or(""))
}

/// Run `cmd` through the shell, waiting at most `limit`; the child is
/// killed past it.
fn run_process(cmd: &str, limit: Duration) -> Result<String, Error> {
    use std::io::Read;
    use std::process::{Command, Stdio};
    let mut c = if cfg!(windows) {
        let mut c = Command::new("cmd");
        c.arg("/C").arg(cmd);
        c
    } else {
        let mut c = Command::new("sh");
        c.arg("-c").arg(cmd);
        c
    };
    let mut child = c
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| Error::Process(e.to_string()))?;
    let start = std::time::Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) if start.elapsed() < limit => std::thread::sleep(Duration::from_millis(10)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(Error::Process("timed out".into()));
            }
            Err(e) => return Err(Error::Process(e.to_string())),
        }
    };
    let mut out = String::new();
    if let Some(mut o) = child.stdout.take() {
        o.by_ref().take(64 * 1024).read_to_string(&mut out).map_err(|e| Error::Process(e.to_string()))?;
    }
    if !status.success() {
        return Err(Error::Process(format!("exited with {status}")));
    }
    Ok(out)
}

/// Whether a full container-credentials URI may be used: HTTPS, or HTTP
/// to a loopback address or the ECS/EKS link-local hosts.
fn container_uri_allowed(u: &str) -> bool {
    if u.starts_with("https://") {
        return true;
    }
    let Some(rest) = u.strip_prefix("http://") else { return false };
    let auth = rest.split('/').next().unwrap_or("");
    let host = match auth.rsplit_once(':') {
        Some((h, p)) if p.bytes().all(|c| c.is_ascii_digit()) && !h.is_empty() => h,
        _ => auth,
    };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if host == "localhost"
        || host == "169.254.170.2"
        || host == "169.254.170.23"
        || host.eq_ignore_ascii_case("fd00:ec2::23")
    {
        return true;
    }
    match host.parse::<std::net::IpAddr>() {
        Ok(ip) => ip.is_loopback(),
        Err(_) => false,
    }
}

fn sts_credentials(source: &'static str, r: Fetched) -> Result<Credentials, Error> {
    if r.status != 200 {
        let body: String = r.body.chars().take(1024).collect();
        return Err(Error::Status { source, status: r.status, body });
    }
    let get = |t| text::xml_tag(&r.body, t);
    let (Some(id), Some(secret)) = (get("AccessKeyId"), get("SecretAccessKey")) else {
        return Err(Error::Parse("STS response has no credentials"));
    };
    let expires = get("Expiration").and_then(|e| text::iso8601(&e));
    Ok(Credentials { access_key_id: id, secret_access_key: secret, session_token: get("SessionToken"), expires })
}

fn json_credentials(source: &'static str, r: Fetched) -> Result<Credentials, Error> {
    if r.status != 200 {
        return Err(Error::Status { source, status: r.status, body: r.body });
    }
    let get = |k| text::json_str(&r.body, k);
    if let Some(code) = get("Code").filter(|c| c != "Success") {
        return Err(Error::Status { source, status: 200, body: code });
    }
    let (Some(id), Some(secret)) = (get("AccessKeyId"), get("SecretAccessKey")) else {
        return Err(Error::Parse("response has no AccessKeyId or SecretAccessKey"));
    };
    let expires = get("Expiration").and_then(|e| text::iso8601(&e));
    Ok(Credentials {
        access_key_id: id,
        secret_access_key: secret,
        session_token: get("Token").or_else(|| get("SessionToken")),
        expires,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn container_uris() {
        assert!(container_uri_allowed("https://example.com/creds"));
        assert!(container_uri_allowed("http://127.0.0.1:8080/x"));
        assert!(container_uri_allowed("http://[::1]/x"));
        assert!(container_uri_allowed("http://169.254.170.23/v1/credentials"));
        assert!(container_uri_allowed("http://[fd00:ec2::23]/v1/credentials"));
        assert!(!container_uri_allowed("http://10.0.0.1/x"));
        assert!(!container_uri_allowed("http://evil.example.com/x"));
        assert!(!container_uri_allowed("file:///etc/passwd"));
    }
}
