//! Templates from Amazon S3.

use std::fmt;

use mailo_aws::sigv4::{self, payload_hash, uri_encode};
use mailo_aws::{Provider, Signer};
use mailo_http::{Endpoint, HttpClient, Request, push_header};
use mailo_send::retry;

use crate::load::template;
use crate::{LoadError, Loader, Template};

/// Loads templates from S3, or from a store that speaks its protocol.
///
/// Requests are signed with the credentials the [`Provider`] finds:
/// environment, profile, or the role of the container or instance.
///
/// ```no_run
/// use mailo_aws::Provider;
/// use mailo_compose::{Loader, S3};
/// # async fn run() -> Result<(), mailo_compose::LoadError> {
/// let mut s3 = S3::new("eu-central-1", Provider::chain());
/// let template = s3.load("my-templates", "mail/welcome.html").await?;
///
/// // MinIO, Ceph, R2 and the like.
/// let keys = Provider::fixed(mailo_aws::Credentials::new("id", "secret"));
/// let mut store = S3::new("us-east-1", keys).endpoint("https://minio.internal:9000");
/// # Ok(())
/// # }
/// ```
pub struct S3 {
    signer: Signer,
    provider: Provider,
    endpoint: Option<String>,
    loader: Loader,
    /// Kept for the next load from the same place.
    http: Option<HttpClient>,
}

impl fmt::Debug for S3 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3")
            .field("region", &self.signer.region())
            .field("endpoint", &self.endpoint)
            .finish_non_exhaustive()
    }
}

impl S3 {
    /// Buckets in `region`; if empty, the one in `AWS_REGION` or the
    /// profile.
    pub fn new(region: &str, provider: Provider) -> S3 {
        let region = if region.is_empty() { provider.region().unwrap_or_default() } else { region.to_owned() };
        S3 { signer: Signer::new(&region, "s3"), provider, endpoint: None, loader: Loader::new(), http: None }
    }

    /// Use the server at this base URL instead of Amazon's. Buckets become
    /// the first part of the path. It is a server you chose, so `http` and
    /// private addresses are fine.
    #[must_use]
    pub fn endpoint(mut self, url: &str) -> Self {
        self.endpoint = Some(url.to_owned());
        self
    }

    /// Take the limits, retries, TLS settings and functions from `loader`.
    #[must_use]
    pub fn limits(mut self, loader: Loader) -> Self {
        self.loader = loader;
        self
    }

    /// Load and parse the template at `key` in `bucket`.
    pub async fn load(&mut self, bucket: &str, key: &str) -> Result<Template, LoadError> {
        let cfg = self.loader.retry;
        let mut renewed = false;
        retry(&cfg, async || {
            loop {
                match self.get(bucket, key).await {
                    // The credentials may have been replaced before their time.
                    Err(LoadError::Status { status: 401 | 403, .. }) if !renewed => {
                        renewed = true;
                        self.provider.invalidate();
                    }
                    r => return r,
                }
            }
        })
        .await
    }

    async fn get(&mut self, bucket: &str, key: &str) -> Result<Template, LoadError> {
        let label = |s: &str, more: &[u8]| {
            !s.is_empty() && s.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || more.contains(&c))
        };
        if !label(bucket, b"-._") || bucket.len() > 63 || !label(self.signer.region(), b"-") {
            return Err(LoadError::Url("the bucket or region name is not valid"));
        }
        if key.is_empty() {
            return Err(LoadError::Url("the key is empty"));
        }
        let mut path = Vec::new();
        let base = match &self.endpoint {
            Some(e) => e.clone(),
            None => {
                let region = self.signer.region();
                let cn = if region.starts_with("cn-") { ".cn" } else { "" };
                // The certificate covers one name before `s3`.
                if bucket.contains('.') {
                    format!("https://s3.{region}.amazonaws.com{cn}")
                } else {
                    format!("https://{bucket}.s3.{region}.amazonaws.com{cn}")
                }
            }
        };
        let ep = Endpoint::parse(&base).map_err(|_| LoadError::Url("the endpoint is malformed"))?;
        if self.endpoint.is_some() || bucket.contains('.') {
            path.push(b'/');
            path.extend_from_slice(bucket.as_bytes());
        }
        for part in key.split('/') {
            path.push(b'/');
            uri_encode(part.as_bytes(), &mut path);
        }

        let transient = |e: &mailo_aws::Error| e.is_transient();
        let creds = self.provider.credentials().await.map_err(|e| {
            let t = transient(&e);
            LoadError::Credentials(Box::new(e), t)
        })?;
        let mut hash = Vec::with_capacity(64);
        payload_hash(b"", &mut hash);
        let mut signed = ep.prefix().as_bytes().to_vec();
        signed.extend_from_slice(&path);
        let mut headers = Vec::with_capacity(512);
        push_header(&mut headers, "x-amz-content-sha256", &hash)?;
        let req = sigv4::Request {
            method: "GET",
            host: &ep.authority(),
            path: std::str::from_utf8(&signed).unwrap_or_default(),
            query: "",
            headers: &[("x-amz-content-sha256", &hash)],
            payload: b"",
        };
        self.signer
            .sign(creds, mailo_time::now(), &req, &mut headers)
            .map_err(|e| LoadError::Credentials(Box::new(e), false))?;

        if self.http.as_ref().is_none_or(|h| *h.endpoint() != ep) {
            // The endpoint is the caller's own choice.
            let options = mailo_http::Options { public_only: false, ..self.loader.options() };
            self.http = Some(HttpClient::new(ep, options));
        }
        let Some(http) = &mut self.http else { return Err(LoadError::Timeout) };
        let r = http
            .request(&Request { method: "GET", path: &[&path], query: &[], headers: &[&headers], body: &[] })
            .await?;
        template(&r, &self.loader.functions)
    }
}
