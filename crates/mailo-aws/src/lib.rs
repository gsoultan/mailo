//! AWS for mailo, on kinetio: Signature Version 4 and the default
//! credential chain, without the AWS SDK (which needs Tokio).
//!
//! * [`sigv4::Signer`]: signs a request (canonical request, string to
//!   sign, cached HMAC key chain) and writes the `X-Amz-Date`,
//!   `X-Amz-Security-Token` and `Authorization` header lines. Nothing is
//!   allocated once it is warm.
//! * [`Provider`]: the credential chain the AWS SDKs use (environment,
//!   web identity, shared profiles with `credential_process` and
//!   assume-role, ECS/EKS container credentials, EC2 IMDSv2), cached and
//!   refreshed before expiry.
//!
//! The SES sender built on these is `mailo_providers::ses`.
#![forbid(unsafe_code)]

mod creds;
pub mod sigv4;
mod text;

pub use creds::{Credentials, Env, Error, OsEnv, Provider, Timeouts};
pub use sigv4::Signer;

#[doc(hidden)]
pub mod __text {
    //! Readers exposed for the fuzz test.
    pub use crate::text::{iso8601, json_str, xml_tag};
}
