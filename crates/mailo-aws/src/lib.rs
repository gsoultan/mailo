//! SigV4 signer (canonical request, HMAC key chain, payload hash), the full AWS default credential chain on kinetio-http, no Tokio: static, env vars, ~/.aws/credentials + config profiles (INI), credential_process, assume-role (role_arn + source_profile, STS AssumeRole), web identity (AWS_WEB_IDENTITY_TOKEN_FILE, EKS IRSA), ECS/EKS Pod Identity container credentials, IAM Identity Center (SSO) token cache, EC2 IMDSv2; cached with refresh before expiry, SES v2 SendEmail (raw), GetAccount ping, S3 GetObject (virtual-host and path style)
//!
//! Not built yet: this crate reserves its place in the workspace. See the
//! porting plan for scope.
#![forbid(unsafe_code)]
#![cfg_attr(not(test), no_std)]
