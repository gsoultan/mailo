//! Our own span + metric hook traits that every sender/receiver calls. Users bridge them to OpenTelemetry in their app. Optional later: an OTLP/HTTP exporter on kinetio-http + kinetio-http-protobuf
//!
//! Not built yet: this crate reserves its place in the workspace. See the
//! porting plan for scope.
#![forbid(unsafe_code)]
#![cfg_attr(not(test), no_std)]
