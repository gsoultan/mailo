//! Template engine. Building our own means we can keep Go template syntax ({{.Name}}, pipelines, if/range/with/define/template, custom funcs), so users' templates keep working. HTML mode escapes every action's output (full context-aware escaping like Go's html/template is a larger, later step). Loaders: string, URL (kinetio-http), S3 (mailo-aws)
//!
//! Not built yet: this crate reserves its place in the workspace. See the
//! porting plan for scope.
#![forbid(unsafe_code)]
#![cfg_attr(not(test), no_std)]
