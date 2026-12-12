pub mod arena;
pub mod artifact;
pub mod compute;
pub mod daemon;
pub mod db;
pub mod economy;
pub mod execution;
pub mod ffi;
pub mod ffi_jni;
pub mod hardware;
pub mod iam;
pub mod js;
pub mod mesh;
pub mod observability;
pub mod ops;
pub mod registry;
pub mod runtime;
pub mod security;
#[cfg(feature = "ops-shell")]
pub mod shell;
pub mod storage;
pub mod ux;

#[cfg(feature = "ops-shell")]
use nu_protocol::shell_error::generic::GenericError;
#[cfg(feature = "ops-shell")]
use nu_protocol::{ShellError, Span};
#[cfg(feature = "ops-shell")]
use std::borrow::Cow;

/// Shared helper to construct a `ShellError::Generic` across Nexus-IO shell modules.
#[cfg(feature = "ops-shell")]
pub fn shell_err(
    title: impl Into<Cow<'static, str>>,
    msg: impl Into<Cow<'static, str>>,
    span: Option<Span>,
    help: Option<Cow<'static, str>>,
) -> ShellError {
    let mut err = match span {
        Some(s) => GenericError::new(title, msg, s),
        None => GenericError::new_internal(title, msg),
    };
    if let Some(h) = help {
        err = err.with_help(h);
    }
    ShellError::Generic(err)
}
