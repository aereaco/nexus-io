pub mod cell;
#[cfg(feature = "ops-shell")]
pub mod command;
pub mod transformer;

#[cfg(feature = "ops-shell")]
mod client {
    use nu_protocol::shell_error::generic::GenericError;
    use nu_protocol::{ShellError, Span, Value as NuValue};
    use std::sync::Arc;

    #[derive(Clone)]
    pub struct JsClient;

    impl JsClient {
        pub fn new(_db: Arc<crate::db::Database>) -> Self {
            Self
        }

        pub fn oneshot_async_blocking(
            _code: String,
            _db: Option<Arc<crate::db::Database>>,
            span: Span,
        ) -> Result<NuValue, ShellError> {
            Err(ShellError::Generic(GenericError::new(
                "Wasmtime-only runtime",
                "Nexus-IO uses Wasmtime as its sole guest runtime; deploy JS/TS via Wasm cells (`POST /cells/_runtimes/pull` + cell deployment).",
                span,
            )))
        }

        pub fn execute(&self, code: String, span: Span) -> Result<NuValue, ShellError> {
            Self::oneshot_async_blocking(code, None, span)
        }

        pub fn eval(&self, code: String) -> Result<NuValue, ShellError> {
            self.execute(code, Span::unknown())
        }
    }
}

#[cfg(feature = "ops-shell")]
pub use client::JsClient;
