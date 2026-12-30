//! aegis-types
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
    )
)]

/// Error types for `aegis-types`.
pub mod error;
// pub mod canonical;

pub use error::{AegisError, ErrorCode, ErrorDetail};
