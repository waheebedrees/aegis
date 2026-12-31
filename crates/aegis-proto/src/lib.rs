//! aegis-proto
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
    )
)]

pub mod codec;
///  frame wire
pub mod frame;

pub mod config;
pub mod proto;
pub mod session;
pub mod stream;
