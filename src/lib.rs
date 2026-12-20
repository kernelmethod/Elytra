//! Elytra's library half. The binary in `main.rs` only parses the command line.

// A panic is how a test fails.
#![cfg_attr(
    test,
    allow(
        clippy::arithmetic_side_effects,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::string_slice,
        clippy::unwrap_used,
    )
)]

pub mod auth;
pub mod config;
pub mod daemon;
pub mod doctor;
pub mod environment;
mod files;
pub mod http;
pub mod manager;
pub mod mcp;
pub mod proxy;
pub mod runtime;
