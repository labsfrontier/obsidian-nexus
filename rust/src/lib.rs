#![forbid(unsafe_code)]
//! `obsidian-core` — High-assurance Rust core engine of **`obsidian-nexus`**.
//!
//! 100% defensive Digital-Twin cyber-range simulation, autonomous Blue-Team detection
//! and SOAR engine, Attack-Graph Min-Cut choke-point hardening solver, RFC 6962
//! BLAKE3 + Ed25519 cryptographic forensic vault, Axum HTTP/SSE API, and Ratatui TUI.
//!
//! # Quick Start Example
//! ```
//! use obsidian_core::model::WargameRequest;
//! use obsidian_core::purple::ObsidianEngine;
//!
//! let mut engine = ObsidianEngine::new(Some(2026))?;
//! let report = engine.run_wargame(&WargameRequest {
//!     campaign_ids: Vec::new(),
//!     seed: 2026,
//!     max_cuts: 4,
//! })?;
//! assert_eq!(report.post_hardening.crown_jewels_compromised, 0);
//! assert!(report.vault_verify.valid);
//! # Ok::<(), obsidian_core::error::NexusError>(())
//! ```

pub mod api;
pub mod blue_detect;
pub mod blue_soar;
pub mod error;
pub mod graph;
pub mod model;
pub mod purple;
pub mod red_sim;
pub mod tui;
pub mod vault;
