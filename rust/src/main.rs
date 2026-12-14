#![forbid(unsafe_code)]
//! CLI entrypoint for `obsidian-core` (`serve`, `wargame`, `tui`, `tui-preview`, `verify-vault`).

use std::process::ExitCode;

use clap::{Parser, Subcommand};

use obsidian_core::api;
use obsidian_core::error::Result;
use obsidian_core::model::{WargameReport, WargameRequest, AUTHOR_NAME, ENGINE_NAME};
use obsidian_core::purple::ObsidianEngine;
use obsidian_core::tui::{render_warroom_snapshot, run_interactive_tui};

#[derive(Debug, Parser)]
#[command(
    name = "obsidian-core",
    version,
    author = "LIMITLESS (Barbu Mario-Mihael)",
    about = "Obsidian-Nexus Digital-Twin Cyber-Range, Blue-Team SOAR, Min-Cut Solver & Vault"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Start the Axum HTTP/SSE IPC engine server.
    Serve {
        /// Bind address (`127.0.0.1:0` selects an ephemeral loopback port).
        #[arg(long, default_value = "127.0.0.1:9090")]
        bind: String,

        /// Optional deterministic seed for the vault signing key (omit for OS CSPRNG).
        #[arg(long)]
        vault_seed: Option<u64>,
    },

    /// Execute the full 3-phase Closed-Loop Purple-Team War-Game.
    Wargame {
        /// Deterministic PRNG seed for synthetic Red-Team campaigns.
        #[arg(long, default_value_t = 2026)]
        seed: u64,

        /// Maximum number of choke-point edges for the Min-Cut hardening solver.
        #[arg(long, default_value_t = 4)]
        max_cuts: usize,

        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },

    /// Launch the interactive Ratatui + Termion terminal War-Room dashboard.
    Tui {
        /// Deterministic PRNG seed for War-Game invocations inside the TUI.
        #[arg(long, default_value_t = 2026)]
        seed: u64,
    },

    /// Render a headless War-Room TUI snapshot after running a closed-loop War-Game.
    TuiPreview {
        /// Deterministic PRNG seed for the War-Game run.
        #[arg(long, default_value_t = 2026)]
        seed: u64,

        /// Viewport width in terminal columns.
        #[arg(long, default_value_t = 110)]
        width: u16,

        /// Viewport height in terminal rows.
        #[arg(long, default_value_t = 28)]
        height: u16,
    },

    /// Run a War-Game and print full cryptographic BLAKE3 + Ed25519 vault verification.
    VerifyVault {
        /// Deterministic PRNG seed for the vault and War-Game run.
        #[arg(long, default_value_t = 2026)]
        seed: u64,

        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .init();

    let cli = Cli::parse();
    match run(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Commands::Serve { bind, vault_seed } => {
            let engine = ObsidianEngine::new(vault_seed)?;
            api::serve(&bind, engine).await
        }
        Commands::Wargame {
            seed,
            max_cuts,
            json,
        } => {
            let mut engine = ObsidianEngine::new(Some(seed))?;
            let report = engine.run_wargame(&WargameRequest {
                campaign_ids: Vec::new(),
                seed,
                max_cuts,
            })?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print_wargame_summary(&report);
            }
            Ok(())
        }
        Commands::Tui { seed } => {
            let mut engine = ObsidianEngine::new(Some(seed))?;
            let _ = engine.run_wargame(&WargameRequest {
                campaign_ids: Vec::new(),
                seed,
                max_cuts: 4,
            })?;
            run_interactive_tui(&mut engine, seed)
        }
        Commands::TuiPreview {
            seed,
            width,
            height,
        } => {
            let mut engine = ObsidianEngine::new(Some(seed))?;
            let _ = engine.run_wargame(&WargameRequest {
                campaign_ids: Vec::new(),
                seed,
                max_cuts: 4,
            })?;
            let snapshot = render_warroom_snapshot(&engine, width, height)?;
            print!("{snapshot}");
            Ok(())
        }
        Commands::VerifyVault { seed, json } => {
            let mut engine = ObsidianEngine::new(Some(seed))?;
            let _ = engine.run_wargame(&WargameRequest {
                campaign_ids: Vec::new(),
                seed,
                max_cuts: 4,
            })?;
            let verify = engine.verify_vault();
            if json {
                println!("{}", serde_json::to_string_pretty(&verify)?);
            } else {
                println!(
                    "{ENGINE_NAME} Cryptographic Vault Verification ({AUTHOR_NAME})\n\
                     Valid:              {}\n\
                     Entries:            {}\n\
                     Inclusion Proofs:   {}\n\
                     Consistency Proofs: {}\n\
                     Hash / Signature:   {} / {}\n\
                     Merkle Root:        {}\n\
                     Public Key:         {}\n\
                     Detail:             {}",
                    verify.valid,
                    verify.entry_count,
                    verify.inclusion_proofs_checked,
                    verify.consistency_proofs_checked,
                    verify.hash_algorithm,
                    verify.signature_algorithm,
                    verify.root_hash_hex,
                    verify.public_key_hex,
                    verify.detail,
                );
            }
            Ok(())
        }
    }
}

fn print_wargame_summary(report: &WargameReport) {
    println!("=========================================================================");
    println!("  OBSIDIAN-NEXUS // CLOSED-LOOP PURPLE-TEAM WAR-GAME ({AUTHOR_NAME})");
    println!("=========================================================================");
    println!(
        "  Seed: {} | Campaigns: {}",
        report.seed,
        report.campaigns_run.join(", ")
    );
    println!(
        "  Phase 1 Baseline:       Score {:5.1} | Det {:5.1}% | Prev {:5.1}% \
         | Blast {:2} | Crown Jewels: {}",
        report.baseline.defense_score,
        report.baseline.detection_rate_pct,
        report.baseline.prevention_rate_pct,
        report.baseline.blast_radius,
        report.baseline.crown_jewels_compromised,
    );
    println!(
        "  Phase 2 Hardening:      Strategy={} | Cuts=[{}] | Paths {}->{} \
         | Reachable Jewels {}->{}",
        report.hardening.solver_strategy,
        report.hardening.choke_point_edges.join(", "),
        report.hardening.before_attack_paths,
        report.hardening.after_attack_paths,
        report.hardening.before_reachable_crown_jewels,
        report.hardening.after_reachable_crown_jewels,
    );
    println!(
        "  Phase 2 Auto-Rules:     {} synthesized ({})",
        report.synthesized_rules.len(),
        report
            .synthesized_rules
            .iter()
            .map(|r| r.id.as_str())
            .collect::<Vec<_>>()
            .join(", "),
    );
    println!(
        "  Phase 3 Post-Hardening: Score {:5.1} | Det {:5.1}% | Prev {:5.1}% \
         | Blast {:2} | Crown Jewels: {}",
        report.post_hardening.defense_score,
        report.post_hardening.detection_rate_pct,
        report.post_hardening.prevention_rate_pct,
        report.post_hardening.blast_radius,
        report.post_hardening.crown_jewels_compromised,
    );
    println!(
        "  Deltas:                 Score {:+.1} | Det {:+.1}% | Prev {:+.1}% \
         | Blast Reduction: -{}",
        report.score_delta,
        report.detection_delta_pct,
        report.prevention_delta_pct,
        report.blast_radius_reduction,
    );
    println!(
        "  Crypto Vault:           valid={} | entries={} | root={}",
        report.vault_verify.valid,
        report.vault_entries,
        &report.vault_root_hex[..16.min(report.vault_root_hex.len())],
    );
    println!("=========================================================================");
}
