![OBSIDIAN-NEXUS Emblem](assets/emblem.jpg)

# OBSIDIAN-NEXUS

**Author:** LIMITLESS (Barbu Mario-Mihael)

**Polyglot Rust + Go Full-Spectrum Red/Blue/Purple-Team Digital-Twin Cyber-Range, Autonomous Detection/SOAR Engine, Attack-Graph Min-Cut Hardening Solver, Cryptographic BLAKE3/Ed25519 Evidence Vault & Interactive Dark-Ops Web War-Room.**

> **100% Defensive Digital-Twin Scope:** `obsidian-nexus` is built exclusively for defensive cyber-defense engineering, Purple-Team posture validation, detection-rule engineering, and attack-graph hardening. All Red-Team adversary emulation operates strictly on an **in-memory Digital-Twin network graph** and synthetic telemetry events — **zero real exploits, zero malware, and zero external host or network attacks**.

---

## Polyglot Rust + Go Architecture

`obsidian-nexus` separates high-assurance cryptographic/graph computation (**Rust `obsidian-core`**) from concurrent orchestration, process supervision, reporting, and the embedded air-gapped Web War-Room (**zero-dependency Go `obsidian-ctl`**) across a typed loopback HTTP/JSON + unbuffered Server-Sent Events (SSE) IPC boundary (full spec in [`proto/protocol.md`](proto/protocol.md)):

```text
  Browser / Operator CLI
         │
         ▼
  +------------------------------------------------------------------------------------+
  |  Go Control Plane :: `obsidian-ctl`  (go/ — 0 external deps, CGO_ENABLED=0)        |
  |                                                                                    |
  |  +----------------------------------+  +----------------------------------------+  |
  |  | Embedded Dark-Ops Web War-Room   |  | Concurrent Purple-Team Orchestrator    |  |
  |  | (//go:embed static/*, zero-CDN,  |  | - EngineProcess supervisor (stderr     |  |
  |  |  zero-innerHTML XSS-free DOM,    |  |   OBSIDIAN_CORE_LISTEN=<addr> sync)    |  |
  |  |  960x440 SVG Attack-Graph UI,    |  | - Closed-loop War-Game coordinator     |  |
  |  |  strict CSP / nosniff / DENY)    |  | - Bounded-worker Go->Rust burst stress |  |
  |  +----------------+-----------------+  +-------------------+--------------------+  |
  |                   |                                        |                       |
  |  +----------------+----------------------------------------+--------------------+  |
  |  | Executive After-Action Reporter (ASCII | Markdown | JSON | Dark-Ops HTML)    |  |
  |  | Control API: /api/v1/control/status, /api/v1/control/report, SSE Flusher     |  |
  |  +----------------------------------------+-------------------------------------+  |
  +-------------------------------------------|----------------------------------------+
                                              |
                      Loopback HTTP/1.1 JSON + Unbuffered SSE (/api/v1/*)
                                              |
  +-------------------------------------------v----------------------------------------+
  |  Rust Core Engine :: `obsidian-core`  (rust/ — #![forbid(unsafe_code)], panic-free)|
  |                                                                                    |
  |  +-------------------------+   +------------------------+   +-------------------+  |
  |  | Red Digital-Twin Sim    |   | Blue Detection & SOAR  |   | Attack-Graph      |  |
  |  | (src/red_sim.rs)        |-->| (src/blue_detect.rs,   |<->| Min-Cut Solver    |  |
  |  | 4 seeded MITRE ATT&CK   |   |  src/blue_soar.rs)     |   | (src/graph.rs)    |  |
  |  | campaigns on 10-node,   |   | Regex, DNS Entropy,    |   | Dijkstra paths,   |  |
  |  | 17-edge enclave twin    |   | JA3, Lineage, Welford  |   | Blast Radius,     |  |
  |  +-------------------------+   | Z-Score, Kill-Chain    |   | Exact Choke Cuts  |  |
  |                                +-----------+------------+   +---------+---------+  |
  |                                            |                          |            |
  |  +-----------------------------------------v--------------------------v---------+  |
  |  | Closed-Loop Purple-Team War-Game & Auto-Rule Synthesis  (src/purple.rs)      |  |
  |  | Phase 1 Baseline -> Phase 2 Min-Cut + Synthesize Missed Rules -> Phase 3 Fix |  |
  |  +-----------------------------------------+------------------------------------+  |
  |                                            |                                       |
  |  +-----------------------------------------v----------+  +----------------------+  |
  |  | Cryptographic Evidence Vault (src/vault.rs)        |  | Live Ratatui TUI     |  |
  |  | RFC 6962 BLAKE3 Merkle Tree + Ed25519 STH Proofs   |  | (src/tui.rs)         |  |
  |  +----------------------------------------------------+  +----------------------+  |
  +------------------------------------------------------------------------------------+
```

---

## Red / Blue / Purple Capabilities

| Team / Plane | Modules | Capabilities |
| :--- | :--- | :--- |
| **Red Team** *(Digital-Twin Adversary Emulation)* | `rust/src/red_sim.rs`, `rust/src/model.rs` | Deterministic (`ChaCha20Rng`) multi-stage MITRE ATT&CK emulation on a 10-node, 17-edge enterprise/classified enclave digital twin (`internet` → `dmz-gw` → `web-api` / `ci-runner` / `corp-ws` / `idp-sso` / `jump-bastion` / `ot-plc` → Crown Jewels `vault-db` & `pki-root`) across 4 campaigns: `apt-cloud-pivot`, `insider-vault-exfil`, `supply-chain-beacon`, and `ot-scada-lateral`. Respects blocked edges and isolated nodes in real time. |
| **Blue Team** *(Autonomous Detection, Telemetry & SOAR)* | `rust/src/blue_detect.rs`, `rust/src/blue_soar.rs` | Stateful detection engine with declarative rule ASTs: regex/substring matching, Shannon DNS entropy exfiltration detection, JA3 TLS anomaly fingerprinting, process parent–child lineage checks, Welford streaming anomaly z-score, and sliding-window multi-stage kill-chain correlation. Autonomous SOAR executes `ISOLATE_HOST`, `REVOKE_SESSION`, `BLOCK_EGRESS_IP`, `QUARANTINE_ARTIFACT`, and `SEAL_EVIDENCE` with clean baseline rollback (`POST /api/v1/reset`). |
| **Purple Team** *(Min-Cut Hardening & Closed-Loop Synthesis)* | `rust/src/graph.rs`, `rust/src/purple.rs` | Exact small-cut Attack-Graph Min-Cut solver (`compute_min_cut_hardening`) disconnects all entrypoints from all Crown Jewels (`28 -> 0` attack paths via minimal choke-point cuts `e13, e14, e15, e16`), paired with automated Blue-Team rule synthesis (`RULE-AUTO-T1048`, `RULE-AUTO-T1552`, `RULE-AUTO-T1565`) closing every baseline blind spot (`80% -> 100%` detection, `0% -> 100%` prevention, `2 -> 0` Crown Jewels compromised). |
| **Forensic Integrity** *(Cryptographic Evidence Vault)* | `rust/src/vault.rs` | Every telemetry batch, alert, SOAR action, and hardening decision is sealed into a domain-separated **RFC 6962 BLAKE3 Merkle Tree** signed with **Ed25519 Signed Tree Heads (STHs)** (`verify_strict`), verified via stateless $O(\log N)$ inclusion and consistency proofs (`GET /api/v1/vault/verify`). |
| **Command & Control UI** *(Web War-Room & Terminal TUI)* | `go/internal/webui/`, `rust/src/tui.rs` | Zero-CDN, zero-`innerHTML` dark-ops Web War-Room (interactive `960x440` SVG topology graph, live SSE feed, MITRE ATT&CK heatmap, rule toggle matrix, one-click War-Game/Hardening/Report export) plus a native **Ratatui** terminal War-Room dashboard (`tui` / `tui-preview`). |

---

## Live Captured Output

### 1. Cross-Language Purple-Team War-Game & Go↔Rust Stress Benchmark

Captured verbatim from `./go/bin/obsidian-ctl wargame --engine-bin ./rust/target/release/obsidian-core --seed 2026 --stress`:

```text
======================================================================================
  OBSIDIAN-NEXUS // PURPLE-TEAM EXECUTIVE WAR-ROOM AFTER-ACTION REPORT
  Author: LIMITLESS (Barbu Mario-Mihael)        Seed: 2026        UTC: 2026-12-13T19:11:22Z
======================================================================================

[1] BASELINE VS POST-HARDENING EXECUTIVE SCORECARD
--------------------------------------------------------------------------------------
  METRIC                         | BASELINE        | POST-HARDENING  | DELTA         
--------------------------------------------------------------------------------------
  Defense Score                  |       28.0 /100 |       94.0 /100 |         +66.0
  Detection Coverage             |           80.0% |          100.0% |         +20.0%
  Prevention Rate                |            0.0% |          100.0% |        +100.0%
  Mean Time to Detect (MTTD)     |         35.0 ms |         35.0 ms |        +0.0 ms
  Mean Time to Respond (MTTR)    |          0.0 ms |         56.0 ms |       +56.0 ms
  Blast Radius (Hosts)           |              10 |               6 |             -4
  Crown Jewels Compromised       |               2 |               0 |             -2
  Reachable Crown Jewels         |               2 |               0 |             -2
  Active Attack Paths            |              28 |               0 |            -28
--------------------------------------------------------------------------------------

[2] AUTONOMOUS MIN-CUT HARDENING & RULE SYNTHESIS
--------------------------------------------------------------------------------------
  Choke-Point Edges Cut (4): e13, e14, e15, e16
  Synthesized Blue Rules (3):
    - RULE-AUTO-T1048 [CRITICAL] T1048    Auto-Synth: High-Entropy DNS Exfiltration Tunnel
    - RULE-AUTO-T1552 [HIGH    ] T1552    Auto-Synth: Unsecured Enclave Secret Harvest
    - RULE-AUTO-T1565 [CRITICAL] T1565    Auto-Synth: OT/SCADA Safety-PLC Write Manipulation

[3] RED-TEAM CAMPAIGN COMPARISON (BASELINE -> POST-HARDENING)
--------------------------------------------------------------------------------------
  CAMPAIGN               | BASE DET / PREV    | POST DET / PREV    | CROWN JEWEL   
--------------------------------------------------------------------------------------
  apt-cloud-pivot        |  80.0% /   0.0%    | 100.0% / 100.0%    | HIT -> SAFE   
  insider-vault-exfil    |  75.0% /   0.0%    | 100.0% / 100.0%    | HIT -> SAFE   
  supply-chain-beacon    | 100.0% /   0.0%    | 100.0% / 100.0%    | HIT -> SAFE   
  ot-scada-lateral       |  75.0% /   0.0%    | 100.0% / 100.0%    | HIT -> SAFE   
--------------------------------------------------------------------------------------

[4] MITRE ATT&CK COVERAGE MATRIX
--------------------------------------------------------------------------------------
  TACTIC                 | TECHNIQUE  | BASELINE     | POST-HARDEN  | RULES
--------------------------------------------------------------------------------------
  Command and Control    | T1071      | DETECTED     | PREVENTED    | RULE-009
  Credential Access      | T1552      | MISSED       | PREVENTED    | RULE-AUTO-T1552
  Credential Access      | T1558      | DETECTED     | PREVENTED    | RULE-003
  Discovery              | T1046      | DETECTED     | PREVENTED    | RULE-012
  Discovery              | T1087      | DETECTED     | DETECTED     | RULE-006
  Execution              | T1059      | DETECTED     | PREVENTED    | RULE-002
  Exfiltration           | T1041      | DETECTED     | PREVENTED    | RULE-007
  Exfiltration           | T1048      | MISSED       | PREVENTED    | RULE-AUTO-T1048
  Impact                 | T1486      | DETECTED     | PREVENTED    | RULE-010
  Impact                 | T1565      | MISSED       | PREVENTED    | RULE-AUTO-T1565
  Initial Access         | T1078      | DETECTED     | DETECTED     | RULE-005
  Initial Access         | T1133      | DETECTED     | DETECTED     | RULE-011
  Initial Access         | T1190      | DETECTED     | DETECTED     | RULE-001
  Initial Access         | T1195      | DETECTED     | DETECTED     | RULE-008
  Lateral Movement       | T1021      | DETECTED     | PREVENTED    | RULE-004
--------------------------------------------------------------------------------------

[5] CROSS-LANGUAGE GO <-> RUST TELEMETRY BURST STRESS BENCHMARK
--------------------------------------------------------------------------------------
  Workers: 8     Batches: 200    Events Ingested: 4000     Duration: 2219.29 ms
  Throughput: 1802.37 events/sec (90.12 batches/sec)  Alerts: 671
  Batch Latency: p50=57.94 ms | p95=183.04 ms | p99=195.50 ms | max=197.75 ms
--------------------------------------------------------------------------------------

[6] CRYPTOGRAPHIC EVIDENCE VAULT ATTESTATION (BLAKE3 RFC-6962 + Ed25519)
--------------------------------------------------------------------------------------
  Status: VERIFIED    Merkle Entries: 4787      Merkle Root: 60fb28415b800cd0deb7ef4eeff9fc2d...
  Ed25519 STH Sig: f3dce874b5c7cbcf340a7702fd9f0a3a...  Inclusion Proofs: 4787  Consistency: true
  Tamper Detected: false   Detail: Verified 4787 entries, 4787 inclusion proofs, 306 consistency proofs, and Ed25519 STH
======================================================================================
```

### 2. Native Rust Ratatui Terminal War-Room Snapshot

Captured verbatim from `./rust/target/release/obsidian-core tui-preview --seed 2026`:

```text
┌OBSIDIAN-NEXUS COMMAND──────────────────────────────────────────────────────────────────────────────────────┐
│obsidian-core // WAR-ROOM  | CROWN JEWELS: SAFE | Rules 16/16 | Paths: 0 | LIMITLESS (Barbu Mario-Mihael)   │
└────────────────────────────────────────────────────────────────────────────────────────────────────────────┘
┌POSTURE GAUGE───────────────────────────────────────────────────────────────────────────────────────────────┐
│█████████████████████████████████████████Defense Score: 94.0/100.0 ███████████████████████████████████      │
└────────────────────────────────────────────────────────────────────────────────────────────────────────────┘
┌MITRE ATT&CK & HARDENING─────────────────────────┐┌LIVE ALERTS & SOAR───────────────────────────────────────┐
│Baseline: 28.0 (Det 80% / Prev 0%) -> Post: 94.0 ││[CRITICAL] T1565 RULE-AUTO-T1565 @ pki-root              │
│Min-Cut Cuts: 4 [e13,e14,e15,e16] | Auto-Rules: 3││[CRITICAL] T1000 RULE-013 @ pki-root                     │
│PREVENTED T1021 Lateral Movement   (hits:1)      ││[CRITICAL] T1000 RULE-013 @ ot-plc                       │
│PREVENTED T1041 Exfiltration       (hits:1)      ││[HIGH    ] T1021 RULE-004 @ ot-plc                       │
│PREVENTED T1046 Discovery          (hits:1)      ││[MEDIUM  ] T1046 RULE-012 @ jump-bastion                 │
│PREVENTED T1048 Exfiltration       (hits:1)      ││[HIGH    ] T1133 RULE-011 @ jump-bastion                 │
│PREVENTED T1059 Execution          (hits:1)      ││[CRITICAL] T1000 RULE-013 @ pki-root                     │
│PREVENTED T1071 Command and Control (hits:1)     ││[CRITICAL] T1486 RULE-010 @ pki-root                     │
│DETECTED  T1078 Initial Access     (hits:1)      ││[CRITICAL] T1000 RULE-013 @ idp-sso                      │
│DETECTED  T1087 Discovery          (hits:1)      ││[HIGH    ] T1021 RULE-004 @ idp-sso                      │
│DETECTED  T1133 Initial Access     (hits:1)      ││[SOAR    ] SealEvidence -> pki-root                      │
│DETECTED  T1190 Initial Access     (hits:1)      ││[SOAR    ] SealEvidence -> ot-plc                        │
│DETECTED  T1195 Initial Access     (hits:1)      ││[SOAR    ] IsolateHost -> ot-plc                         │
│PREVENTED T1486 Impact             (hits:1)      ││[SOAR    ] IsolateHost -> jump-bastion                   │
│                                                 ││                                                         │
│                                                 ││                                                         │
│                                                 ││                                                         │
└─────────────────────────────────────────────────┘└─────────────────────────────────────────────────────────┘
┌CRYPTO VAULT────────────────────────────────────────────────────────────────────────────────────────────────┐
│VAULT: BLAKE3-RFC6962 + Ed25519 | Entries: 116 | Root: e80f96da85a9deab... | [w] Wargame [h] Harden [r]     │
└────────────────────────────────────────────────────────────────────────────────────────────────────────────┘
```

---

## Quick Start

All workflows are wired into the root [`Makefile`](Makefile):

```bash
# Build both Rust release engine (obsidian-core) and static pure-Go CLI (obsidian-ctl)
make build

# Run full polyglot verification suite (31 Rust tests + 28 Go -race tests incl. 4 live E2E)
make test

# Execute the full closed-loop Purple-Team War-Game + Go<->Rust stress benchmark
make wargame

# Launch the interactive Dark-Ops Web War-Room (auto-spawns managed Rust obsidian-core backend)
make warroom
# Open http://127.0.0.1:8443 in a browser
```

### Direct CLI Invocations

```bash
# Go Control Plane (obsidian-ctl)
./go/bin/obsidian-ctl wargame --engine-bin ./rust/target/release/obsidian-core --seed 2026 --stress
./go/bin/obsidian-ctl wargame --engine-bin ./rust/target/release/obsidian-core --seed 2026 --report-html after-action.html --report-md after-action.md
./go/bin/obsidian-ctl serve --bind 127.0.0.1:8443 --engine-bin ./rust/target/release/obsidian-core

# Rust Core Engine (obsidian-core)
./rust/target/release/obsidian-core wargame --seed 2026 --json
./rust/target/release/obsidian-core tui-preview --seed 2026
./rust/target/release/obsidian-core tui --seed 2026
./rust/target/release/obsidian-core verify-vault
```

---

## Security & Assurance Guarantees

- **Rust Memory & Panic Safety:** `#![forbid(unsafe_code)]` enforced at both `rust/Cargo.toml` and crate roots (`src/lib.rs`, `src/main.rs`), with `[lints.clippy]` denying `unwrap_used`, `expect_used`, `panic`, `todo`, and `unimplemented` across production and test code.
- **Zero-Dependency, Zero-CGo Go Control Plane:** `go/go.mod` targets `go 1.24` with **zero `require` statements**, **zero `panic()`** in production packages, clean `gofmt -s` / `go vet`, and static `CGO_ENABLED=0` builds.
- **Race-Free Concurrency & Live E2E Coverage:** **59/59 automated tests** pass cleanly (`31` Rust: 30 integration + 1 doctest with `-D warnings`; `28` Go under `-race` with 0 data races across 5 packages, including 4 live cross-language Rust↔Go E2E tests).
- **Air-Gapped, XSS-Immune Web War-Room:** Embedded via `//go:embed static/*` with **zero external CDNs**, **zero `innerHTML` / `outerHTML` / `insertAdjacentHTML` / `eval`**, and strict HTTP response headers (`Content-Security-Policy: default-src 'self'; style-src 'self'; script-src 'self'`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`).
- **Dual-Language CI Pipeline:** Automated in [`.github/workflows/ci.yml`](.github/workflows/ci.yml) verifying Rust `fmt`, `clippy -D warnings`, all tests & doctests, plus Go `gofmt`, `go vet`, `-race` coverage, and live Rust↔Go E2E integration.

---

## Repository Layout

```text
obsidian-nexus/
├── README.md                              # Architecture, live outputs & quick-start guide
├── LICENSE                                # Proprietary Source-Available Security License (All Rights Reserved)
├── Makefile                               # Unified polyglot build, test, wargame & warroom targets
├── .gitignore                             # Preserves assets/ & *.jpg while ignoring build artifacts
├── .github/workflows/ci.yml               # Dual-language Rust + Go + live E2E GitHub Actions CI
├── assets/
│   └── emblem.jpg                         # OBSIDIAN-NEXUS hero emblem
├── proto/
│   └── protocol.md                        # Full 14-endpoint Rust <-> Go HTTP/SSE IPC specification
├── rust/                                  # `obsidian-core` (#![forbid(unsafe_code)] Rust engine)
│   ├── Cargo.toml
│   ├── src/
│   │   ├── lib.rs, main.rs, error.rs, model.rs
│   │   ├── graph.rs                       # Dijkstra attack paths, Blast Radius & Min-Cut solver
│   │   ├── red_sim.rs                     # 4 deterministic MITRE ATT&CK digital-twin campaigns
│   │   ├── blue_detect.rs                 # Regex, DNS entropy, JA3, lineage, Welford z-score, kill-chain
│   │   ├── blue_soar.rs                   # Autonomous SOAR containment & baseline rollback
│   │   ├── purple.rs                      # Closed-loop War-Game & automated rule synthesis
│   │   ├── vault.rs                       # RFC 6962 BLAKE3 Merkle tree + Ed25519 STH attestation
│   │   ├── api.rs                         # Axum 0.8 HTTP/JSON + SSE IPC server
│   │   └── tui.rs                         # Ratatui live terminal War-Room dashboard
│   └── tests/engine_suite.rs              # 30 end-to-end integration tests (+ 1 doctest)
└── go/                                    # `obsidian-ctl` (zero-dep Go 1.24 control plane)
    ├── go.mod                             # Zero external dependencies
    ├── cmd/obsidian-ctl/                  # CLI (`wargame`, `serve`, `verify`, `version`) + live E2E tests
    └── internal/
        ├── client/                        # HTTP/JSON + SSE client & managed Rust process supervisor
        ├── orchestrator/                  # Concurrent War-Game coordinator & Go->Rust stress benchmark
        ├── report/                        # ASCII, Markdown, JSON & standalone dark-ops HTML reports
        └── webui/                         # Embedded Web War-Room (`static/{index.html,app.css,app.js}`) & SSE proxy
```

---

## License

**Proprietary Source-Available License — Strict Security & Evaluation Only (All Rights Reserved).** Copyright (c) 2026 **LIMITLESS (Barbu Mario-Mihael)**. Strictly for authorized technical/security evaluation; modification, redistribution, commercial use, or resale without prior explicit written consent of the author is prohibited. See [LICENSE](LICENSE).