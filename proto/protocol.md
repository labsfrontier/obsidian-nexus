# OBSIDIAN-NEXUS — Rust ↔ Go IPC & War-Room API Protocol (`v1`)

**Author:** LIMITLESS (Barbu Mario-Mihael)  
**Components:** `obsidian-core` (Rust `#![forbid(unsafe_code)]` engine) ↔ `obsidian-ctl` (Pure-Go zero-dependency orchestrator & embedded Web War-Room)  
**Transport:** Loopback HTTP/1.1 (`application/json`) + Server-Sent Events (`text/event-stream`)  
**Serialization:** Canonical `snake_case` JSON across all Rust, Go, and Web UI boundaries.

---

## 1. Process Startup Handshake (`obsidian-ctl` → `obsidian-core`)

When `obsidian-ctl` runs in managed mode (`wargame` or `serve` without `--engine-url`), it supervises the compiled Rust `obsidian-core` binary as a child process:

1. **Spawn Command:**
   ```sh
   obsidian-core serve --bind 127.0.0.1:0
   ```
   Using port `0` lets the OS kernel allocate an ephemeral, conflict-free loopback TCP port.
2. **Discovery Line (stderr):**
   Immediately after binding its TCP listener and before entering the accept loop, `obsidian-core` prints a single canonical line to `stderr` and flushes:
   ```text
   OBSIDIAN_CORE_LISTEN=127.0.0.1:<port>
   ```
3. **Readiness Check:**
   `obsidian-ctl` parses `OBSIDIAN_CORE_LISTEN=<addr>` from the child's `stderr` scanner with a bounded startup timeout, constructs `http://<addr>`, and confirms readiness with `GET /api/v1/health` (`HTTP 200`, `status == "ok"`).
4. **Binary Auto-Discovery Order:**
   1. Explicit `--engine-bin <path>` flag
   2. `OBSIDIAN_CORE_BIN` environment variable
   3. `./rust/target/release/obsidian-core`
   4. `../rust/target/release/obsidian-core`
   5. `./rust/target/debug/obsidian-core`
   6. `../rust/target/debug/obsidian-core`
   7. `obsidian-core` on `PATH`
5. **Graceful Teardown:**
   On `Close()` / `SIGINT` / `SIGTERM`, `obsidian-ctl` terminates the supervised child process and reaps it (`Wait()`) so zero zombie processes remain.

---

## 2. Canonical Endpoint Index (14 Endpoints)

| # | Method | Path | Owner | Purpose |
|---|---|---|---|---|
| 1 | `GET` | `/api/v1/health` | Rust `obsidian-core` | Engine liveness, version, rule count, vault size |
| 2 | `GET` | `/api/v1/topology` | Rust `obsidian-core` | Digital-twin graph (`960x440`), attack paths, blast radius |
| 3 | `GET` | `/api/v1/campaigns` | Rust `obsidian-core` | Synthetic MITRE ATT&CK Red-Team campaigns |
| 4 | `GET` | `/api/v1/rules` | Rust `obsidian-core` | Blue-Team detection rules & hit counters |
| 5 | `POST` | `/api/v1/rules/{id}/toggle` | Rust `obsidian-core` | Toggle a Blue-Team detection rule on/off |
| 6 | `POST` | `/api/v1/red/emulate` | Rust `obsidian-core` | Execute deterministic Red-Team digital-twin campaign |
| 7 | `POST` | `/api/v1/blue/ingest` | Rust `obsidian-core` | Batch-ingest telemetry events through Blue detection + SOAR |
| 8 | `POST` | `/api/v1/graph/harden` | Rust `obsidian-core` | Solve & optionally apply Min-Cut choke-point hardening |
| 9 | `POST` | `/api/v1/purple/wargame` | Rust `obsidian-core` | Execute full 3-phase closed-loop Purple-Team War-Game |
| 10 | `POST` | `/api/v1/reset` | Rust `obsidian-core` | Roll back SOAR/hardening changes to clean baseline twin |
| 11 | `GET` | `/api/v1/vault/verify` | Rust `obsidian-core` | Verify BLAKE3 Merkle tree, inclusion/consistency proofs & Ed25519 STH |
| 12 | `GET` | `/api/v1/stream` | Rust `obsidian-core` (proxied by Go) | Unbuffered SSE live stream (`telemetry`, `alert`, `soar`, `wargame`) |
| 13 | `GET` | `/api/v1/control/status` | Go `obsidian-ctl` | Combined Go control plane + Rust engine health & latest wargame |
| 14 | `GET` | `/api/v1/control/report` | Go `obsidian-ctl` | Export Executive After-Action Report (`?format=html\|md\|json`) |

> **Routing Note:** `obsidian-ctl serve` serves the embedded Web War-Room UI (`GET /`, `/app.css`, `/app.js`) with strict CSP (`default-src 'self'; style-src 'self'; script-src 'self'`), `X-Content-Type-Options: nosniff`, and `X-Frame-Options: DENY`, handles endpoints #13–#14 natively, and reverse-proxies endpoints #1–#12 to `obsidian-core` (flushing `/api/v1/stream` via `http.Flusher` with zero buffering).

---

## 3. Core Data Models (`snake_case` JSON)

### 3.1 `TopologyNode` & `TopologyEdge`

```json
{
  "id": "vault-db",
  "label": "Classified Vault DB",
  "zone": "enclave",
  "criticality": 10,
  "compromised": false,
  "isolated": false,
  "x": 855,
  "y": 115
}
```

- `zone`: `"external" | "dmz" | "corp" | "identity" | "ot" | "enclave"`
- `x`, `y`: SVG canvas coordinates within `viewBox="0 0 960 440"`
- Default 10-node Digital Twin: `internet`, `dmz-gw`, `web-api`, `ci-runner`, `corp-ws`, `idp-sso`, `jump-bastion`, `ot-plc`, `vault-db`, `pki-root` (17 directed edges `e01`–`e17`; crown jewels `["vault-db", "pki-root"]`; entrypoints `["internet", "corp-ws"]`).

```json
{
  "id": "e13",
  "from": "idp-sso",
  "to": "vault-db",
  "protocol": "DB-ADMIN/5432",
  "cost": 1.9,
  "mitre": "T1041",
  "blocked": false,
  "is_choke_point": false
}
```

### 3.2 `TelemetryEvent`

```json
{
  "id": "evt-0001",
  "timestamp_ms": 1765647360000,
  "source_host": "web-api",
  "dest_host": "vault-db",
  "kind": "Dns",
  "process_name": "curl",
  "parent_process": "nginx",
  "command_line": "dig 9a7f3c8e2b4d6a1f.exfil.invalid",
  "dns_query": "9a7f3c8e2b4d6a1f5e9c2a8b.exfil.invalid",
  "ja3_hash": "",
  "bytes_out": 4096,
  "interval_ms": 120,
  "user": "svc-api",
  "mitre_tactic": "Exfiltration",
  "mitre_technique": "T1048",
  "campaign_step": 5,
  "blocked": false
}
```

- `kind`: `"Process" | "Network" | "Dns" | "Tls" | "Auth" | "FileIntegrity"`

### 3.3 `DetectionRule`, `Alert`, `SoarAction`

```json
{
  "id": "RULE-DNS-ENTROPY",
  "name": "High-Entropy DNS Exfiltration Tunnel",
  "tactic": "Exfiltration",
  "technique": "T1048",
  "severity": "HIGH",
  "enabled": true,
  "auto_synthesized": false,
  "hits": 2,
  "description": "Detects Shannon entropy >= 3.6 bits/char on suspicious DNS queries."
}
```

- `severity`: `"LOW" | "MEDIUM" | "HIGH" | "CRITICAL"`

```json
{
  "id": "alrt-0001",
  "timestamp_ms": 1765647360004,
  "rule_id": "RULE-DNS-ENTROPY",
  "rule_name": "High-Entropy DNS Exfiltration Tunnel",
  "tactic": "Exfiltration",
  "technique": "T1048",
  "severity": "HIGH",
  "host": "web-api",
  "summary": "DNS query entropy 4.12 exceeded threshold 3.60",
  "evidence_event_id": "evt-0001",
  "score": 80.0
}
```

```json
{
  "id": "soar-0001",
  "timestamp_ms": 1765647360007,
  "action_type": "ISOLATE_HOST",
  "target_host": "web-api",
  "target_edge_id": "",
  "reason": "Autonomous containment for HIGH/CRITICAL alert alrt-0001",
  "alert_id": "alrt-0001",
  "rolled_back": false
}
```

- `action_type`: `"ISOLATE_HOST" | "REVOKE_SESSION" | "BLOCK_EGRESS_IP" | "QUARANTINE_ARTIFACT" | "SEAL_EVIDENCE"`

---

## 4. Detailed Endpoint Specifications

### 4.1 `GET /api/v1/health`
Response (`200 OK`):
```json
{
  "status": "ok",
  "engine": "obsidian-core",
  "version": "0.1.0",
  "author": "LIMITLESS (Barbu Mario-Mihael)",
  "uptime_ms": 1842,
  "vault_entries": 12,
  "vault_root_hex": "<64-hex BLAKE3 Merkle root>",
  "active_rules": 10,
  "total_rules": 12,
  "defense_score": 45.0
}
```

### 4.2 `GET /api/v1/topology`
Response (`200 OK`):
```json
{
  "nodes": [ /* TopologyNode[] */ ],
  "edges": [ /* TopologyEdge[] */ ],
  "crown_jewels": ["vault-db", "pki-root"],
  "entrypoints": ["internet", "corp-ws"],
  "attack_paths": [
    ["internet", "dmz-gw", "web-api", "idp-sso", "vault-db"]
  ],
  "reachable_crown_jewels": 2,
  "reachable_crown_jewel_ids": ["vault-db", "pki-root"],
  "blast_radius": 9
}
```

### 4.3 `GET /api/v1/campaigns`
Response (`200 OK`):
```json
{
  "campaigns": [
    {
      "id": "apt-cloud-pivot",
      "name": "APT Cloud Pivot to Vault DB",
      "description": "Public web exploit -> command exec -> credential token theft -> lateral pivot -> high-entropy DNS exfil.",
      "entry_node": "internet",
      "target_crown_jewel": "vault-db",
      "techniques": ["T1190", "T1059", "T1558", "T1021", "T1048"],
      "steps_count": 5
    }
  ]
}
```
Canonical campaign IDs: `apt-cloud-pivot`, `insider-vault-exfil`, `supply-chain-beacon`, `ot-scada-lateral`.

### 4.4 `GET /api/v1/rules`
Response (`200 OK`):
```json
{
  "rules": [ /* DetectionRule[] */ ]
}
```

### 4.5 `POST /api/v1/rules/{id}/toggle`
Toggles rule `{id}` (or sets explicit state if optional `{ "enabled": true|false }` is supplied).  
Response (`200 OK`): updated `DetectionRule` JSON object (`404 Not Found` if unknown `{id}`).

### 4.6 `POST /api/v1/red/emulate`
Request:
```json
{
  "campaign_id": "apt-cloud-pivot",
  "seed": 2026,
  "autonomous_soar": true
}
```
Response (`200 OK`, `CampaignRunReport`):
```json
{
  "campaign_id": "apt-cloud-pivot",
  "campaign_name": "APT Cloud Pivot to Vault DB",
  "seed": 2026,
  "autonomous_soar": true,
  "events_generated": 5,
  "steps_executed": 3,
  "steps_blocked": 2,
  "alerts_triggered": 3,
  "soar_actions_taken": 2,
  "detection_rate_pct": 100.0,
  "prevention_rate_pct": 40.0,
  "mttd_ms": 4,
  "mttr_ms": 9,
  "blast_radius": 3,
  "crown_jewel_reached": false,
  "reached_crown_jewels": [],
  "attack_path": ["internet", "dmz-gw", "web-api"],
  "events": [ /* TelemetryEvent[] */ ],
  "alerts": [ /* Alert[] */ ],
  "soar_actions": [ /* SoarAction[] */ ],
  "mitre_coverage": [
    {
      "tactic": "Initial Access",
      "technique": "T1190",
      "name": "Exploit Public-Facing Application",
      "status": "DETECTED",
      "rule_ids": ["RULE-WEB-RCE"],
      "hits": 1
    }
  ],
  "defense_score": 84
}
```

### 4.7 `POST /api/v1/blue/ingest`
Request:
```json
{
  "events": [ /* TelemetryEvent[] */ ]
}
```
Response (`200 OK`):
```json
{
  "ingested": 64,
  "alerts_triggered": 12,
  "soar_actions_taken": 4,
  "alerts": [ /* Alert[] */ ],
  "soar_actions": [ /* SoarAction[] */ ],
  "vault_entries": 180,
  "vault_root_hex": "<64-hex BLAKE3 Merkle root>"
}
```

### 4.8 `POST /api/v1/graph/harden`
Request:
```json
{
  "max_cuts": 4,
  "apply": true
}
```
Response (`200 OK`, `HardeningReport`):
```json
{
  "applied": true,
  "max_cuts": 4,
  "solver_strategy": "exact_min_cut",
  "choke_point_edges": ["e13", "e14", "e15", "e16"],
  "choke_point_details": [
    {
      "edge_id": "e13",
      "from": "idp-sso",
      "to": "vault-db",
      "protocol": "DB-ADMIN/5432",
      "mitre": "T1041",
      "paths_eliminated": 6
    }
  ],
  "before_attack_paths": 14,
  "after_attack_paths": 0,
  "before_reachable_crown_jewels": 2,
  "after_reachable_crown_jewels": 0,
  "before_blast_radius": 9,
  "after_blast_radius": 4,
  "topology": { /* TopologySnapshot */ },
  "vault_root_hex": "<64-hex BLAKE3 Merkle root>"
}
```

### 4.9 `POST /api/v1/purple/wargame`
Request:
```json
{
  "campaign_ids": [
    "apt-cloud-pivot",
    "insider-vault-exfil",
    "supply-chain-beacon",
    "ot-scada-lateral"
  ],
  "seed": 2026
}
```
> Passing an empty `campaign_ids` array executes all 4 registered synthetic campaigns.

Response (`200 OK`, `WargameReport`):
```json
{
  "seed": 2026,
  "campaigns_run": ["apt-cloud-pivot", "insider-vault-exfil", "supply-chain-beacon", "ot-scada-lateral"],
  "baseline": {
    "defense_score": 41,
    "detection_rate_pct": 72.2,
    "prevention_rate_pct": 0.0,
    "mttd_ms": 6,
    "mttr_ms": 0,
    "blast_radius": 9,
    "crown_jewels_compromised": 2,
    "total_events": 18,
    "total_alerts": 13,
    "total_soar_actions": 0,
    "missed_techniques": ["T1552", "T1565", "T1048"],
    "campaigns": [ /* CampaignRunReport[] */ ],
    "mitre_coverage": [
      {
        "tactic": "Credential Access",
        "technique": "T1552",
        "name": "Unsecured Credentials",
        "status": "MISSED",
        "rule_ids": [],
        "hits": 0
      }
    ]
  },
  "hardening": { /* HardeningReport */ },
  "synthesized_rules": [ /* DetectionRule[] with auto_synthesized: true */ ],
  "post_hardening": { /* PhaseMetrics with 0 crown_jewels_compromised & 100% detection */ },
  "score_delta": 56,
  "detection_delta_pct": 27.8,
  "prevention_delta_pct": 66.7,
  "blast_radius_reduction": 6,
  "vault_root_hex": "<64-hex BLAKE3 Merkle root>",
  "vault_entries": 248,
  "vault_verify": { /* VaultVerifyReport */ }
}
```

### 4.10 `POST /api/v1/reset`
Resets compromised/isolated node flags, rolls back SOAR actions, clears blocked/choke-point edge overrides, restores initial baseline detection rule states, and records a signed reset checkpoint in the forensic evidence vault.

Response (`200 OK`):
```json
{
  "status": "reset",
  "topology_nodes": 10,
  "topology_edges": 17,
  "active_rules": 10,
  "vault_entries": 249,
  "vault_root_hex": "<64-hex BLAKE3 Merkle root>",
  "topology": { /* TopologySnapshot */ }
}
```

### 4.11 `GET /api/v1/vault/verify`
Verifies RFC 6962 domain-separated BLAKE3 Merkle tree root integrity (`0x00` leaf prefix, `0x01` interior node prefix), Ed25519 Signed Tree Head (STH) signature, `O(log N)` inclusion proofs, and checkpoint consistency proofs.

Response (`200 OK`, `VaultVerifyReport`):
```json
{
  "valid": true,
  "entry_count": 248,
  "root_hash_hex": "<64-hex BLAKE3 root>",
  "sth_signature_hex": "<128-hex Ed25519 signature>",
  "public_key_hex": "<64-hex Ed25519 verifying key>",
  "sth_timestamp_ms": 1765647360120,
  "inclusion_proofs_checked": 248,
  "consistency_proof_checked": true,
  "consistency_proofs_checked": 2,
  "tamper_detected": false,
  "signature_valid": true,
  "hash_algorithm": "BLAKE3-RFC6962",
  "signature_algorithm": "Ed25519",
  "detail": "All Merkle inclusion proofs, consistency proofs, and Ed25519 STH verified."
}
```

### 4.12 `GET /api/v1/stream` (Server-Sent Events)
- Headers: `Content-Type: text/event-stream`, `Cache-Control: no-cache`, `Connection: keep-alive`
- Named SSE events:
  - `event: telemetry` → `data: <TelemetryEvent JSON>`
  - `event: alert` → `data: <Alert JSON>`
  - `event: soar` → `data: <SoarAction JSON>`
  - `event: wargame` → `data: <Wargame/Summary JSON>`
- Periodic keepalive comments (`: keep-alive`) prevent idle proxy timeouts.

### 4.13 `GET /api/v1/control/status` (Go Control Plane)
Response (`200 OK`):
```json
{
  "status": "ok",
  "author": "LIMITLESS (Barbu Mario-Mihael)",
  "control_plane": "obsidian-ctl",
  "go_version": "go1.24",
  "engine_url": "http://127.0.0.1:41234",
  "engine_healthy": true,
  "engine": { /* GET /api/v1/health payload */ },
  "last_wargame": { /* latest cached WargameReport or null */ }
}
```

### 4.14 `GET /api/v1/control/report?format=html|md|json` (Go Control Plane)
Generates (or serves from latest cached run) a full Executive After-Action Report combining `WargameReport` + `VaultVerifyReport`:
- `format=html` (default): `Content-Type: text/html; charset=utf-8` — standalone offline dark-ops HTML report escaped via `html/template`.
- `format=md`: `Content-Type: text/markdown; charset=utf-8` — executive Markdown summary.
- `format=json`: `Content-Type: application/json` — machine-readable combined bundle.

---

## 5. Error Format

All `4xx` / `5xx` API responses return structured JSON:
```json
{
  "error": "campaign 'unknown-id' not found"
}
```
