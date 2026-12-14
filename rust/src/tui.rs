//! Live Terminal War-Room Dashboard powered by `ratatui` + `termion`
//! and headless `TestBackend` snapshot rendering.

use std::io::{self, Read};
use std::time::Duration;

use ratatui::backend::{Backend, TermionBackend, TestBackend};
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Gauge, List, ListItem, Paragraph, Wrap};
use ratatui::{Frame, Terminal};
use termion::raw::IntoRawMode;
use termion::screen::IntoAlternateScreen;

use crate::error::Result;
use crate::model::{WargameRequest, AUTHOR_NAME, ENGINE_NAME};
use crate::purple::ObsidianEngine;

/// Draws the multi-pane War-Room dashboard into `frame`, adapting cleanly across
/// wide (`120x35`) and narrow (`50x14`) terminal viewports.
pub fn render_warroom_frame(frame: &mut Frame<'_>, engine: &ObsidianEngine) {
    let area = frame.area();
    let snap = engine.topology_snapshot();
    let score = engine.last_defense_score;
    let active_rules = engine.detector.active_rule_count();
    let total_rules = engine.detector.rules().len();
    let synth_count = engine
        .detector
        .rules()
        .iter()
        .filter(|r| r.auto_synthesized)
        .count();
    let blocked_edges = snap.edges.iter().filter(|e| e.blocked).count();
    let root_prefix: String = engine.vault.root_hash_hex().chars().take(16).collect();

    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Length(3),
            Constraint::Min(5),
            Constraint::Length(3),
        ])
        .split(area);

    render_header(frame, rows[0], &snap, active_rules, total_rules);
    render_score_gauge(frame, rows[1], score, snap.reachable_crown_jewels);

    if area.width >= 76 {
        let cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(46), Constraint::Percentage(54)])
            .split(rows[2]);
        render_mitre_panel(frame, cols[0], engine, blocked_edges, synth_count);
        render_alert_stream(frame, cols[1], engine);
    } else {
        let stacked = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
            .split(rows[2]);
        render_mitre_panel(frame, stacked[0], engine, blocked_edges, synth_count);
        render_alert_stream(frame, stacked[1], engine);
    }

    render_vault_footer(frame, rows[3], engine.vault.len(), &root_prefix);
}

fn bold_fg(color: Color) -> Style {
    Style::default().fg(color).add_modifier(Modifier::BOLD)
}

fn titled_block(title: &str) -> Block<'_> {
    Block::default().borders(Borders::ALL).title(title)
}

fn render_header(
    frame: &mut Frame<'_>,
    area: Rect,
    snap: &crate::model::TopologySnapshot,
    active_rules: usize,
    total_rules: usize,
) {
    let jewel_tag = if snap.reachable_crown_jewels == 0 {
        Span::styled("CROWN JEWELS: SAFE", bold_fg(Color::Green))
    } else {
        Span::styled(
            format!("CROWN JEWELS EXPOSED: {}", snap.reachable_crown_jewels),
            bold_fg(Color::Red),
        )
    };

    let title = format!(" {ENGINE_NAME} // WAR-ROOM ");
    let header_line = Line::from(vec![
        Span::styled(title, bold_fg(Color::Cyan)),
        Span::raw(" | "),
        jewel_tag,
        Span::raw(format!(
            " | Rules {active_rules}/{total_rules} | Paths: {} | {AUTHOR_NAME}",
            snap.attack_paths.len()
        )),
    ]);

    let widget = Paragraph::new(header_line)
        .block(titled_block("OBSIDIAN-NEXUS COMMAND"))
        .wrap(Wrap { trim: true });
    frame.render_widget(widget, area);
}

fn render_score_gauge(
    frame: &mut Frame<'_>,
    area: Rect,
    score: f64,
    reachable_crown_jewels: usize,
) {
    let ratio = (score / 100.0).clamp(0.0, 1.0);
    let color = if score >= 85.0 && reachable_crown_jewels == 0 {
        Color::Green
    } else if score >= 50.0 {
        Color::Yellow
    } else {
        Color::Red
    };
    let label = format!("Defense Score: {score:.1}/100.0");
    let gauge = Gauge::default()
        .block(titled_block("POSTURE GAUGE"))
        .gauge_style(bold_fg(color))
        .ratio(ratio)
        .label(label);
    frame.render_widget(gauge, area);
}

fn render_mitre_panel(
    frame: &mut Frame<'_>,
    area: Rect,
    engine: &ObsidianEngine,
    blocked_edges: usize,
    synth_count: usize,
) {
    let mut items: Vec<ListItem<'_>> = Vec::new();
    if let Some(ref wg) = engine.last_wargame {
        items.push(ListItem::new(format!(
            "Baseline: {:.1} (Det {:.0}% / Prev {:.0}%) -> Post: {:.1} (Det {:.0}% / Prev {:.0}%)",
            wg.baseline.defense_score,
            wg.baseline.detection_rate_pct,
            wg.baseline.prevention_rate_pct,
            wg.post_hardening.defense_score,
            wg.post_hardening.detection_rate_pct,
            wg.post_hardening.prevention_rate_pct,
        )));
        items.push(ListItem::new(format!(
            "Min-Cut Cuts: {} [{}] | Auto-Rules: {}",
            wg.hardening.choke_point_edges.len(),
            wg.hardening.choke_point_edges.join(","),
            wg.synthesized_rules.len(),
        )));
        for entry in wg.post_hardening.mitre_coverage.iter().take(12) {
            let color = match entry.status.as_str() {
                "PREVENTED" => Color::Green,
                "DETECTED" => Color::Cyan,
                _ => Color::Red,
            };
            items.push(ListItem::new(Line::from(vec![
                Span::styled(format!("{:<9} ", entry.status), bold_fg(color)),
                Span::raw(format!(
                    "{} {:<18} (hits:{})",
                    entry.technique, entry.tactic, entry.hits
                )),
            ])));
        }
    } else {
        items.push(ListItem::new(format!(
            "No war-game run yet | Choke cuts active: {blocked_edges} | Synth rules: {synth_count}"
        )));
        for rule in engine.detector.rules().iter().take(8) {
            let state = if rule.enabled { "ON " } else { "OFF" };
            items.push(ListItem::new(format!(
                "[{state}] {} {} ({})",
                rule.id, rule.technique, rule.name
            )));
        }
    }

    let list = List::new(items).block(titled_block("MITRE ATT&CK & HARDENING"));
    frame.render_widget(list, area);
}

fn render_alert_stream(frame: &mut Frame<'_>, area: Rect, engine: &ObsidianEngine) {
    let mut items: Vec<ListItem<'_>> = Vec::new();
    for alert in engine.recent_alerts.iter().rev().take(10) {
        let color = match alert.severity {
            crate::model::Severity::Critical => Color::Red,
            crate::model::Severity::High => Color::Magenta,
            crate::model::Severity::Medium => Color::Yellow,
            crate::model::Severity::Low => Color::Cyan,
        };
        let sev_tag = format!("[{:<8}] ", alert.severity.as_str());
        items.push(ListItem::new(Line::from(vec![
            Span::styled(sev_tag, bold_fg(color)),
            Span::raw(format!("{} {} @ {}", alert.technique, alert.rule_id, alert.host)),
        ])));
    }
    for action in engine.recent_soar.iter().rev().take(4) {
        items.push(ListItem::new(Line::from(vec![
            Span::styled("[SOAR    ] ", bold_fg(Color::Green)),
            Span::raw(format!("{:?} -> {}", action.action_type, action.target_host)),
        ])));
    }
    if items.is_empty() {
        items.push(ListItem::new("Awaiting telemetry / war-game alerts..."));
    }

    let list = List::new(items).block(titled_block("LIVE ALERTS & SOAR"));
    frame.render_widget(list, area);
}

fn render_vault_footer(frame: &mut Frame<'_>, area: Rect, entries: usize, root_prefix: &str) {
    let text = format!(
        " VAULT: BLAKE3-RFC6962 + Ed25519 | Entries: {entries} \
         | Root: {root_prefix}... | [w] Wargame [h] Harden [r] Reset [q] Quit"
    );
    let footer = Paragraph::new(text)
        .block(titled_block("CRYPTO VAULT"))
        .wrap(Wrap { trim: true });
    frame.render_widget(footer, area);
}

/// Renders a deterministic UTF-8 snapshot of the War-Room dashboard using `TestBackend`.
///
/// Works cleanly in headless CI environments without requiring an interactive TTY.
pub fn render_warroom_snapshot(state: &ObsidianEngine, width: u16, height: u16) -> Result<String> {
    let backend = TestBackend::new(width, height);
    let mut terminal = Terminal::new(backend)
        .map_err(|err| crate::error::NexusError::Internal(err.to_string()))?;
    terminal
        .draw(|frame| render_warroom_frame(frame, state))
        .map_err(|err| crate::error::NexusError::Internal(err.to_string()))?;
    Ok(buffer_to_string(terminal.backend().buffer()))
}

fn buffer_to_string(buffer: &ratatui::buffer::Buffer) -> String {
    let area = buffer.area;
    let mut out = String::new();
    for y in area.top()..area.bottom() {
        let mut line = String::new();
        for x in area.left()..area.right() {
            if let Some(cell) = buffer.cell((x, y)) {
                line.push_str(cell.symbol());
            }
        }
        out.push_str(line.trim_end());
        out.push('\n');
    }
    out
}

/// Launches the interactive `termion` War-Room TUI loop on the controlling terminal.
pub fn run_interactive_tui(engine: &mut ObsidianEngine, seed: u64) -> Result<()> {
    let stdout = io::stdout().into_raw_mode()?.into_alternate_screen()?;
    let backend = TermionBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;
    run_tui_loop(&mut terminal, engine, seed)
}

fn run_tui_loop<B: Backend>(
    terminal: &mut Terminal<B>,
    engine: &mut ObsidianEngine,
    seed: u64,
) -> Result<()> {
    let mut stdin = termion::async_stdin();
    let mut key_buf = [0u8; 1];

    loop {
        terminal
            .draw(|frame| render_warroom_frame(frame, engine))
            .map_err(|err| crate::error::NexusError::Internal(err.to_string()))?;

        match stdin.read(&mut key_buf) {
            Ok(1) => match key_buf[0] {
                b'q' | b'Q' | 3 => break,
                b'w' | b'W' => {
                    let req = WargameRequest {
                        campaign_ids: Vec::new(),
                        seed,
                        max_cuts: 4,
                    };
                    let _ = engine.run_wargame(&req);
                }
                b'h' | b'H' => {
                    let _ = engine.harden_graph(4, true);
                }
                b'r' | b'R' => {
                    let _ = engine.reset_twin();
                }
                _ => {}
            },
            _ => std::thread::sleep(Duration::from_millis(60)),
        }
    }
    Ok(())
}
