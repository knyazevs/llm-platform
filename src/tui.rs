//! Optional full-screen TUI views (prompt composer and access/risk inspector).
use anyhow::{Result, ensure};
use crossterm::{cursor::Show, event::{self, Event, KeyCode, KeyEventKind, KeyModifiers}, execute, terminal::{enable_raw_mode, disable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen}};
use ratatui::{
    backend::CrosstermBackend,
    layout::{Constraint, Layout},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Cell, Gauge, List, ListItem, Paragraph, Row, Table, TableState, Tabs, Wrap},
    Terminal,
};
use serde_json::Value;
use std::io::{self, IsTerminal};
const LIMIT:usize=64*1024;
struct Restore;
impl Drop for Restore { fn drop(&mut self){let _=disable_raw_mode();let _=execute!(io::stdout(),LeaveAlternateScreen,Show);} }
fn safe(s:&str)->String{s.chars().filter(|c|!c.is_control()||*c=='\n'||*c=='\t').collect()}
pub fn compose(model:&str, status:&str)->Result<Option<String>> {
    ensure!(io::stdin().is_terminal()&&io::stdout().is_terminal(),"--tui requires an interactive terminal");
    let _guard=Restore;
    enable_raw_mode()?;
    execute!(io::stdout(),EnterAlternateScreen)?;
    let mut term=Terminal::new(CrosstermBackend::new(io::stdout()))?;
    term.hide_cursor()?;
    let mut draft=String::new();
    loop {
        term.draw(|f|{
            let areas=Layout::vertical([Constraint::Length(3),Constraint::Min(3),Constraint::Length(3)]).split(f.area());
            f.render_widget(Paragraph::new(format!("{} | {}",safe(model),safe(status))).block(Block::default().title(" LLM Code ").borders(Borders::ALL)),areas[0]);
            f.render_widget(Paragraph::new(draft.as_str()).wrap(Wrap{trim:false}).block(Block::default().title(" Prompt ").borders(Borders::ALL)),areas[1]);
            f.render_widget(Paragraph::new("Enter: send | Alt+Enter: newline | Esc/Ctrl+C: exit\nBackspace: delete | /help: commands").wrap(Wrap{trim:false}),areas[2]);
        })?;
        if let Event::Key(k)=event::read()? {
            if !matches!(k.kind,KeyEventKind::Press|KeyEventKind::Repeat){continue;}
            match k.code {
                KeyCode::Esc=>return Ok(None),
                KeyCode::Char('c') if k.modifiers.contains(KeyModifiers::CONTROL)=>return Ok(None),
                KeyCode::Enter if k.modifiers.contains(KeyModifiers::ALT)=>{if draft.len()<LIMIT{draft.push('\n');}},
                KeyCode::Enter=>return Ok(Some(draft)),
                KeyCode::Backspace=>{draft.pop();},
                KeyCode::Char(c) if !c.is_control()&&!k.modifiers.intersects(KeyModifiers::CONTROL|KeyModifiers::ALT)=>{if draft.len()+c.len_utf8()<=LIMIT{draft.push(c);}},
                _=>{}
            }
        }
    }
}

fn str_val(v: &Value) -> String {
    match v {
        Value::Null => "null".into(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => safe(s),
        other => safe(&other.to_string()),
    }
}

fn status_color(status: &str) -> Color {
    match status {
        "allow" | "allowed_by_policy" => Color::Green,
        "verify" | "review_required" => Color::Yellow,
        "deny" | "restricted" | "device_revoked" => Color::Red,
        _ => Color::Cyan,
    }
}

fn score_color(score: u64) -> Color {
    if score >= 80 {
        Color::Red
    } else if score >= 30 {
        Color::Yellow
    } else {
        Color::Green
    }
}

pub fn show_access(v: &Value) -> Result<()> {
    ensure!(io::stdin().is_terminal() && io::stdout().is_terminal(), "TUI requires an interactive terminal");
    let _guard = Restore;
    enable_raw_mode()?;
    execute!(io::stdout(), EnterAlternateScreen)?;
    let mut term = Terminal::new(CrosstermBackend::new(io::stdout()))?;
    term.hide_cursor()?;

    let access_status = str_val(&v["access_status"]);
    let risk_level = str_val(&v["risk_level"]);
    let policy_mode = str_val(&v["policy_mode"]);
    let calc_decision = str_val(&v["calculated_decision"]);
    let eff_decision = str_val(&v["effective_regional_decision"]);
    let score = v["risk_score"].as_u64().unwrap_or(0).min(100);
    let score_note = safe(v["risk_score_note"].as_str().unwrap_or(""));
    let checked_at = str_val(&v["checked_at"]);

    let reasons: Vec<String> = v["reasons"]
        .as_array()
        .map(|a| a.iter().map(str_val).collect())
        .unwrap_or_default();
    let reasons_line = if reasons.is_empty() {
        "none".to_string()
    } else {
        reasons.join(", ")
    };

    let factors: Vec<(String, String, u64, String)> = v["factors"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .map(|f| {
                    (
                        str_val(&f["factor"]),
                        str_val(&f["value"]),
                        f["score_floor"].as_u64().unwrap_or(0),
                        safe(f["note"].as_str().unwrap_or("")),
                    )
                })
                .collect()
        })
        .unwrap_or_default();

    let next_steps: Vec<String> = v["next_steps"]
        .as_array()
        .map(|a| a.iter().map(str_val).collect())
        .unwrap_or_default();
    let limitations: Vec<String> = v["limitations"]
        .as_array()
        .map(|a| a.iter().map(str_val).collect())
        .unwrap_or_default();

    let mut table_state = TableState::default();
    if !factors.is_empty() {
        table_state.select(Some(0));
    }
    let mut tab_idx: usize = 0; // 0 = Factors, 1 = Next Steps & Limitations

    loop {
        term.draw(|f| {
            let root = Layout::vertical([
                Constraint::Length(5), // Summary + Status
                Constraint::Length(3), // Risk Gauge
                Constraint::Length(3), // Tabs
                Constraint::Min(8),    // Main content
                Constraint::Length(4), // Detail / Note
                Constraint::Length(2), // Footer
            ])
            .split(f.area());

            // 1. Summary header
            let st_color = status_color(&access_status);
            let summary_lines = vec![
                Line::from(vec![
                    Span::raw("Status: "),
                    Span::styled(access_status.to_uppercase(), Style::default().fg(st_color).add_modifier(Modifier::BOLD)),
                    Span::raw("   Level: "),
                    Span::styled(risk_level.as_str(), Style::default().fg(st_color)),
                    Span::raw("   Policy: "),
                    Span::styled(policy_mode.as_str(), Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
                ]),
                Line::from(vec![
                    Span::raw("Calculated: "),
                    Span::styled(calc_decision.as_str(), Style::default().add_modifier(Modifier::BOLD)),
                    Span::raw("   Effective: "),
                    Span::styled(eff_decision.as_str(), Style::default().add_modifier(Modifier::BOLD)),
                    Span::raw("   Checked: "),
                    Span::raw(checked_at.as_str()),
                ]),
                Line::from(vec![
                    Span::raw("Reasons: "),
                    Span::styled(reasons_line.as_str(), Style::default().fg(if reasons.is_empty() { Color::DarkGray } else { Color::Yellow })),
                ]),
            ];
            f.render_widget(
                Paragraph::new(summary_lines)
                    .wrap(Wrap { trim: false })
                    .block(Block::default().title(" Access & Risk Report ").borders(Borders::ALL)),
                root[0],
            );

            // 2. Risk score gauge
            let g_color = score_color(score);
            let gauge = Gauge::default()
                .block(Block::default().title(" Risk Score (0-100) ").borders(Borders::ALL))
                .gauge_style(Style::default().fg(g_color).bg(Color::DarkGray))
                .percent(score as u16)
                .label(format!("{score} / 100"));
            f.render_widget(gauge, root[1]);

            // 3. Tabs
            let tabs = Tabs::new(vec![
                format!(" Factors ({}) ", factors.len()),
                format!(" Next Steps ({}) & Limitations ({}) ", next_steps.len(), limitations.len()),
            ])
            .block(Block::default().borders(Borders::ALL))
            .highlight_style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD))
            .select(tab_idx);
            f.render_widget(tabs, root[2]);

            // 4. Main content
            if tab_idx == 0 {
                let header = Row::new(["Factor", "Value", "Floor", "Note"])
                    .style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD))
                    .bottom_margin(1);
                let rows = factors.iter().map(|(name, val, floor, note)| {
                    let floor_style = if *floor >= 80 {
                        Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)
                    } else if *floor > 0 {
                        Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)
                    } else {
                        Style::default().fg(Color::DarkGray)
                    };
                    let val_style = if val == "null" {
                        Style::default().fg(Color::DarkGray)
                    } else if val == "true" && *floor > 0 {
                        Style::default().fg(Color::Red)
                    } else {
                        Style::default()
                    };
                    Row::new(vec![
                        Cell::from(name.as_str()),
                        Cell::from(val.as_str()).style(val_style),
                        Cell::from(floor.to_string()).style(floor_style),
                        Cell::from(note.as_str()),
                    ])
                });
                let table = Table::new(
                    rows,
                    [
                        Constraint::Length(30),
                        Constraint::Length(16),
                        Constraint::Length(7),
                        Constraint::Min(20),
                    ],
                )
                .header(header)
                .block(Block::default().title(" Policy Factors ").borders(Borders::ALL))
                .row_highlight_style(Style::default().bg(Color::DarkGray).add_modifier(Modifier::BOLD))
                .highlight_symbol("▸ ");
                f.render_stateful_widget(table, root[3], &mut table_state);

                // Selected factor detail
                let detail = table_state
                    .selected()
                    .and_then(|i| factors.get(i))
                    .map(|(name, val, floor, note)| {
                        format!("{name} = {val} (score floor: {floor})\n{note}")
                    })
                    .unwrap_or_else(|| score_note.clone());
                f.render_widget(
                    Paragraph::new(detail)
                        .wrap(Wrap { trim: false })
                        .block(Block::default().title(" Factor Detail ").borders(Borders::ALL)),
                    root[4],
                );
            } else {
                let panes = Layout::horizontal([Constraint::Percentage(50), Constraint::Percentage(50)]).split(root[3]);
                let step_items: Vec<ListItem> = if next_steps.is_empty() {
                    vec![ListItem::new("No action required.")]
                } else {
                    next_steps.iter().map(|s| ListItem::new(format!("• {s}"))).collect()
                };
                f.render_widget(
                    List::new(step_items).block(Block::default().title(" Next Steps ").borders(Borders::ALL)),
                    panes[0],
                );
                let lim_items: Vec<ListItem> = limitations.iter().map(|s| ListItem::new(format!("• {s}"))).collect();
                f.render_widget(
                    List::new(lim_items).block(Block::default().title(" Limitations ").borders(Borders::ALL)),
                    panes[1],
                );
                f.render_widget(
                    Paragraph::new(score_note.as_str())
                        .wrap(Wrap { trim: false })
                        .block(Block::default().title(" Score Note ").borders(Borders::ALL)),
                    root[4],
                );
            }

            // 5. Footer
            f.render_widget(
                Paragraph::new("↑/↓ or j/k: scroll factors | PgUp/PgDn: page | Tab/←/→: switch tab | q/Esc/Enter: close")
                    .style(Style::default().fg(Color::DarkGray)),
                root[5],
            );
        })?;

        if let Event::Key(k) = event::read()? {
            if !matches!(k.kind, KeyEventKind::Press | KeyEventKind::Repeat) {
                continue;
            }
            match k.code {
                KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q') => return Ok(()),
                KeyCode::Char('c') if k.modifiers.contains(KeyModifiers::CONTROL) => return Ok(()),
                KeyCode::Tab | KeyCode::Left | KeyCode::Right => {
                    tab_idx = 1 - tab_idx;
                }
                KeyCode::Down | KeyCode::Char('j') if tab_idx == 0 && !factors.is_empty() => {
                    let i = table_state.selected().unwrap_or(0);
                    table_state.select(Some((i + 1).min(factors.len() - 1)));
                }
                KeyCode::Up | KeyCode::Char('k') if tab_idx == 0 && !factors.is_empty() => {
                    let i = table_state.selected().unwrap_or(0);
                    table_state.select(Some(i.saturating_sub(1)));
                }
                KeyCode::PageDown if tab_idx == 0 && !factors.is_empty() => {
                    let i = table_state.selected().unwrap_or(0);
                    table_state.select(Some((i + 8).min(factors.len() - 1)));
                }
                KeyCode::PageUp if tab_idx == 0 && !factors.is_empty() => {
                    let i = table_state.selected().unwrap_or(0);
                    table_state.select(Some(i.saturating_sub(8)));
                }
                _ => {}
            }
        }
    }
}
