//! Optional full-screen TUI views (prompt composer and access/risk inspector).
use crate::i18n::{self, Lang};
use anyhow::{Result, ensure};
use crossterm::{cursor::Show, event::{self, Event, KeyCode, KeyEventKind, KeyModifiers}, execute, terminal::{enable_raw_mode, disable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen}};
use ratatui::{
    backend::CrosstermBackend,
    layout::{Constraint, Flex, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Cell, Clear, Gauge, List, ListItem, ListState, Paragraph, Row, Table, TableState, Tabs, Wrap},
    Terminal,
};
use serde_json::Value;
use std::io::{self, IsTerminal, Write};

const LIMIT: usize = 64 * 1024;

struct Restore;
impl Drop for Restore {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen, Show);
    }
}

fn safe(s: &str) -> String {
    s.chars().filter(|c| !c.is_control() || *c == '\n' || *c == '\t').collect()
}

pub fn compose(model: &str, status: &str) -> Result<Option<String>> {
    ensure!(io::stdin().is_terminal() && io::stdout().is_terminal(), "--tui requires an interactive terminal");
    let _guard = Restore;
    enable_raw_mode()?;
    execute!(io::stdout(), EnterAlternateScreen)?;
    let mut term = Terminal::new(CrosstermBackend::new(io::stdout()))?;
    term.hide_cursor()?;
    let mut draft = String::new();
    loop {
        term.draw(|f| {
            let areas = Layout::vertical([Constraint::Length(3), Constraint::Min(3), Constraint::Length(3)]).split(f.area());
            f.render_widget(Paragraph::new(format!("{} | {}", safe(model), safe(status))).block(Block::default().title(" LLM Code ").borders(Borders::ALL)), areas[0]);
            f.render_widget(Paragraph::new(draft.as_str()).wrap(Wrap { trim: false }).block(Block::default().title(" Prompt ").borders(Borders::ALL)), areas[1]);
            f.render_widget(Paragraph::new("Enter: send | Alt+Enter: newline | Esc/Ctrl+C: exit\nBackspace: delete | /help: commands").wrap(Wrap { trim: false }), areas[2]);
        })?;
        if let Event::Key(k) = event::read()? {
            if !matches!(k.kind, KeyEventKind::Press | KeyEventKind::Repeat) {
                continue;
            }
            match k.code {
                KeyCode::Esc => return Ok(None),
                KeyCode::Char('c') if k.modifiers.contains(KeyModifiers::CONTROL) => return Ok(None),
                KeyCode::Enter if k.modifiers.contains(KeyModifiers::ALT) => {
                    if draft.len() < LIMIT {
                        draft.push('\n');
                    }
                }
                KeyCode::Enter => return Ok(Some(draft)),
                KeyCode::Backspace => {
                    draft.pop();
                }
                KeyCode::Char(c) if !c.is_control() && !k.modifiers.intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) => {
                    if draft.len() + c.len_utf8() <= LIMIT {
                        draft.push(c);
                    }
                }
                _ => {}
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

fn centered_rect(area: Rect, percent_x: u16, percent_y: u16) -> Rect {
    let vertical = Layout::vertical([Constraint::Percentage(percent_y)]).flex(Flex::Center).split(area);
    Layout::horizontal([Constraint::Percentage(percent_x)]).flex(Flex::Center).split(vertical[0])[0]
}

pub fn show_access(v: &Value, mut lang: Lang) -> Result<()> {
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
    let score_note_raw = safe(v["risk_score_note"].as_str().unwrap_or(""));
    let checked_at = str_val(&v["checked_at"]);

    let reasons_raw: Vec<String> = v["reasons"]
        .as_array()
        .map(|a| a.iter().map(str_val).collect())
        .unwrap_or_default();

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

    let next_steps_raw: Vec<String> = v["next_steps"]
        .as_array()
        .map(|a| a.iter().map(str_val).collect())
        .unwrap_or_default();
    let limitations_raw: Vec<String> = v["limitations"]
        .as_array()
        .map(|a| a.iter().map(str_val).collect())
        .unwrap_or_default();

    let mut table_state = TableState::default();
    if !factors.is_empty() {
        table_state.select(Some(0));
    }
    let mut info_items_state = ListState::default();
    let total_info = next_steps_raw.len() + limitations_raw.len();
    if total_info > 0 {
        info_items_state.select(Some(0));
    }
    let mut tab_idx: usize = 0; // 0 = Factors, 1 = Next Steps & Limitations
    let mut show_detail = false;

    loop {
        term.draw(|f| {
            let root = Layout::vertical([
                Constraint::Length(5), // Summary + Status
                Constraint::Length(3), // Risk Gauge
                Constraint::Length(3), // Tabs
                Constraint::Min(8),    // Main content
                Constraint::Length(4), // Preview Note
                Constraint::Length(2), // Footer
            ])
            .split(f.area());

            let reasons_line = if reasons_raw.is_empty() {
                if lang == Lang::Ru { "нет".into() } else { "none".into() }
            } else {
                reasons_raw.iter().map(|r| i18n::tr_reason(lang, r)).collect::<Vec<_>>().join(", ")
            };

            let st_color = status_color(&access_status);
            let (lbl_status, lbl_level, lbl_policy, lbl_calc, lbl_eff, lbl_checked, lbl_reasons, title_summary, title_gauge) = match lang {
                Lang::Ru => ("Статус: ", "   Уровень: ", "   Политика: ", "Расчёт: ", "   Итог: ", "   Время: ", "Причины: ", " Отчёт доступа и рисков [RU] ", " Индекс риска (0-100) "),
                Lang::En => ("Status: ", "   Level: ", "   Policy: ", "Calculated: ", "   Effective: ", "   Checked: ", "Reasons: ", " Access & Risk Report [EN] ", " Risk Score (0-100) "),
            };

            let summary_lines = vec![
                Line::from(vec![
                    Span::raw(lbl_status),
                    Span::styled(i18n::tr_status(lang, &access_status), Style::default().fg(st_color).add_modifier(Modifier::BOLD)),
                    Span::raw(lbl_level),
                    Span::styled(i18n::tr_status(lang, &risk_level), Style::default().fg(st_color)),
                    Span::raw(lbl_policy),
                    Span::styled(i18n::tr_mode(lang, &policy_mode), Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
                ]),
                Line::from(vec![
                    Span::raw(lbl_calc),
                    Span::styled(i18n::tr_status(lang, &calc_decision), Style::default().add_modifier(Modifier::BOLD)),
                    Span::raw(lbl_eff),
                    Span::styled(i18n::tr_status(lang, &eff_decision), Style::default().add_modifier(Modifier::BOLD)),
                    Span::raw(lbl_checked),
                    Span::raw(checked_at.as_str()),
                ]),
                Line::from(vec![
                    Span::raw(lbl_reasons),
                    Span::styled(reasons_line.as_str(), Style::default().fg(if reasons_raw.is_empty() { Color::DarkGray } else { Color::Yellow })),
                ]),
            ];
            f.render_widget(
                Paragraph::new(summary_lines)
                    .wrap(Wrap { trim: false })
                    .block(Block::default().title(title_summary).borders(Borders::ALL)),
                root[0],
            );

            let g_color = score_color(score);
            let gauge = Gauge::default()
                .block(Block::default().title(title_gauge).borders(Borders::ALL))
                .gauge_style(Style::default().fg(g_color).bg(Color::DarkGray))
                .percent(score as u16)
                .label(format!("{score} / 100"));
            f.render_widget(gauge, root[1]);

            let tab_titles = match lang {
                Lang::Ru => vec![
                    format!(" Факторы ({}) ", factors.len()),
                    format!(" Рекомендации ({}) и ограничения ({}) ", next_steps_raw.len(), limitations_raw.len()),
                ],
                Lang::En => vec![
                    format!(" Factors ({}) ", factors.len()),
                    format!(" Next Steps ({}) & Limitations ({}) ", next_steps_raw.len(), limitations_raw.len()),
                ],
            };
            let tabs = Tabs::new(tab_titles)
                .block(Block::default().borders(Borders::ALL))
                .highlight_style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD))
                .select(tab_idx);
            f.render_widget(tabs, root[2]);

            if tab_idx == 0 {
                let (h_factor, h_val, h_floor, h_what, title_table, title_detail) = match lang {
                    Lang::Ru => ("Фактор", "Значение", "Баллы", "Описание", " Факторы политики (Enter — подробно) ", " Краткая справка "),
                    Lang::En => ("Factor", "Value", "Points", "Summary", " Policy Factors (Enter — details) ", " Quick Summary "),
                };
                let header = Row::new([h_factor, h_val, h_floor, h_what])
                    .style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD))
                    .bottom_margin(1);
                let rows = factors.iter().map(|(name, val, floor, _note)| {
                    let info = i18n::factor_info(lang, name);
                    let display_val = i18n::tr_value(lang, val);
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
                    let pts_text = if *floor > 0 { format!("+{floor}") } else { "0".into() };
                    Row::new(vec![
                        Cell::from(info.title),
                        Cell::from(display_val).style(val_style),
                        Cell::from(pts_text).style(floor_style),
                        Cell::from(info.what),
                    ])
                });
                let table = Table::new(
                    rows,
                    [
                        Constraint::Length(34),
                        Constraint::Length(18),
                        Constraint::Length(7),
                        Constraint::Min(20),
                    ],
                )
                .header(header)
                .block(Block::default().title(title_table).borders(Borders::ALL))
                .row_highlight_style(Style::default().bg(Color::DarkGray).add_modifier(Modifier::BOLD))
                .highlight_symbol("▸ ");
                f.render_stateful_widget(table, root[3], &mut table_state);

                let detail = table_state
                    .selected()
                    .and_then(|i| factors.get(i))
                    .map(|(name, val, floor, _note)| {
                        let info = i18n::factor_info(lang, name);
                        let dval = i18n::tr_value(lang, val);
                        if lang == Lang::Ru {
                            format!("{} [{}] = {} (баллы: +{})\n{}", info.title, name, dval, floor, info.impact)
                        } else {
                            format!("{} [{}] = {} (points: +{})\n{}", info.title, name, dval, floor, info.impact)
                        }
                    })
                    .unwrap_or_else(|| i18n::tr_server_text(lang, &score_note_raw));
                f.render_widget(
                    Paragraph::new(detail)
                        .wrap(Wrap { trim: false })
                        .block(Block::default().title(title_detail).borders(Borders::ALL)),
                    root[4],
                );
            } else {
                let (title_list, title_note, prefix_step, prefix_lim, empty_step) = match lang {
                    Lang::Ru => (" Рекомендации и ограничения (Enter — подробно) ", " Пояснение к оценке ", "[Шаг] ", "[Огран.] ", "Дополнительных действий не требуется."),
                    Lang::En => (" Recommendations & Limitations (Enter — details) ", " Score Note ", "[Step] ", "[Limit] ", "No action required."),
                };
                let mut items: Vec<ListItem> = Vec::new();
                if next_steps_raw.is_empty() {
                    items.push(ListItem::new(format!("{prefix_step}{empty_step}")));
                } else {
                    for s in &next_steps_raw {
                        items.push(ListItem::new(format!("{prefix_step}{}", i18n::tr_server_text(lang, s))));
                    }
                }
                for l in &limitations_raw {
                    items.push(ListItem::new(format!("{prefix_lim}{}", i18n::tr_server_text(lang, l))));
                }
                let list = List::new(items)
                    .block(Block::default().title(title_list).borders(Borders::ALL))
                    .highlight_style(Style::default().bg(Color::DarkGray).add_modifier(Modifier::BOLD))
                    .highlight_symbol("▸ ");
                f.render_stateful_widget(list, root[3], &mut info_items_state);

                f.render_widget(
                    Paragraph::new(i18n::tr_server_text(lang, &score_note_raw))
                        .wrap(Wrap { trim: false })
                        .block(Block::default().title(title_note).borders(Borders::ALL)),
                    root[4],
                );
            }

            let footer_text = match lang {
                Lang::Ru => "↑/↓ или j/k: выбор | Enter/Space: подробно | Tab: вкладка | l: язык (RU/EN) | q/Esc: выход",
                Lang::En => "↑/↓ or j/k: select | Enter/Space: details | Tab: switch tab | l: lang (RU/EN) | q/Esc: close",
            };
            f.render_widget(
                Paragraph::new(footer_text).style(Style::default().fg(Color::DarkGray)),
                root[5],
            );

            // Detail modal overlay
            if show_detail {
                let popup_area = centered_rect(f.area(), 76, 65);
                f.render_widget(Clear, popup_area);
                let (modal_title, modal_lines) = if tab_idx == 0 {
                    if let Some((name, val, floor, note)) = table_state.selected().and_then(|i| factors.get(i)) {
                        let info = i18n::factor_info(lang, name);
                        let dval = i18n::tr_value(lang, val);
                        let lines = if lang == Lang::Ru {
                            vec![
                                Line::from(vec![
                                    Span::styled(info.title, Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
                                    Span::raw(format!("  ({name})")),
                                ]),
                                Line::from(""),
                                Line::from(vec![
                                    Span::styled("Текущее значение: ", Style::default().add_modifier(Modifier::BOLD)),
                                    Span::raw(dval),
                                    Span::raw("   |   "),
                                    Span::styled("Вклад в риск: ", Style::default().add_modifier(Modifier::BOLD)),
                                    Span::styled(format!("+{floor} баллов"), Style::default().fg(score_color(*floor)).add_modifier(Modifier::BOLD)),
                                ]),
                                Line::from(""),
                                Line::from(Span::styled("Что это значит:", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD))),
                                Line::from(info.what),
                                Line::from(""),
                                Line::from(Span::styled("Как влияет на решение:", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD))),
                                Line::from(info.impact),
                                Line::from(""),
                                Line::from(Span::styled("Примечание сервера:", Style::default().fg(Color::DarkGray).add_modifier(Modifier::BOLD))),
                                Line::from(Span::styled(note.as_str(), Style::default().fg(Color::DarkGray))),
                                Line::from(""),
                                Line::from(Span::styled("Нажмите Enter, Esc или q для возврата к списку", Style::default().fg(Color::DarkGray))),
                            ]
                        } else {
                            vec![
                                Line::from(vec![
                                    Span::styled(info.title, Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
                                    Span::raw(format!("  ({name})")),
                                ]),
                                Line::from(""),
                                Line::from(vec![
                                    Span::styled("Current value: ", Style::default().add_modifier(Modifier::BOLD)),
                                    Span::raw(dval),
                                    Span::raw("   |   "),
                                    Span::styled("Score floor: ", Style::default().add_modifier(Modifier::BOLD)),
                                    Span::styled(floor.to_string(), Style::default().fg(score_color(*floor)).add_modifier(Modifier::BOLD)),
                                ]),
                                Line::from(""),
                                Line::from(Span::styled("What it means:", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD))),
                                Line::from(info.what),
                                Line::from(""),
                                Line::from(Span::styled("Policy impact:", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD))),
                                Line::from(info.impact),
                                Line::from(""),
                                Line::from(Span::styled("Server note:", Style::default().fg(Color::DarkGray).add_modifier(Modifier::BOLD))),
                                Line::from(Span::styled(note.as_str(), Style::default().fg(Color::DarkGray))),
                                Line::from(""),
                                Line::from(Span::styled("Press Enter, Esc or q to return", Style::default().fg(Color::DarkGray))),
                            ]
                        };
                        (if lang == Lang::Ru { " Подробности фактора " } else { " Factor Details " }, lines)
                    } else {
                        (" Details ", vec![])
                    }
                } else {
                    let idx = info_items_state.selected().unwrap_or(0);
                    let steps_count = next_steps_raw.len().max(1);
                    let (kind, raw_text) = if idx < steps_count {
                        let txt = next_steps_raw.get(idx).map(String::as_str).unwrap_or("No action required.");
                        (if lang == Lang::Ru { "Рекомендация" } else { "Next Step" }, txt)
                    } else {
                        let txt = limitations_raw.get(idx - steps_count).map(String::as_str).unwrap_or("");
                        (if lang == Lang::Ru { "Ограничение" } else { "Limitation" }, txt)
                    };
                    let translated = i18n::tr_server_text(lang, raw_text);
                    let lines = vec![
                        Line::from(Span::styled(kind, Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD))),
                        Line::from(""),
                        Line::from(translated),
                        Line::from(""),
                        Line::from(Span::styled(raw_text, Style::default().fg(Color::DarkGray))),
                        Line::from(""),
                        Line::from(Span::styled(
                            if lang == Lang::Ru { "Нажмите Enter, Esc или q для возврата" } else { "Press Enter, Esc or q to return" },
                            Style::default().fg(Color::DarkGray),
                        )),
                    ];
                    (if lang == Lang::Ru { " Подробности пункта " } else { " Item Details " }, lines)
                };

                f.render_widget(
                    Paragraph::new(modal_lines)
                        .wrap(Wrap { trim: false })
                        .block(Block::default().title(modal_title).borders(Borders::ALL).border_style(Style::default().fg(Color::Cyan))),
                    popup_area,
                );
            }
        })?;

        if let Event::Key(k) = event::read()? {
            if !matches!(k.kind, KeyEventKind::Press | KeyEventKind::Repeat) {
                continue;
            }
            if k.code == KeyCode::Char('c') && k.modifiers.contains(KeyModifiers::CONTROL) {
                return Ok(());
            }
            if show_detail {
                match k.code {
                    KeyCode::Esc | KeyCode::Enter | KeyCode::Char(' ') | KeyCode::Char('q') | KeyCode::Char('d') => {
                        show_detail = false;
                    }
                    KeyCode::Char('l') => lang = lang.toggle(),
                    _ => {}
                }
                continue;
            }
            match k.code {
                KeyCode::Esc | KeyCode::Char('q') => return Ok(()),
                KeyCode::Char('l') => lang = lang.toggle(),
                KeyCode::Enter | KeyCode::Char(' ') | KeyCode::Char('d') => {
                    show_detail = true;
                }
                KeyCode::Tab | KeyCode::Left | KeyCode::Right => {
                    tab_idx = 1 - tab_idx;
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    if tab_idx == 0 && !factors.is_empty() {
                        let i = table_state.selected().unwrap_or(0);
                        table_state.select(Some((i + 1).min(factors.len() - 1)));
                    } else if tab_idx == 1 {
                        let max_idx = next_steps_raw.len().max(1) + limitations_raw.len();
                        let i = info_items_state.selected().unwrap_or(0);
                        if max_idx > 0 {
                            info_items_state.select(Some((i + 1).min(max_idx - 1)));
                        }
                    }
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    if tab_idx == 0 && !factors.is_empty() {
                        let i = table_state.selected().unwrap_or(0);
                        table_state.select(Some(i.saturating_sub(1)));
                    } else if tab_idx == 1 {
                        let i = info_items_state.selected().unwrap_or(0);
                        info_items_state.select(Some(i.saturating_sub(1)));
                    }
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

pub fn pick_model(models: &[String], current: Option<&str>, lang: Lang) -> Result<Option<String>> {
    ensure!(io::stdin().is_terminal() && io::stdout().is_terminal(), "TUI requires an interactive terminal");
    let _guard = Restore;
    enable_raw_mode()?;
    execute!(io::stdout(), EnterAlternateScreen)?;
    let mut term = Terminal::new(CrosstermBackend::new(io::stdout()))?;
    term.hide_cursor()?;

    let mut query = String::new();
    let mut state = ListState::default();
    let mut filtered: Vec<&String> = models.iter().collect();
    if let Some(cur) = current {
        if let Some(pos) = filtered.iter().position(|m| m.as_str() == cur) {
            state.select(Some(pos));
        } else if !filtered.is_empty() {
            state.select(Some(0));
        }
    } else if !filtered.is_empty() {
        state.select(Some(0));
    }

    loop {
        let q_lower = query.to_ascii_lowercase();
        filtered = models
            .iter()
            .filter(|m| q_lower.is_empty() || m.to_ascii_lowercase().contains(&q_lower))
            .collect();
        if filtered.is_empty() {
            state.select(None);
        } else {
            let sel = state.selected().unwrap_or(0).min(filtered.len() - 1);
            state.select(Some(sel));
        }

        term.draw(|f| {
            let areas = Layout::vertical([
                Constraint::Length(3),
                Constraint::Min(5),
                Constraint::Length(2),
            ])
            .split(f.area());

            let (title_search, title_list, footer) = match lang {
                Lang::Ru => (
                    format!(" Поиск модели ({} из {}) ", filtered.len(), models.len()),
                    " Доступные модели (текущая отмечена *) ",
                    "Введите текст для фильтра | ↑/↓ или PgUp/PgDn: выбор | Enter: выбрать | Esc: отмена",
                ),
                Lang::En => (
                    format!(" Search Models ({} of {}) ", filtered.len(), models.len()),
                    " Available Models (current marked *) ",
                    "Type to filter | ↑/↓ or PgUp/PgDn: navigate | Enter: select | Esc: cancel",
                ),
            };

            f.render_widget(
                Paragraph::new(query.as_str()).block(Block::default().title(title_search).borders(Borders::ALL)),
                areas[0],
            );

            let items: Vec<ListItem> = filtered
                .iter()
                .map(|m| {
                    let prefix = if current == Some(m.as_str()) { "* " } else { "  " };
                    ListItem::new(format!("{prefix}{}", safe(m)))
                })
                .collect();

            let list = List::new(items)
                .block(Block::default().title(title_list).borders(Borders::ALL))
                .highlight_style(Style::default().bg(Color::DarkGray).fg(Color::Cyan).add_modifier(Modifier::BOLD))
                .highlight_symbol("▸ ");
            f.render_stateful_widget(list, areas[1], &mut state);

            f.render_widget(
                Paragraph::new(footer).style(Style::default().fg(Color::DarkGray)),
                areas[2],
            );
        })?;

        if let Event::Key(k) = event::read()? {
            if !matches!(k.kind, KeyEventKind::Press | KeyEventKind::Repeat) {
                continue;
            }
            match k.code {
                KeyCode::Esc => return Ok(None),
                KeyCode::Char('c') if k.modifiers.contains(KeyModifiers::CONTROL) => return Ok(None),
                KeyCode::Enter => {
                    return Ok(state.selected().and_then(|i| filtered.get(i)).map(|s| (*s).clone()));
                }
                KeyCode::Down if !filtered.is_empty() => {
                    let i = state.selected().unwrap_or(0);
                    state.select(Some((i + 1).min(filtered.len() - 1)));
                }
                KeyCode::Up if !filtered.is_empty() => {
                    let i = state.selected().unwrap_or(0);
                    state.select(Some(i.saturating_sub(1)));
                }
                KeyCode::PageDown if !filtered.is_empty() => {
                    let i = state.selected().unwrap_or(0);
                    state.select(Some((i + 12).min(filtered.len() - 1)));
                }
                KeyCode::PageUp if !filtered.is_empty() => {
                    let i = state.selected().unwrap_or(0);
                    state.select(Some(i.saturating_sub(12)));
                }
                KeyCode::Backspace => {
                    query.pop();
                }
                KeyCode::Char(c) if !c.is_control() && !k.modifiers.intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) => {
                    if query.len() < 128 {
                        query.push(c);
                    }
                }
                _ => {}
            }
        }
    }
}

pub struct MenuState {
    pub agent: bool,
    pub plan: bool,
    pub shell: bool,
    pub git: bool,
    pub approval: String,
    pub model: String,
}

pub enum PromptInput {
    Line(String),
    Command(&'static str),
    Eof,
}

fn toggle_label(on: bool, lang: Lang) -> &'static str {
    match (lang, on) {
        (Lang::Ru, true) => "[ВКЛ]",
        (Lang::Ru, false) => "[ВЫКЛ]",
        (Lang::En, true) => "[ON]",
        (Lang::En, false) => "[OFF]",
    }
}

pub fn command_menu(state: &mut MenuState, lang: Lang) -> Result<Option<&'static str>> {
    ensure!(io::stdin().is_terminal() && io::stdout().is_terminal(), "TUI requires an interactive terminal");
    let _guard = Restore;
    enable_raw_mode()?;
    execute!(io::stdout(), EnterAlternateScreen)?;
    let mut term = Terminal::new(CrosstermBackend::new(io::stdout()))?;
    term.hide_cursor()?;

    let mut query = String::new();
    let mut list_state = ListState::default();
    list_state.select(Some(0));

    loop {
        let entries: Vec<(&'static str, String, bool)> = vec![
            ("/agent", format!("{} — {}", toggle_label(state.agent, lang), if lang == Lang::Ru { "Режим агента (инструменты)" } else { "Agent mode (tools)" }), true),
            ("/plan", format!("{} — {}", toggle_label(state.plan, lang), if lang == Lang::Ru { "Только чтение (plan)" } else { "Read-only (plan)" }), true),
            ("/shell", format!("{} — {}", toggle_label(state.shell, lang), if lang == Lang::Ru { "Выполнение команд и скриптов" } else { "Shell & script execution" }), true),
            ("/git", format!("{} — {}", toggle_label(state.git, lang), if lang == Lang::Ru { "Git-инструменты" } else { "Git tools" }), true),
            ("/approval", format!("[{}] — {}", state.approval, if lang == Lang::Ru { "Режим подтверждения (ask / auto-read / auto)" } else { "Approval mode (ask / auto-read / auto)" }), true),
            ("/models", format!("[{}] — {}", safe(&state.model), if lang == Lang::Ru { "Выбрать модель" } else { "Pick model" }), false),
            ("/access", if lang == Lang::Ru { "Отчёт доступа и рисков".into() } else { "Access & risk report".into() }, false),
            ("/status", if lang == Lang::Ru { "Текущий статус".into() } else { "Current status".into() }, false),
            ("/permissions", if lang == Lang::Ru { "Права инструментов".into() } else { "Tool permissions".into() }, false),
            ("/clear", if lang == Lang::Ru { "Очистить историю диалога".into() } else { "Clear conversation history".into() }, false),
            ("/exit", if lang == Lang::Ru { "Выход".into() } else { "Exit".into() }, false),
        ];

        let q_lower = query.to_ascii_lowercase();
        let filtered: Vec<&(&'static str, String, bool)> = entries
            .iter()
            .filter(|(cmd, desc, _)| q_lower.is_empty() || cmd.contains(&q_lower) || desc.to_ascii_lowercase().contains(&q_lower))
            .collect();

        if filtered.is_empty() {
            list_state.select(None);
        } else {
            let sel = list_state.selected().unwrap_or(0).min(filtered.len() - 1);
            list_state.select(Some(sel));
        }

        term.draw(|f| {
            let areas = Layout::vertical([
                Constraint::Length(3),
                Constraint::Min(6),
                Constraint::Length(2),
            ])
            .split(f.area());

            let (title_search, title_list, footer) = match lang {
                Lang::Ru => (
                    format!(" Быстрые команды (фильтр: /{}) ", query),
                    " Меню команд и переключателей ",
                    "↑/↓: выбор | Space: переключить | Enter: применить/открыть | Esc: назад к вводу",
                ),
                Lang::En => (
                    format!(" Quick Commands (filter: /{}) ", query),
                    " Command & Toggle Menu ",
                    "↑/↓: navigate | Space: toggle | Enter: apply/run | Esc: back to prompt",
                ),
            };

            f.render_widget(
                Paragraph::new(format!("/{query}")).block(Block::default().title(title_search).borders(Borders::ALL)),
                areas[0],
            );

            let items: Vec<ListItem> = filtered
                .iter()
                .map(|(cmd, desc, _)| ListItem::new(format!("{cmd:<12} {desc}")))
                .collect();

            let list = List::new(items)
                .block(Block::default().title(title_list).borders(Borders::ALL))
                .highlight_style(Style::default().bg(Color::DarkGray).fg(Color::Cyan).add_modifier(Modifier::BOLD))
                .highlight_symbol("▸ ");
            f.render_stateful_widget(list, areas[1], &mut list_state);

            f.render_widget(
                Paragraph::new(footer).style(Style::default().fg(Color::DarkGray)),
                areas[2],
            );
        })?;

        if let Event::Key(k) = event::read()? {
            if !matches!(k.kind, KeyEventKind::Press | KeyEventKind::Repeat) {
                continue;
            }
            match k.code {
                KeyCode::Esc => return Ok(None),
                KeyCode::Char('c') if k.modifiers.contains(KeyModifiers::CONTROL) => return Ok(None),
                KeyCode::Down if !filtered.is_empty() => {
                    let i = list_state.selected().unwrap_or(0);
                    list_state.select(Some((i + 1).min(filtered.len() - 1)));
                }
                KeyCode::Up if !filtered.is_empty() => {
                    let i = list_state.selected().unwrap_or(0);
                    list_state.select(Some(i.saturating_sub(1)));
                }
                KeyCode::Char(' ') | KeyCode::Enter => {
                    if let Some(&&(cmd, _, is_toggle)) = list_state.selected().and_then(|i| filtered.get(i)) {
                        match cmd {
                            "/agent" => state.agent = !state.agent,
                            "/plan" => state.plan = !state.plan,
                            "/shell" => state.shell = !state.shell,
                            "/git" => state.git = !state.git,
                            "/approval" => {
                                state.approval = match state.approval.as_str() {
                                    "ask" => "auto-read".into(),
                                    "auto-read" => "auto".into(),
                                    _ => "ask".into(),
                                };
                            }
                            _ => return Ok(Some(cmd)),
                        }
                        if k.code == KeyCode::Enter && !is_toggle {
                            return Ok(Some(cmd));
                        }
                        if k.code == KeyCode::Enter && is_toggle {
                            return Ok(None);
                        }
                    }
                }
                KeyCode::Backspace => {
                    query.pop();
                }
                KeyCode::Char(c) if !c.is_control() && !k.modifiers.intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) => {
                    if query.len() < 32 {
                        query.push(c);
                    }
                }
                _ => {}
            }
        }
    }
}

pub fn read_prompt_or_slash(menu_state: &mut MenuState, lang: Lang) -> Result<PromptInput> {
    print!("> ");
    io::stdout().flush()?;
    enable_raw_mode()?;
    let mut line = String::new();
    let res = loop {
        if let Event::Key(k) = event::read()? {
            if !matches!(k.kind, KeyEventKind::Press | KeyEventKind::Repeat) {
                continue;
            }
            match k.code {
                KeyCode::Char('c') if k.modifiers.contains(KeyModifiers::CONTROL) => {
                    println!("^C");
                    break PromptInput::Eof;
                }
                KeyCode::Char('d') if k.modifiers.contains(KeyModifiers::CONTROL) && line.is_empty() => {
                    println!();
                    break PromptInput::Eof;
                }
                KeyCode::Enter => {
                    println!();
                    break PromptInput::Line(line);
                }
                KeyCode::Backspace => {
                    if line.pop().is_some() {
                        print!("\x08 \x08");
                        io::stdout().flush()?;
                    }
                }
                KeyCode::Char('/') if line.is_empty() => {
                    let _ = disable_raw_mode();
                    println!("/");
                    if let Some(cmd) = command_menu(menu_state, lang)? {
                        break PromptInput::Command(cmd);
                    } else {
                        break PromptInput::Line(String::new());
                    }
                }
                KeyCode::Char(c) if !c.is_control() && !k.modifiers.intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) => {
                    line.push(c);
                    print!("{c}");
                    io::stdout().flush()?;
                }
                _ => {}
            }
        }
    };
    let _ = disable_raw_mode();
    Ok(res)
}
