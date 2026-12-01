//! Optional full-screen prompt composer; completions and approvals remain inline.
use anyhow::{Result, ensure};
use crossterm::{cursor::Show, event::{self, Event, KeyCode, KeyEventKind, KeyModifiers}, execute, terminal::{enable_raw_mode, disable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen}};
use ratatui::{backend::CrosstermBackend, Terminal, layout::{Constraint, Layout}, widgets::{Block, Borders, Paragraph, Wrap}};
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
