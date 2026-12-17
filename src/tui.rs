//! `openpet watch`: Quill and the lens, live.

use crate::audit::{self, Decision, Entry, Report};
use crate::lens::{self, AgentUsage, Usage};
use crate::paths::Paths;
use crate::pet::{self, Mood};
use crate::util::{clock, now_unix_ms, one_line, parse_rfc3339_ms};
use ratatui::Frame;
use ratatui::crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Cell, Paragraph, Row, Table, TableState, Wrap};
use std::sync::mpsc;
use std::time::{Duration, Instant, SystemTime};

struct App {
    paths: Paths,
    report: Report,
    stamp: Option<(u64, SystemTime)>,
    /// MACs of every intact entry seen so far, to notice rewrites and cuts.
    seen: Vec<String>,
    tamper: Option<String>,
    usage: Option<Usage>,
    usage_rx: mpsc::Receiver<Usage>,
    table: TableState,
    tick: u64,
    note: Option<(String, Instant)>,
    /// Only in the demo folder: `openpet demo` starting over is not tampering.
    demo_reset: Option<String>,
    /// Your pet's name, from `openpet rename` or its hatching.
    pet_name: String,
}

fn demo_reset_marker(paths: &Paths) -> Option<String> {
    if paths.home != crate::demo::demo_home() {
        return None;
    }
    std::fs::read_to_string(paths.home.join(crate::demo::RESET_MARKER)).ok()
}

fn stamp(paths: &Paths) -> Option<(u64, SystemTime)> {
    let m = std::fs::metadata(paths.log()).ok()?;
    Some((m.len(), m.modified().ok()?))
}

impl App {
    fn new(paths: Paths) -> App {
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(lens::read_all());
        });
        let report = audit::verify(&paths);
        let soul = crate::companion::load_or_hatch(&paths);
        let pet_name = crate::companion::name_of(&soul, &crate::companion::bones(&soul.seed));
        let mut app = App {
            pet_name,
            stamp: stamp(&paths),
            seen: Vec::new(),
            tamper: None,
            usage: None,
            usage_rx: rx,
            table: TableState::default().with_selected(Some(0)),
            tick: 0,
            note: None,
            demo_reset: demo_reset_marker(&paths),
            paths,
            report,
        };
        app.absorb();
        app
    }

    fn absorb(&mut self) {
        let r = &self.report;
        if let Some(b) = &r.broken {
            self.tamper = Some(format!("Line {}: {}.", b.line, b.why));
        }
        let good: Vec<&String> = r.entries.iter().take(r.good).map(|e| &e.mac).collect();
        let overlap = good.len().min(self.seen.len());
        if self.tamper.is_some() {
            // Keep the first explanation; it is the most specific one.
        } else if good.len() < self.seen.len() {
            self.tamper = Some(format!(
                "I had seen {} entries; now only {} hold together.",
                self.seen.len(),
                good.len()
            ));
        } else if let Some(i) = (0..overlap).find(|&i| good[i] != &self.seen[i]) {
            self.tamper = Some(format!("Entry #{} was rewritten after I saw it.", i + 1));
        }
        if good.len() >= self.seen.len() && self.tamper.is_none() {
            self.seen = good.into_iter().cloned().collect();
        }
    }

    fn refresh(&mut self, force: bool) {
        if let Ok(u) = self.usage_rx.try_recv() {
            self.usage = Some(u);
        }
        let reset = demo_reset_marker(&self.paths);
        if reset != self.demo_reset {
            self.demo_reset = reset;
            self.tamper = None;
            self.seen.clear();
            self.table.select(Some(0));
            self.note = Some(("The demo started over.".into(), Instant::now()));
            self.stamp = None;
        }
        let s = stamp(&self.paths);
        if force || s != self.stamp {
            self.stamp = s;
            self.report = audit::verify(&self.paths);
            self.absorb();
        }
    }

    fn newest(&self) -> Option<&Entry> {
        self.report.entries.last()
    }

    fn mood(&self) -> Mood {
        let age = self
            .newest()
            .and_then(|e| parse_rfc3339_ms(&e.ts))
            .map(|t| now_unix_ms().saturating_sub(t) as f64 / 1000.0)
            .unwrap_or(f64::MAX);
        pet::mood(self.newest(), age, self.tamper.is_some())
    }
}

fn decision_style(d: Decision) -> Style {
    match d {
        Decision::Allow => Style::new().fg(Color::Green),
        Decision::Ask => Style::new().fg(Color::Yellow),
        Decision::Deny => Style::new().fg(Color::Red).add_modifier(Modifier::BOLD),
    }
}

fn entry_style(e: &crate::audit::Entry) -> Style {
    if e.watched() {
        decision_style(e.decision)
            .remove_modifier(Modifier::BOLD)
            .add_modifier(Modifier::ITALIC)
    } else {
        decision_style(e.decision)
    }
}

fn mood_color(m: Mood) -> Color {
    match m {
        Mood::Sleepy => Color::DarkGray,
        Mood::Busy | Mood::Content => Color::Cyan,
        Mood::Curious => Color::Yellow,
        Mood::Spiky => Color::Red,
        Mood::Shocked => Color::Magenta,
    }
}

fn panel(title: &str) -> Block<'_> {
    Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(Style::new().fg(Color::DarkGray))
        .title(Span::styled(format!(" {title} "), Style::new().bold()))
}

fn draw(f: &mut Frame, app: &mut App) {
    let mood = app.mood();
    let [top, body, foot] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Min(8),
        Constraint::Length(1),
    ])
    .areas(f.area());

    // Header: name, chain state, counts.
    let r = &app.report;
    let chain = if app.tamper.is_some() {
        Span::styled(
            " CHAIN BROKEN ",
            Style::new().fg(Color::White).bg(Color::Red).bold(),
        )
    } else {
        Span::styled(
            format!(
                " chain intact · {} entries · head {} ",
                r.good,
                r.short_head()
            ),
            Style::new().fg(Color::Black).bg(Color::Green),
        )
    };
    f.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(
                " openpet ",
                Style::new().fg(Color::Black).bg(mood_color(mood)).bold(),
            ),
            Span::raw(" "),
            chain,
            Span::raw("  "),
            Span::styled(
                format!("{} allowed", r.counts.allow),
                decision_style(Decision::Allow),
            ),
            Span::raw(" · "),
            Span::styled(
                format!("{} asked", r.counts.ask),
                decision_style(Decision::Ask),
            ),
            Span::raw(" · "),
            Span::styled(
                format!("{} blocked", r.counts.deny),
                decision_style(Decision::Deny),
            ),
            Span::styled(
                if r.counts.watched > 0 {
                    format!(" · {} only watched", r.counts.watched)
                } else {
                    String::new()
                },
                Style::new().fg(Color::DarkGray),
            ),
        ])),
        top,
    );

    let [left, right] =
        Layout::horizontal([Constraint::Length(34), Constraint::Min(30)]).areas(body);
    let [pet_area, lens_area] =
        Layout::vertical([Constraint::Length(12), Constraint::Min(5)]).areas(left);
    draw_pet(f, app, mood, pet_area);
    draw_lens(f, app.usage.as_ref(), lens_area);

    let [feed_area, detail_area] =
        Layout::vertical([Constraint::Min(5), Constraint::Length(7)]).areas(right);
    draw_feed(f, app, feed_area);
    draw_detail(f, app, detail_area);

    let note = match &app.note {
        Some((n, at)) if at.elapsed() < Duration::from_secs(4) => format!("  {n}"),
        _ => String::new(),
    };
    f.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(" q", Style::new().bold()),
            Span::raw(" quit  "),
            Span::styled("↑↓", Style::new().bold()),
            Span::raw(" select  "),
            Span::styled("v", Style::new().bold()),
            Span::raw(" verify  "),
            Span::styled("r", Style::new().bold()),
            Span::raw(" re-trust after a break  "),
            Span::styled(note, Style::new().fg(Color::Yellow)),
        ]))
        .style(Style::new().fg(Color::DarkGray)),
        foot,
    );
}

fn draw_pet(f: &mut Frame, app: &App, mood: Mood, area: Rect) {
    let color = mood_color(mood);
    let mut lines: Vec<Line> = pet::art(mood, app.tick)
        .iter()
        .map(|l| Line::styled(l.to_string(), Style::new().fg(color)))
        .collect();
    let petted = crate::companion::read_soul(&app.paths).is_some_and(|s| {
        crate::util::now_unix_ms().saturating_sub(s.petted_at) < crate::companion::PET_MS
    });
    lines.push(if petted {
        Line::styled("   ♥   ♥   ♥", Style::new().fg(Color::LightRed))
    } else {
        Line::raw("")
    });
    let said = pet::say(mood, app.newest(), app.tamper.as_deref());
    lines.push(Line::styled(said, Style::new().italic()));
    f.render_widget(
        Paragraph::new(lines).wrap(Wrap { trim: false }).block(
            panel(&format!("{} · {}", app.pet_name, mood.name()))
                .border_style(Style::new().fg(color)),
        ),
        area,
    );
}

fn agent_lines<'a>(name: &'a str, u: &AgentUsage, days: usize) -> Vec<Line<'a>> {
    if u.sessions == 0 {
        return vec![Line::from(vec![
            Span::styled(format!("{name:<7}"), Style::new().bold()),
            Span::styled("no sessions", Style::new().fg(Color::DarkGray)),
        ])];
    }
    let tools = u
        .top_tools(3)
        .into_iter()
        .map(|(t, c)| format!("{} {}", one_line(&t, 10), lens::human(c)))
        .collect::<Vec<_>>()
        .join(" · ");
    vec![
        Line::from(vec![
            Span::styled(format!("{name:<7}"), Style::new().bold()),
            Span::raw(format!(
                "{} sess · {} tok ",
                u.sessions,
                lens::human(u.total())
            )),
            Span::styled(
                lens::spark(&u.per_day[..days]),
                Style::new().fg(Color::Cyan),
            ),
        ]),
        Line::styled(
            format!(
                "       {} out · {} calls",
                lens::human(u.output),
                lens::human(u.tools.values().sum())
            ),
            Style::new().fg(Color::Gray),
        ),
        Line::styled(format!("       {tools}"), Style::new().fg(Color::DarkGray)),
    ]
}

fn draw_lens(f: &mut Frame, usage: Option<&Usage>, area: Rect) {
    let lines = match usage {
        None => vec![Line::styled(
            "Reading local logs…",
            Style::new().fg(Color::DarkGray),
        )],
        Some(u) => {
            let mut l = agent_lines("Claude", &u.claude, lens::DAYS);
            l.extend(agent_lines("Codex", &u.codex, lens::DAYS));
            let mut models: Vec<(String, u64)> = u
                .claude
                .models
                .iter()
                .chain(u.codex.models.iter())
                .map(|(k, v)| (k.clone(), *v))
                .collect();
            models.sort_by_key(|m| std::cmp::Reverse(m.1));
            if !models.is_empty() {
                l.push(Line::styled(
                    format!(
                        "Models: {}",
                        models
                            .iter()
                            .take(3)
                            .map(|(m, _)| one_line(m, 18))
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                    Style::new().fg(Color::Gray),
                ));
            }
            l.push(Line::styled(
                "Tokens from each agent's own logs. Read-only.",
                Style::new().fg(Color::DarkGray).italic(),
            ));
            l
        }
    };
    f.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .block(panel("Lens · last 7 days")),
        area,
    );
}

fn draw_feed(f: &mut Frame, app: &mut App, area: Rect) {
    let good = app.report.good;
    let rows: Vec<Row> = app
        .report
        .entries
        .iter()
        .enumerate()
        .rev()
        .map(|(i, e)| {
            let trusted = i < good;
            let mark = if trusted { "✓" } else { "✗" };
            Row::new(vec![
                Cell::from(Span::styled(
                    mark,
                    Style::new().fg(if trusted { Color::Green } else { Color::Red }),
                )),
                Cell::from(format!("#{}", e.seq)),
                Cell::from(clock(&e.ts).to_string()),
                Cell::from(one_line(&e.agent, 6)),
                Cell::from(one_line(&e.tool, 10)),
                // `~DENY`: would have been blocked, but only watched.
                Cell::from(Span::styled(
                    if e.watched() {
                        format!("~{}", e.decision.as_str().to_uppercase())
                    } else {
                        e.decision.as_str().to_uppercase()
                    },
                    entry_style(e),
                )),
                Cell::from(one_line(&e.subject, 80)),
            ])
        })
        .collect();
    let empty = rows.is_empty();
    let table = Table::new(
        rows,
        [
            Constraint::Length(1),
            Constraint::Length(5),
            Constraint::Length(8),
            Constraint::Length(6),
            Constraint::Length(10),
            Constraint::Length(5),
            Constraint::Min(10),
        ],
    )
    .header(
        Row::new(vec!["", "#", "time", "agent", "tool", "", "what"])
            .style(Style::new().fg(Color::DarkGray)),
    )
    .row_highlight_style(Style::new().bg(Color::Rgb(40, 40, 60)))
    .block(panel("What your agent tried"));
    if empty {
        f.render_widget(
            Paragraph::new("No tool calls yet. Run `openpet install` in a project to hook openpet into your agent, or run `openpet demo` in another terminal to see it work (watch that with `openpet watch --demo`).")
                .wrap(Wrap { trim: false })
                .block(panel("What your agent tried")),
            area,
        );
    } else {
        f.render_stateful_widget(table, area, &mut app.table);
    }
}

fn draw_detail(f: &mut Frame, app: &App, area: Rect) {
    let n = app.report.entries.len();
    let sel = app.table.selected().unwrap_or(0);
    let lines = match n
        .checked_sub(1 + sel)
        .and_then(|i| app.report.entries.get(i))
    {
        None => vec![Line::raw("")],
        Some(e) => vec![
            Line::from(vec![
                Span::styled(e.label().to_uppercase(), entry_style(e)),
                Span::raw(format!(
                    " by rule {} · {} · session {}",
                    e.rule,
                    e.ts,
                    one_line(&e.session, 12)
                )),
            ]),
            Line::raw(one_line(&e.reason, 200)),
            Line::styled(one_line(&e.subject, 400), Style::new().fg(Color::Gray)),
            Line::styled(
                format!("mac {}…", e.mac.get(..16).unwrap_or("")),
                Style::new().fg(Color::DarkGray),
            ),
        ],
    };
    f.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: true })
            .block(panel("Selected")),
        area,
    );
}

pub fn run(paths: Paths) -> std::io::Result<()> {
    let mut app = App::new(paths);
    let mut terminal = ratatui::init();
    let result = (|| -> std::io::Result<()> {
        loop {
            app.refresh(false);
            terminal.draw(|f| draw(f, &mut app))?;
            if event::poll(Duration::from_millis(250))? {
                if let Event::Key(k) = event::read()? {
                    if k.kind != KeyEventKind::Press {
                        continue;
                    }
                    let n = app.report.entries.len();
                    let sel = app.table.selected().unwrap_or(0);
                    match k.code {
                        KeyCode::Char('q') | KeyCode::Esc => return Ok(()),
                        KeyCode::Char('c') if k.modifiers.contains(KeyModifiers::CONTROL) => {
                            return Ok(());
                        }
                        KeyCode::Down | KeyCode::Char('j') => {
                            app.table.select(Some((sel + 1).min(n.saturating_sub(1))))
                        }
                        KeyCode::Up | KeyCode::Char('k') => {
                            app.table.select(Some(sel.saturating_sub(1)))
                        }
                        KeyCode::Home | KeyCode::Char('g') => app.table.select(Some(0)),
                        KeyCode::Char('v') => {
                            app.refresh(true);
                            let msg = match &app.tamper {
                                None => {
                                    format!("Verified {} entries. Chain intact.", app.report.good)
                                }
                                Some(w) => format!("Chain broken. {w}"),
                            };
                            app.note = Some((msg, Instant::now()));
                        }
                        KeyCode::Char('r') => {
                            app.tamper = None;
                            app.seen.clear();
                            app.refresh(true);
                            app.note =
                                Some(("Trusting the log as it is now.".into(), Instant::now()));
                        }
                        _ => {}
                    }
                }
            } else {
                app.tick += 1;
            }
        }
    })();
    ratatui::restore();
    result
}
