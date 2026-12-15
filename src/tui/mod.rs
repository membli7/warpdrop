use anyhow::Result;
use crossterm::{
    cursor::Show,
    execute,
    terminal::{EnterAlternateScreen, LeaveAlternateScreen},
};
use ratatui::{
    backend::CrosstermBackend,
    layout::{Constraint, Layout},
    style::{Color, Style},
    widgets::{Block, Gauge, Paragraph},
    Terminal,
};
use std::{
    collections::VecDeque,
    future::Future,
    io::{self, IsTerminal},
    time::{Duration, Instant},
};
use warpdrop::transport::{Progress, Report};

struct Restore;
impl Drop for Restore {
    fn drop(&mut self) {
        let _ = execute!(io::stderr(), Show, LeaveAlternateScreen);
    }
}
fn pairing_label(sender_code: Option<&str>) -> String {
    match sender_code {
        Some(code) => format!("code {code}"),
        None => "Receiving with supplied pairing code".to_owned(),
    }
}

fn ratio(done: u64, total: u64) -> f64 {
    (done as f64 / total.max(1) as f64).min(1.0)
}
fn draw(f: &mut ratatui::Frame<'_>, v: &Progress, pairing: &str, location: &str, speed: f64) {
    let sections = Layout::vertical([
        Constraint::Length(6),
        Constraint::Length(3),
        Constraint::Length(3),
        Constraint::Min(2),
    ])
    .split(f.area());
    let title=format!("  {pairing}     SAS  {}\n  Listening      {location}\n  Peer           {}\n  Status         {}",v.sas,v.peer,v.state);
    f.render_widget(
        Paragraph::new(title).block(Block::bordered().title(" WARPDROP / 01 ")),
        sections[0],
    );
    for (area, label, done, size, color) in [
        (sections[1], "Overall", v.bytes, v.total, Color::Cyan),
        (
            sections[2],
            v.file.as_str(),
            v.file_done,
            v.file_size,
            Color::Green,
        ),
    ] {
        let progress = if v.state == "Complete" {
            1.0
        } else {
            ratio(done, size)
        };
        f.render_widget(
            Gauge::default()
                .block(Block::bordered().title(label))
                .gauge_style(Style::default().fg(color))
                .ratio(progress)
                .label(format!(
                    "{:.1}%   {:.2} / {:.2} MB",
                    progress * 100.,
                    done as f64 / 1e6,
                    size as f64 / 1e6
                )),
            area,
        );
    }
    let eta = if speed > 0.0 {
        format!("{:.0}s", v.total.saturating_sub(v.bytes) as f64 / speed)
    } else {
        "--".into()
    };
    f.render_widget(
        Paragraph::new(format!(
            "  {:.2} MB/s    ETA {eta}    {} streams    {} chunks resumed\n  Ctrl+C to stop",
            speed / 1e6,
            v.streams,
            v.skipped
        )),
        sections[3],
    );
}
pub async fn show<T>(
    quiet: bool,
    sender_code: Option<&str>,
    location: &str,
    p: Report,
    task: impl Future<Output = Result<T>>,
) -> Result<T> {
    let pairing = pairing_label(sender_code);
    let interactive = !quiet && io::stderr().is_terminal() && io::stdin().is_terminal();
    let _restore = if interactive {
        execute!(io::stderr(), EnterAlternateScreen)?;
        Some(Restore)
    } else {
        None
    };
    let mut term = if interactive {
        Some(Terminal::new(CrosstermBackend::new(io::stderr()))?)
    } else {
        eprintln!("warpdrop | {pairing} | {location}");
        None
    };
    let mut samples = VecDeque::new();
    let mut last = "";
    let mut tick = tokio::time::interval(Duration::from_millis(180));
    tokio::pin!(task);
    let mut result = None;
    loop {
        {
            let v = p.borrow();
            if let Some(t) = term.as_mut() {
                let now = Instant::now();
                samples.push_back((now, v.bytes));
                while samples.len() > 22 {
                    samples.pop_front();
                }
                let (start, base) = samples[0];
                let rate = v.bytes.saturating_sub(base) as f64
                    / now.duration_since(start).as_secs_f64().max(0.001);
                t.draw(|f| draw(f, &v, &pairing, location, rate))?;
            } else if v.state != last {
                eprintln!(
                    "{} | peer {} | SAS {} | {} bytes | {} resumed",
                    v.state, v.peer, v.sas, v.bytes, v.skipped
                );
                last = v.state;
            }
        }
        if let Some(out) = result {
            drop(term);
            drop(_restore);
            if interactive {
                let v = p.borrow();
                eprintln!("{} | {} bytes | {} resumed", v.state, v.bytes, v.skipped);
            }
            return out;
        }
        tokio::select! {
        _=tick.tick()=>{},
        r=&mut task=>result=Some(r),
        _=tokio::signal::ctrl_c(), if !(location=="receiver" && p.borrow().state=="Transferring") =>anyhow::bail!("cancelled; restart with the same output folder to resume"),
        }
    }
}

pub fn confirm_file(offer: warpdrop::transport::IncomingFileOffer<'_>) -> Result<bool> {
    use crossterm::event::{self, Event, KeyCode, KeyEventKind};
    use crossterm::terminal::{disable_raw_mode, enable_raw_mode};
    use std::io::Write;

    struct RawMode;
    impl Drop for RawMode {
        fn drop(&mut self) {
            let _ = disable_raw_mode();
        }
    }

    let kind = if offer.directory { "folder" } else { "file" };
    eprintln!(
        "Incoming {kind}: {} ({} bytes)\nDestination: {}",
        offer.name.escape_debug(),
        offer.total_bytes,
        offer.destination.to_string_lossy().escape_debug()
    );
    eprintln!("Press Y to accept. Press N, Enter or Escape to decline. Expires in 90 seconds.");
    io::stderr().flush()?;
    enable_raw_mode()?;
    let _restore = RawMode;
    let deadline = Instant::now() + Duration::from_secs(90);
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() || !event::poll(remaining)? {
            return Ok(false);
        }
        if let Event::Key(key) = event::read()? {
            if key.kind == KeyEventKind::Press {
                return Ok(matches!(key.code, KeyCode::Char('y' | 'Y'))
                    && !key
                        .modifiers
                        .intersects(event::KeyModifiers::CONTROL | event::KeyModifiers::ALT));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::pairing_label;

    #[test]
    fn pairing_display_only_identifies_the_sender_code() {
        let fixture = "4-cobalt-anvil";
        assert_eq!(pairing_label(Some(fixture)), format!("code {fixture}"));
        assert!(!pairing_label(None).contains(fixture));
    }
}
