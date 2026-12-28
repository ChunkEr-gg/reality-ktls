//! The client on a terminal screen: saved profiles, one connection at a time
//! and what goes through it.

mod app;
mod connections;
mod engine;
mod input;
mod log;
mod probe;
mod store;
mod sysproxy;
mod ui;
mod updater;

use std::io::{self, IsTerminal};
use std::panic;
use std::process::exit;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crossterm::cursor::Show;
use crossterm::event::{self, DisableBracketedPaste, EnableBracketedPaste, Event, KeyCode, KeyModifiers};
use crossterm::execute;
use crossterm::style::Print;
use crossterm::terminal::{
    Clear, ClearType, EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use tokio::signal::unix::{SignalKind, signal};

use super::programs;
use super::tun::helper::{self, Link};
use crate::update;
use crate::util::lock;
use app::{App, Clipboard, Notice, OpenTun};
use store::Store;
use sysproxy::SystemProxy;
use updater::Updater;

/// So many characters at once were not typed.
const PASTE: usize = 8;

/// Held while drawing. A panic takes it for good.
static SCREEN: Mutex<()> = Mutex::new(());
/// Whether another program has the terminal.
static LENT: AtomicBool = AtomicBool::new(false);
/// Brief grace window after `lend_terminal` returns so an async SIGINT
/// wakeup from Ctrl+C during `sudo` never quits the TUI after `LENT` clears.
static LENT_GRACE: Mutex<Option<Instant>> = Mutex::new(None);
const LENT_GRACE_WINDOW: Duration = Duration::from_millis(250);
/// Whether nothing is left of what was drawn.
static BLANK: AtomicBool = AtomicBool::new(false);

pub fn usable() -> bool {
    io::stdin().is_terminal() && io::stdout().is_terminal()
}

pub fn run() -> Result<(), String> {
    if !usable() {
        return Err("client tui needs a terminal. In scripts, use client --link-file FILE".into());
    }
    // The screen is no place for log lines.
    crate::util::set_log_level(0);
    let (store, book) = Store::open()?;
    let mac = cfg!(target_os = "macos");
    let proxy = mac.then(|| Arc::new(SystemProxy::new(programs::system(), store.dir())));
    let clipboard = mac.then(|| {
        let run = programs::system();
        Box::new(move || run("/usr/bin/env", &["LC_CTYPE=UTF-8", "/usr/bin/pbpaste"])) as Clipboard
    });
    let find: updater::Find = Arc::new(|socks| {
        update::Source::new(match socks {
            Some(socks) => Box::new(move |host, port, deadline| probe::dial(socks, host, port, deadline)),
            None => Box::new(update::direct),
        })
    });
    let updater = Updater::new(find, update::running_program());
    let open_tun: OpenTun = Box::new(|| Link::open(false).or_else(|_| lend_terminal(|| Link::open(true))));
    let mut app = App::new(store, book, proxy.clone(), open_tun, clipboard, updater);
    match proxy.as_ref().map(|proxy| proxy.recover()) {
        Some(Ok(true)) => app.say("The last client was killed. The system proxy is as it was before."),
        Some(Err(error)) => app.complain(format!("The system proxy could not be restored: {error}")),
        _ => {}
    }
    match helper::recover() {
        Ok(true) => app.say(super::RECOVERED),
        Ok(false) => {}
        Err(error) => app.complain(format!("The DNS servers could not be restored: {error}")),
    }

    if app.book.settings.check_updates {
        app.look_for_update(false);
    }

    let failed = |e: io::Error| format!("the terminal failed: {e}");
    let stop = watch_signals(proxy.clone()).map_err(|e| format!("could not wait for signals: {e}"))?;
    restore_after_panic(proxy);
    let screen = Screen::open().map_err(failed)?;
    let shown = show(&mut app, &stop);
    if shown.is_err() {
        app.leave();
    }
    drop(screen);
    match app.farewell.take() {
        Some(Notice { text, error: true }) => Err(text),
        Some(Notice { text, .. }) => crate::cli::print_line(text),
        None => shown.map_err(failed),
    }
}

fn show(app: &mut App, stop: &AtomicBool) -> io::Result<()> {
    let blank = || {
        execute!(io::stdout(), Clear(ClearType::All))?;
        Terminal::new(CrosstermBackend::new(io::stdout()))
    };
    let mut terminal = blank()?;
    let mut draw = |app: &App| {
        let _screen = lock(&SCREEN);
        if BLANK.swap(false, Ordering::Relaxed) {
            terminal = blank()?;
        }
        terminal.draw(|frame| ui::draw(frame, app)).map(drop)
    };
    // Drawing costs more than everything else an idle client does.
    let mut news = true;
    while !app.quit {
        if stop.load(Ordering::Relaxed) {
            app.leave();
            break;
        }
        if app.tick(Instant::now()) || news {
            draw(app)?;
        }
        if app.work() {
            news = true;
            continue;
        }
        news = event::poll(app.pause(Instant::now()))?;
        if !news {
            continue;
        }
        for event in read_events()? {
            match event {
                Event::Key(key) if !key.is_release() => app.key(key),
                Event::Paste(text) => app.paste(&text),
                _ => continue,
            }
            if app.busy() {
                // Say what is going on, then do it.
                draw(app)?;
                app.work();
            }
            if app.quit {
                break;
            }
        }
    }
    Ok(())
}

/// Takes all there is, at least one.
fn read_events() -> io::Result<Vec<Event>> {
    let mut events = vec![event::read()?];
    loop {
        // The rest of a long paste may still be on its way.
        let pasting = events.len() >= PASTE && events.last().and_then(typed).is_some();
        let wait = Duration::from_millis(if pasting { 30 } else { 0 });
        if !event::poll(wait)? {
            return Ok(merge(&events));
        }
        events.push(event::read()?);
    }
}

/// The character a key stands for within a pasted text.
fn typed(event: &Event) -> Option<char> {
    let key = event.as_key_press_event()?;
    match (key.modifiers - KeyModifiers::SHIFT, key.code) {
        (KeyModifiers::NONE, KeyCode::Char(c)) => Some(c),
        (KeyModifiers::NONE, KeyCode::Enter) | (KeyModifiers::CONTROL, KeyCode::Char('j')) => Some('\n'),
        (KeyModifiers::NONE, KeyCode::Tab) => Some('\t'),
        _ => None,
    }
}

/// Some terminals send a paste as if it was typed. Its letters must not act
/// as commands, nor its line ends as Enter.
fn merge(events: &[Event]) -> Vec<Event> {
    let mut merged = Vec::new();
    for run in events.chunk_by(|a, b| typed(a).is_some() == typed(b).is_some()) {
        let text: String = run.iter().filter_map(typed).collect();
        if run.len() >= PASTE && !text.is_empty() {
            merged.push(Event::Paste(text));
        } else {
            merged.extend_from_slice(run);
        }
    }
    merged
}

/// Has the terminal send the arrow keys for the wheel. To ask for the mouse
/// itself would take the selection of text away.
const WHEEL_ON: &str = "\x1b[?1007s\x1b[?1007h";
/// As it was before.
const WHEEL_BACK: &str = "\x1b[?1007r";

struct Screen;

impl Screen {
    fn open() -> io::Result<Self> {
        enable_raw_mode()?;
        // From here on dropping it undoes whatever part succeeded.
        let screen = Screen;
        execute!(
            io::stdout(),
            EnterAlternateScreen,
            EnableBracketedPaste,
            Print(WHEEL_ON)
        )?;
        Ok(screen)
    }

    fn close() {
        let _ = execute!(
            io::stdout(),
            Print(WHEEL_BACK),
            DisableBracketedPaste,
            LeaveAlternateScreen,
            Show
        );
        let _ = disable_raw_mode();
    }
}

impl Drop for Screen {
    fn drop(&mut self) {
        Self::close();
    }
}

/// Gives the terminal to a program that asks for something there.
fn lend_terminal<T>(ask: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
    LENT.store(true, Ordering::Release);
    Screen::close();
    let answer = ask();
    let back = Screen::open();
    *lock(&LENT_GRACE) = Some(Instant::now() + LENT_GRACE_WINDOW);
    LENT.store(false, Ordering::Release);
    BLANK.store(true, Ordering::Relaxed);
    // There is one already, to close it in the end.
    std::mem::forget(back.map_err(|e| format!("The terminal failed: {e}"))?);
    answer
}

fn interrupt_from_lent_terminal() -> bool {
    if LENT.load(Ordering::Acquire) {
        return true;
    }
    lock(&LENT_GRACE).is_some_and(|until| Instant::now() < until)
}

/// Released builds abort after a panic, without dropping anything.
fn restore_after_panic(proxy: Option<Arc<SystemProxy>>) {
    let report = panic::take_hook();
    panic::set_hook(Box::new(move |info| {
        // Keeps the other threads from drawing. This one may have been at it.
        let mut screen = SCREEN.try_lock();
        for _ in 0..20 {
            if screen.is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
            screen = SCREEN.try_lock();
        }
        Screen::close();
        report(info);
        if let Some(Err(error)) = proxy.as_ref().map(|proxy| proxy.close()) {
            crate::util::diagnostic(format_args!("The system proxy could not be restored: {error}"));
        }
        exit(101);
    }));
}

/// The returned flag asks the screen to end. The system proxy does not wait
/// for that.
fn watch_signals(proxy: Option<Arc<SystemProxy>>) -> io::Result<Arc<AtomicBool>> {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let (mut terminate, mut hangup, mut interrupt) = {
        let _runtime = runtime.enter();
        (
            signal(SignalKind::terminate())?,
            signal(SignalKind::hangup())?,
            signal(SignalKind::interrupt())?,
        )
    };
    let stop = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&stop);
    std::thread::Builder::new().name("signals".into()).spawn(move || {
        runtime.block_on(async {
            loop {
                tokio::select! {
                    _ = terminate.recv() => break,
                    _ = hangup.recv() => break,
                    // Ctrl+C is for whoever has the terminal. The screen
                    // gets it as a key.
                    _ = interrupt.recv() => if !interrupt_from_lent_terminal() { break },
                }
            }
        });
        flag.store(true, Ordering::Relaxed);
        if let Some(proxy) = proxy {
            // The screen tries again and reports it.
            let _ = proxy.close();
        }
        // A terminal that is gone may keep the screen from ending.
        std::thread::sleep(Duration::from_secs(5));
        Screen::close();
        exit(1);
    })?;
    Ok(stop)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::KeyEvent;

    fn keys(text: &str) -> Vec<Event> {
        let code = |c| match c {
            '\n' => KeyCode::Enter,
            '\t' => KeyCode::Tab,
            c => KeyCode::Char(c),
        };
        text.chars().map(|c| Event::Key(KeyEvent::from(code(c)))).collect()
    }

    #[test]
    fn a_paste_that_arrives_as_keys_becomes_one() {
        let text = "vless://A\nvless://b\n";
        assert_eq!(merge(&keys(text)), [Event::Paste(text.into())]);
        let mut around = vec![Event::Key(KeyEvent::from(KeyCode::Down))];
        around.extend(keys(text));
        around.push(Event::Resize(80, 24));
        around.extend(keys("jj"));
        let mut merged = vec![around[0].clone(), Event::Paste(text.into()), Event::Resize(80, 24)];
        merged.extend(keys("jj"));
        assert_eq!(merge(&around), merged);
        assert_eq!(merge(&keys("a\tq\n")), keys("a\tq\n"), "typed ahead");
        // A line feed is Ctrl+J to a terminal in raw mode.
        let mut feed = keys("vless://");
        feed.push(Event::Key(KeyEvent::new(KeyCode::Char('j'), KeyModifiers::CONTROL)));
        assert_eq!(merge(&feed), [Event::Paste("vless://\n".into())]);
    }
}
