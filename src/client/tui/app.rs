//! What the screen shows and what the keys do. Drawing is up to `ui`.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::sync::mpsc::{Receiver, TryRecvError, channel};
use std::time::{Duration, Instant};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use super::super::route::{Routes, Routing};
use super::super::tun::Setup;
use super::super::tun::helper::Link;
use super::super::{ClientOptions, ClientStats, Listen, Profile, parse_listen};
use super::connections::Connections;
use super::engine::Engine;
use super::input::Input;
use super::probe::{self, Report};
use super::store::{Book, SavedProfile, Settings, Store, find_links, import};
use super::sysproxy::SystemProxy;
use super::updater::{Answer, Updater};
use crate::session::vless::Address;
use crate::update::Staged;

/// How long the numbers on the screen may be old.
const TICK: Duration = Duration::from_secs(1);
/// How long the answer to something that was asked may lie there.
const ANSWER: Duration = Duration::from_millis(100);
const MAX_LOG: usize = 500;
/// More seconds than the widest screen has columns.
const MAX_RATES: usize = 512;

pub struct App {
    store: Store,
    pub book: Book,
    /// Only where the system can be pointed at the client.
    pub proxy: Option<Arc<SystemProxy>>,
    open_tun: OpenTun,
    /// The TUN device from its first use on, so that nobody is asked for the
    /// password again.
    link: Option<Link>,
    /// Reads the clipboard, where that is possible.
    clipboard: Option<Clipboard>,
    selected: usize,
    pub filter: Input,
    /// Whether keys go to the filter.
    pub filtering: bool,
    pub modal: Option<Modal>,
    pub notice: Option<Notice>,
    pub log: VecDeque<String>,
    pub show_log: bool,
    pub running: Option<Running>,
    pub test: Test,
    /// Who answers the self-test.
    target: (String, u16),
    pub updater: Updater,
    /// Ready to take the place of this program.
    staged: Option<Staged>,
    work: Option<Work>,
    /// Quitting failed once. The next time nothing holds it back.
    insist: bool,
    pub quit: bool,
    /// To be said when the screen is gone.
    pub farewell: Option<Notice>,
}

/// This may ask for a password on the terminal.
pub type OpenTun = Box<dyn Fn() -> Result<Link, String>>;
pub type Clipboard = Box<dyn Fn() -> Result<String, String>>;

pub struct Notice {
    pub text: String,
    pub error: bool,
}

pub enum Test {
    None,
    Asking(Receiver<Result<Report, String>>),
    /// Without a report it failed, and a notice said why.
    Done(Option<Report>),
}

/// Takes a moment, so the screen says so first.
#[derive(Clone, Copy)]
enum Work {
    Connect(usize),
    Disconnect,
    Delete(usize),
    Proxy(bool),
    Tun(bool),
    Update,
    Quit,
}

pub struct Running {
    pub engine: Engine,
    /// As it was when it started.
    pub profile: SavedProfile,
    /// Where the book has it.
    pub index: usize,
    /// Whether it takes the traffic of the whole system.
    pub tun: bool,
    pub since: Instant,
    pub last_error: Option<String>,
    pub traffic: Traffic,
}

/// Bytes sent and received in each second, the newest first.
pub struct Traffic {
    pub rates: VecDeque<[u64; 2]>,
    totals: [u64; 2],
    sampled: Instant,
}

pub enum Modal {
    Import(Form),
    Edit(Form, usize),
    Settings(Form),
    Routing(Form),
    Delete(usize),
    Update,
    Connections(Connections),
}

pub struct Form {
    pub fields: Vec<Field>,
    pub focus: usize,
    pub error: Option<String>,
}

pub struct Field {
    pub label: &'static str,
    pub value: Value,
    pub help: &'static str,
}

pub enum Value {
    Text(Input),
    Switch(bool),
}

impl Traffic {
    pub fn new(now: Instant) -> Self {
        Traffic {
            rates: VecDeque::new(),
            totals: [0; 2],
            sampled: now,
        }
    }

    /// Returns whether a second has passed since the last time.
    fn sample(&mut self, now: Instant, stats: &ClientStats) -> bool {
        let passed = now - self.sampled;
        if passed < TICK {
            return false;
        }
        let totals = [&stats.tx_bytes, &stats.rx_bytes].map(|bytes| bytes.load(Ordering::Relaxed));
        let rate = |i: usize| ((totals[i] - self.totals[i]) as f64 / passed.as_secs_f64()) as u64;
        self.rates.push_front([rate(0), rate(1)]);
        self.rates.truncate(MAX_RATES);
        self.totals = totals;
        self.sampled = now;
        true
    }
}

impl Form {
    fn new(fields: Vec<Field>) -> Self {
        Form {
            fields,
            focus: 0,
            error: None,
        }
    }

    /// The trimmed text of a field.
    pub fn text(&self, field: usize) -> &str {
        match &self.fields[field].value {
            Value::Text(input) => input.text().trim(),
            Value::Switch(_) => unreachable!("a switch has no text"),
        }
    }

    fn switch(&self, field: usize) -> bool {
        matches!(self.fields[field].value, Value::Switch(true))
    }

    fn insert(&mut self, text: &str) {
        if let Value::Text(input) = &mut self.fields[self.focus].value {
            input.insert(text);
            self.error = None;
        }
    }

    fn key(&mut self, key: KeyEvent) {
        let count = self.fields.len();
        match (key.code, &mut self.fields[self.focus].value) {
            (KeyCode::Tab | KeyCode::Down, _) => self.focus = (self.focus + 1) % count,
            (KeyCode::BackTab | KeyCode::Up, _) => self.focus = (self.focus + count - 1) % count,
            (KeyCode::Char(' ') | KeyCode::Left | KeyCode::Right, Value::Switch(on)) => *on = !*on,
            (_, Value::Text(input)) => {
                if input.key(key) {
                    self.error = None;
                }
            }
            _ => {}
        }
    }
}

fn text(label: &'static str, input: Input, help: &'static str) -> Field {
    Field {
        label,
        value: Value::Text(input),
        help,
    }
}

fn switch(label: &'static str, on: bool, help: &'static str) -> Field {
    Field {
        label,
        value: Value::Switch(on),
        help,
    }
}

/// Rules with commas or white space between them. Only a path may have spaces.
fn rules(text: &str) -> Vec<String> {
    let items = text.split([',', '\n']).map(str::trim);
    let split = |item: &str| match item.starts_with("file:") {
        true => vec![item.to_owned()],
        false => item.split_whitespace().map(str::to_owned).collect(),
    };
    items.flat_map(split).collect()
}

const RULES_HELP: &str = "A name (with all below it), full:NAME, keyword:PART, 10.0.0.0/8, port:25, \
                          or file:PATH for a list with one per line. Commas between them.";
const PIN_HELP: &str = "Optional, for TLS links: the SHA-256 of the server's certificate.";

impl App {
    pub fn new(
        store: Store,
        book: Book,
        proxy: Option<Arc<SystemProxy>>,
        open_tun: OpenTun,
        clipboard: Option<Clipboard>,
        updater: Updater,
    ) -> Self {
        let mut app = App {
            store,
            book,
            proxy,
            open_tun,
            link: None,
            clipboard,
            selected: 0,
            filter: Input::default(),
            filtering: false,
            modal: None,
            notice: None,
            log: VecDeque::new(),
            show_log: false,
            running: None,
            test: Test::None,
            target: (probe::HOST.into(), probe::PORT),
            updater,
            staged: None,
            work: None,
            insist: false,
            quit: false,
            farewell: None,
        };
        if app.book.profiles.is_empty() {
            app.open_import("");
        }
        app
    }

    /// The profiles the filter lets through.
    pub fn shown(&self) -> Vec<usize> {
        let words = self.filter.text().to_lowercase();
        let fits = |profile: &SavedProfile| {
            let details = &profile.details;
            let text = format!("{} {} {}", profile.label, details.endpoint, details.security).to_lowercase();
            words.split_whitespace().all(|word| text.contains(word))
        };
        let profiles = self.book.profiles.iter().enumerate();
        profiles.filter(|(_, profile)| fits(profile)).map(|(i, _)| i).collect()
    }

    /// The selected profile, if it is shown.
    pub fn selection(&self) -> Option<usize> {
        self.shown().contains(&self.selected).then_some(self.selected)
    }

    fn select(&mut self, step: isize) {
        let shown = self.shown();
        let at = shown.iter().position(|&i| i == self.selected);
        let to = at.map_or(0, |at| {
            at.saturating_add_signed(step).min(shown.len().saturating_sub(1))
        });
        if let Some(&profile) = shown.get(to) {
            self.selected = profile;
        }
    }

    pub fn key(&mut self, key: KeyEvent) {
        let modified = key.modifiers.intersects(KeyModifiers::CONTROL | KeyModifiers::ALT);
        if modified && key.code == KeyCode::Char('c') {
            return self.later(Work::Quit, "Closing.");
        }
        self.notice = None;
        if self.modal.is_some() {
            return self.modal_key(key);
        }
        if self.filtering {
            match key.code {
                KeyCode::Enter => return self.filtering = false,
                KeyCode::Esc | KeyCode::Up | KeyCode::Down | KeyCode::PageUp | KeyCode::PageDown => {}
                _ => {
                    self.filter.key(key);
                    return self.select(0);
                }
            }
        }
        if modified {
            return;
        }
        let code = match key.code {
            KeyCode::Char(c) => KeyCode::Char(c.to_ascii_lowercase()),
            code => code,
        };
        let connected = self.running.is_some();
        match code {
            KeyCode::Up | KeyCode::Char('k') => self.select(-1),
            KeyCode::Down | KeyCode::Char('j') => self.select(1),
            KeyCode::PageUp => self.select(-8),
            KeyCode::PageDown => self.select(8),
            KeyCode::Home => self.select(isize::MIN),
            KeyCode::End => self.select(isize::MAX),
            KeyCode::Enter | KeyCode::Char(' ') => match self.selection() {
                Some(i) if self.running.as_ref().is_some_and(|running| running.index == i) => {
                    self.later(Work::Disconnect, "Disconnecting.");
                }
                Some(i) => self.later(Work::Connect(i), "Connecting."),
                None => {}
            },
            KeyCode::Esc => {
                self.filtering = false;
                self.filter = Input::default();
            }
            KeyCode::Char('/') => self.filtering = true,
            KeyCode::Char('a') => self.open_import(""),
            KeyCode::Char('e') => self.open_edit(),
            KeyCode::Char('d') | KeyCode::Delete => self.modal = self.selection().map(Modal::Delete),
            KeyCode::Char('s') => self.open_settings(),
            KeyCode::Char('r') => self.open_routing(),
            KeyCode::Char('l') => self.show_log = !self.show_log,
            KeyCode::Char('t') if connected => self.self_test(),
            KeyCode::Char('p') if self.proxy.is_none() => {
                self.complain("The system proxy can only be set on macOS. Press n to take all traffic instead.");
            }
            KeyCode::Char('p') if connected => {
                let on = self.proxy.as_ref().is_some_and(|proxy| proxy.is_on());
                self.later(Work::Proxy(!on), "Changing the system proxy.");
            }
            KeyCode::Char('n') if connected => {
                let on = self.running.as_ref().is_some_and(|running| running.tun);
                self.later(Work::Tun(!on), "Connecting again.");
            }
            KeyCode::Char('u') => self.update_key(),
            KeyCode::Char('c') if connected => self.open_connections(),
            KeyCode::Char('t' | 'p' | 'n' | 'c') => self.complain("Connect first: select a profile and press Enter."),
            KeyCode::Char('q') => self.later(Work::Quit, "Closing."),
            _ => {}
        }
    }

    pub fn paste(&mut self, text: &str) {
        match &mut self.modal {
            Some(Modal::Import(form) | Modal::Edit(form, _) | Modal::Settings(form) | Modal::Routing(form)) => {
                form.insert(text);
            }
            Some(Modal::Connections(connections)) => connections.paste(text),
            Some(Modal::Delete(_) | Modal::Update) => {}
            None if self.filtering => {
                self.filter.insert(text);
                self.select(0);
            }
            None if !find_links(text).is_empty() => self.open_import(text),
            None => {}
        }
    }

    fn modal_key(&mut self, key: KeyEvent) {
        let Some(mut modal) = self.modal.take() else { return };
        let form = match &mut modal {
            Modal::Delete(_) | Modal::Update => {
                return match (key.code, &modal) {
                    (KeyCode::Enter | KeyCode::Char('y' | 'Y'), Modal::Delete(i)) => {
                        self.later(Work::Delete(*i), "Deleting.");
                    }
                    (KeyCode::Enter | KeyCode::Char('y' | 'Y'), _) => self.fetch_update(),
                    (KeyCode::Esc | KeyCode::Char('n' | 'N'), _) => {}
                    _ => self.modal = Some(modal),
                };
            }
            Modal::Connections(connections) => {
                if connections.key(key) {
                    self.modal = Some(modal);
                }
                return;
            }
            Modal::Import(form) => {
                if key.code == KeyCode::Char('v') && form.focus == 0 && form.text(0).is_empty() {
                    self.clipboard_key(form);
                    return self.modal = Some(modal);
                }
                form
            }
            Modal::Edit(form, _) | Modal::Settings(form) | Modal::Routing(form) => form,
        };
        match key.code {
            KeyCode::Esc => return,
            KeyCode::Enter => {}
            _ => {
                form.key(key);
                return self.modal = Some(modal);
            }
        }
        let result = match &modal {
            Modal::Import(form) => self.import(form),
            Modal::Edit(form, i) => self.edit(form, *i),
            Modal::Settings(form) => self.change_settings(form),
            Modal::Routing(form) => self.change_routing(form),
            Modal::Delete(_) | Modal::Update | Modal::Connections(_) => Ok(()),
        };
        if let (Err(error), Modal::Import(form) | Modal::Edit(form, _) | Modal::Settings(form) | Modal::Routing(form)) =
            (result, &mut modal)
        {
            form.error = Some(error);
            self.modal = Some(modal);
        }
    }

    /// Takes the links from the clipboard, or else just types the letter.
    fn clipboard_key(&self, form: &mut Form) {
        let Some(clipboard) = &self.clipboard else {
            return form.insert("v");
        };
        match clipboard().map(|text| find_links(&text)) {
            Ok(links) if !links.is_empty() => form.insert(&links.join("\n")),
            result => {
                form.insert("v");
                form.error = Some(match result {
                    Ok(_) => "There is no vless:// link in the clipboard.".into(),
                    Err(e) => format!("Could not read the clipboard: {e}"),
                });
            }
        }
    }

    fn open_import(&mut self, links: &str) {
        let mut input = Input::many_lines();
        input.insert(links);
        let help = if self.clipboard.is_some() {
            "Paste one or more vless:// links, or press v to take them from the clipboard."
        } else {
            "Paste one or more vless:// links, such as the output of reality-ktls share."
        };
        self.modal = Some(Modal::Import(Form::new(vec![
            text("Links", input, help),
            text("TLS pin", Input::default(), PIN_HELP),
        ])));
    }

    fn import(&mut self, form: &Form) -> Result<(), String> {
        let mut book = self.book.clone();
        let first = book.profiles.len();
        let mut known = 0;
        let mut broken = Vec::new();
        for profile in import(form.text(0), form.text(1))? {
            match profile {
                Ok(profile) if book.has(&profile) => known += 1,
                Ok(profile) => book.insert(profile, None)?,
                Err(error) => broken.push(error),
            }
        }
        let added = book.profiles.len() - first;
        if added == 0 {
            return Err(match broken.into_iter().next() {
                Some(error) => error,
                None => "These links are already saved.".into(),
            });
        }
        self.save(book)?;
        self.selected = first;
        self.filter = Input::default();
        let mut text = format!("Added {added} profile{}.", if added == 1 { "" } else { "s" });
        if known > 0 {
            text += &format!(" {known} {} already saved.", if known == 1 { "was" } else { "were" });
        }
        if let Some(error) = broken.first() {
            text += &format!(" {} could not be read: {error}", broken.len());
        }
        self.say(text);
        Ok(())
    }

    fn open_edit(&mut self) {
        let Some(i) = self.selection() else { return };
        let profile = &self.book.profiles[i];
        let form = Form::new(vec![
            text("Name", Input::new(&profile.label), "How the list shows it."),
            text("Link", Input::new(&profile.link), "The vless:// link of the server."),
            text(
                "TLS pin",
                Input::new(profile.pin.as_deref().unwrap_or_default()),
                PIN_HELP,
            ),
        ]);
        self.modal = Some(Modal::Edit(form, i));
    }

    fn edit(&mut self, form: &Form, i: usize) -> Result<(), String> {
        let links = find_links(form.text(1));
        let [link] = links.as_slice() else {
            return Err("Enter one vless:// link.".into());
        };
        let mut book = self.book.clone();
        book.insert(SavedProfile::new(form.text(0), link, form.text(2))?, Some(i))?;
        self.save(book)?;
        self.saved(self.running.as_ref().is_some_and(|running| running.index == i));
        Ok(())
    }

    fn open_settings(&mut self) {
        let Settings {
            http,
            http_listen,
            xudp,
            spare_tunnels,
            max_connections,
            check_updates,
            tun,
            system_proxy,
            routing: _,
        } = self.book.settings;
        let shown = |value: &dyn ToString| Input::new(&value.to_string());
        let mut fields = vec![
            text(
                "SOCKS5 address",
                shown(&self.book.listen),
                "Where apps reach the SOCKS5 proxy.",
            ),
            switch("HTTP proxy", http, "Space switches the HTTP proxy on or off."),
            text("HTTP address", shown(&http_listen), "Where apps reach the HTTP proxy."),
            switch(
                "Full-cone UDP",
                xudp,
                "Carries UDP over XUDP, which games and calls need. Space switches it.",
            ),
            text(
                "Spare tunnels",
                shown(&spare_tunnels),
                "Most tunnels to open ahead of use, 0 to 256.",
            ),
            text(
                "Connections",
                shown(&max_connections),
                "Most connections from apps at a time, 1 to 65536.",
            ),
            switch(
                "Look for updates",
                check_updates,
                "Asks GitHub for a newer version at each start. Pressing u does it at any time.",
            ),
            switch(
                "TUN on connect",
                tun,
                "Takes all traffic of the system, not only of apps that use the proxy. Asks for your password.",
            ),
        ];
        if self.proxy.is_some() {
            fields.push(switch(
                "System proxy on connect",
                system_proxy,
                "Sends the traffic of macOS through each connection. Space switches it.",
            ));
        }
        self.modal = Some(Modal::Settings(Form::new(fields)));
    }

    fn change_settings(&mut self, form: &Form) -> Result<(), String> {
        let listen = parse_listen("The SOCKS5 address", form.text(0))?;
        // What is no number is out of range as well.
        let number = |field| form.text(field).parse().unwrap_or(usize::MAX);
        let settings = Settings {
            http: form.switch(1),
            http_listen: parse_listen("The HTTP address", form.text(2))?,
            xudp: form.switch(3),
            spare_tunnels: number(4),
            max_connections: number(5),
            check_updates: form.switch(6),
            tun: form.switch(7),
            system_proxy: match self.proxy {
                Some(_) => form.switch(8),
                None => self.book.settings.system_proxy,
            },
            routing: self.book.settings.routing.clone(),
        };
        Book::<()>::check_settings(listen, &settings)?;
        self.save(Book {
            listen,
            settings,
            profiles: self.book.profiles.clone(),
        })?;
        self.saved(self.running.is_some());
        Ok(())
    }

    fn open_routing(&mut self) {
        let Routing {
            proxy_by_default,
            private_direct,
            block,
            direct,
            proxy,
        } = &self.book.settings.routing;
        let list = |rules: &[String]| {
            let mut input = Input::many_lines();
            input.insert(&rules.join(", "));
            input
        };
        self.modal = Some(Modal::Routing(Form::new(vec![
            switch(
                "Server by default",
                *proxy_by_default,
                "On: the server gets all but the exceptions. Off: only what Proxy names, and the rest goes direct.",
            ),
            switch(
                "Local network direct",
                *private_direct,
                "Reaches this machine and its network without the server, unless a rule below says otherwise.",
            ),
            text("Block", list(block), RULES_HELP),
            text("Direct", list(direct), RULES_HELP),
            text("Proxy", list(proxy), RULES_HELP),
        ])));
    }

    fn change_routing(&mut self, form: &Form) -> Result<(), String> {
        let routing = Routing {
            proxy_by_default: form.switch(0),
            private_direct: form.switch(1),
            block: rules(form.text(2)),
            direct: rules(form.text(3)),
            proxy: rules(form.text(4)),
        };
        Routes::new(&routing, self.store.dir())?;
        let mut book = self.book.clone();
        book.settings.routing = routing;
        self.save(book)?;
        self.saved(self.running.is_some());
        Ok(())
    }

    fn save(&mut self, book: Book) -> Result<(), String> {
        self.store.save(&book)?;
        self.book = book;
        Ok(())
    }

    fn saved(&mut self, in_use: bool) {
        self.say(if in_use {
            "Saved. The next connection uses the changes."
        } else {
            "Saved."
        });
    }

    fn later(&mut self, work: Work, text: &str) {
        self.work = Some(work);
        self.notice = Some(Notice {
            text: text.into(),
            error: false,
        });
    }

    /// Whether something that takes a moment is to be done.
    pub fn busy(&self) -> bool {
        self.work.is_some()
    }

    /// Does what takes a moment. Returns whether there was anything.
    pub fn work(&mut self) -> bool {
        let Some(work) = self.work.take() else { return false };
        let result = match work {
            Work::Connect(i) => {
                let tun = self.running.as_ref().map_or(self.book.settings.tun, |old| old.tun);
                self.connect(i, tun)
            }
            Work::Tun(on) => match self.running.as_ref().map(|running| running.index) {
                Some(i) => self.connect(i, on),
                None => Ok(()),
            },
            Work::Disconnect => self.disconnect(),
            Work::Delete(i) => self.delete(i),
            Work::Proxy(on) => self.set_proxy(on),
            Work::Update => self.update(),
            Work::Quit => self.close(),
        };
        if let Err(error) = result {
            self.complain(error);
        }
        true
    }

    fn connect(&mut self, index: usize, tun: bool) -> Result<(), String> {
        let saved = self.book.profiles[index].clone();
        let profile = Profile::parse(&saved.link, saved.pin.as_deref())?;
        let settings = &self.book.settings;
        let routes =
            Routes::new(&settings.routing, self.store.dir()).map_err(|e| format!("Correct the routing (r): {e}"))?;
        let (host, port) = &self.target;
        let routes = routes.with_test((Address::Domain(host.clone()), *port));
        let opts = ClientOptions {
            kernel_tls: crate::ktls::sol::probe(),
            max_connections: settings.max_connections,
            xudp: settings.xudp,
            spare_tunnels: settings.spare_tunnels,
            ..ClientOptions::default()
        };
        let (socks, http) = (self.book.listen, settings.http.then_some(settings.http_listen));
        // Without a password everything stays as it is.
        let device = tun.then(|| self.device()).transpose()?;
        if !tun && let Err(error) = self.leave_tun() {
            self.complain(error);
        }
        // The old one has to give up its ports first.
        let old = self.running.take().map(|old| (old.engine.socks, old.engine.http));
        self.test = Test::None;
        let listen = Listen {
            socks,
            http,
            tun: device,
        };
        let engine = match Engine::start(profile, opts, routes, listen) {
            Ok(engine) => engine,
            Err(error) => {
                self.let_go();
                return Err(error);
            }
        };
        let now = (engine.socks, engine.http);
        self.say(match tun {
            true => format!("All traffic of the system goes to {} now.", saved.label),
            false => format!("{} is ready on {}.", saved.label, engine.socks),
        });
        let since = Instant::now();
        self.running = Some(Running {
            engine,
            profile: saved,
            index,
            tun,
            since,
            last_error: None,
            traffic: Traffic::new(since),
        });
        let on = self.proxy.as_ref().is_some_and(|proxy| proxy.is_on());
        if on && old != Some(now) || !on && self.proxy.is_some() && self.book.settings.system_proxy {
            self.set_proxy(true)?;
        }
        Ok(())
    }

    fn disconnect(&mut self) -> Result<(), String> {
        self.set_proxy(false)
            .map_err(|e| format!("Still connected, because the system proxy could not be turned off: {e}"))?;
        self.test = Test::None;
        let undone = self.leave_tun();
        if let Some(running) = self.running.take() {
            running.engine.stop()?;
            self.say("Disconnected.");
        }
        undone
    }

    /// The TUN device, for the next connection.
    fn device(&mut self) -> Result<Setup, String> {
        let link = match self.link.take() {
            Some(link) => link,
            None => (self.open_tun)()?,
        };
        // One whose helper is gone is of no use for the next connection.
        let setup = link.setup()?;
        self.link = Some(link);
        Ok(setup)
    }

    /// Has the system send everything where it went before.
    fn leave_tun(&mut self) -> Result<(), String> {
        let done = self.link.as_ref().map_or(Ok(()), Link::down);
        if done.is_err() {
            // The helper cleans up when nobody holds it any more.
            self.link = None;
        }
        done
    }

    /// Nothing answers any more, so nothing may lead here.
    fn let_go(&mut self) {
        let undone = [self.set_proxy(false), self.leave_tun()];
        // The device or its helper may have been the reason.
        self.link = None;
        for error in undone.into_iter().filter_map(Result::err) {
            self.complain(error);
        }
    }

    fn delete(&mut self, i: usize) -> Result<(), String> {
        if self.running.as_ref().is_some_and(|running| running.index == i) {
            self.disconnect()?;
        }
        let mut book = self.book.clone();
        let profile = book.profiles.remove(i);
        self.save(book)?;
        if let Some(running) = &mut self.running
            && running.index > i
        {
            running.index -= 1;
        }
        self.selected = i.min(self.book.profiles.len().saturating_sub(1));
        self.select(0);
        self.say(format!("Deleted {}.", profile.label));
        Ok(())
    }

    fn set_proxy(&mut self, on: bool) -> Result<(), String> {
        let Some(proxy) = &self.proxy else { return Ok(()) };
        let was_on = proxy.is_on();
        proxy.restore()?;
        if let Some(Running { engine, .. }) = self.running.as_ref().filter(|_| on) {
            proxy.enable(engine.socks, engine.http)?;
            self.say("The system uses the client now.");
        } else if was_on {
            self.say("The system proxy is as it was before.");
        }
        Ok(())
    }

    fn close(&mut self) -> Result<(), String> {
        if let Some(Err(error)) = self.proxy.as_ref().map(|proxy| proxy.close()) {
            let error = format!("The system proxy could not be restored: {error}");
            if !self.insist {
                self.insist = true;
                return Err(format!("{error} Press q again to quit anyway."));
            }
            self.farewell = Some(Notice {
                text: format!("{error}\nThe next start of the client tries again."),
                error: true,
            });
        }
        if let Err(error) = self.leave_tun() {
            self.farewell = Some(Notice {
                text: error,
                error: true,
            });
        }
        self.quit = true;
        Ok(())
    }

    /// Quits whatever happens: somebody outside asked for it.
    pub fn leave(&mut self) {
        self.insist = true;
        // It only fails before insisting.
        let _ = self.close();
    }

    fn self_test(&mut self) {
        let Some(running) = &self.running else { return };
        if matches!(self.test, Test::Asking(_)) {
            return;
        }
        let (send, answer) = channel();
        let socks = running.engine.socks;
        let (host, port) = self.target.clone();
        std::thread::spawn(move || {
            // Nobody waits for it any more after a disconnect.
            let _ = send.send(probe::run(socks, &host, port));
        });
        self.test = Test::Asking(answer);
    }

    fn open_connections(&mut self) {
        let Some(Running { engine, .. }) = &self.running else {
            return;
        };
        let mut connections = Connections::open(&engine.stats, &engine.routes);
        connections.refresh(Instant::now());
        self.modal = Some(Modal::Connections(connections));
    }

    fn socks(&self) -> Option<SocketAddr> {
        self.running.as_ref().map(|running| running.engine.socks)
    }

    /// Only a look that was asked for says when nothing came of it.
    pub fn look_for_update(&mut self, asked: bool) {
        self.updater.look(self.socks(), asked);
    }

    fn update_key(&mut self) {
        if self.updater.fetching() {
            self.say("The update is still being downloaded.");
        } else if self.updater.newer.is_some() {
            self.modal = Some(Modal::Update);
        } else {
            self.look_for_update(true);
            self.say("Looking for a newer version.");
        }
    }

    /// The connection stays while the new version is on its way.
    fn fetch_update(&mut self) {
        match self.updater.fetch(self.socks()) {
            Ok(()) => self.say("Downloading the update. The client closes when it is there."),
            Err(error) => self.complain(error),
        }
    }

    /// Puts the new version in the place of this one and quits.
    fn update(&mut self) -> Result<(), String> {
        let Some(staged) = self.staged.take() else {
            return Ok(());
        };
        self.disconnect()?;
        let version = staged.version.clone();
        let backup = staged.swap()?;
        self.farewell = Some(Notice {
            text: format!(
                "The client is version {version} now. Start it again to use it.\nThe old one is {}.",
                backup.display()
            ),
            error: false,
        });
        self.close()
    }

    fn follow_update(&mut self) -> bool {
        let answer = self.updater.poll();
        let news = answer.is_some();
        let newer = self.updater.newer.as_ref().map(|release| release.version.to_string());
        match (answer, newer) {
            (Some(Answer::Looked(Ok(()), true)), Some(version)) => {
                self.say(format!("Version {version} is out. Press u again to install it."));
            }
            (Some(Answer::Looked(Ok(()), false)), Some(version)) => self.record(&format!("Version {version} is out.")),
            (Some(Answer::Looked(Ok(()), true)), None) => self.say("This is the newest version."),
            (Some(Answer::Looked(Err(error), true)), _) => {
                self.complain(format!("Could not look for updates: {error}"))
            }
            (Some(Answer::Fetched(Ok(staged))), _) => self.staged = Some(staged),
            (Some(Answer::Fetched(Err(error))), _) => self.complain(format!("The update failed: {error}")),
            _ => {}
        }
        // A form may hold something that is not saved yet.
        if self.staged.is_some() && self.modal.is_none() && self.work.is_none() {
            self.later(Work::Update, "Installing the update.");
            return true;
        }
        news
    }

    /// How long to wait for a key until the next `tick`.
    pub fn pause(&self, now: Instant) -> Duration {
        let pause = match &self.running {
            Some(running) => TICK.saturating_sub(now - running.traffic.sampled),
            None => TICK,
        };
        if matches!(self.test, Test::Asking(_)) || self.updater.busy() {
            return pause.min(ANSWER);
        }
        pause
    }

    /// Follows the client. Returns whether there is something new to show.
    pub fn tick(&mut self, now: Instant) -> bool {
        let mut errors = Vec::new();
        let mut finished = false;
        let mut news = false;
        if let Some(running) = &mut self.running {
            errors.extend(running.engine.errors());
            if let Some(last) = errors.last() {
                running.last_error = Some(last.clone());
            }
            let sampled = running.traffic.sample(now, &running.engine.stats);
            if sampled && let Some(Modal::Connections(connections)) = &mut self.modal {
                connections.refresh(now);
            }
            news = sampled || !errors.is_empty();
            finished = running.engine.finished();
        }
        for error in errors {
            self.record(&error);
        }
        if finished && let Some(running) = self.running.take() {
            news = true;
            self.test = Test::None;
            if let Some(Modal::Connections(_)) = self.modal {
                self.modal = None;
            }
            self.let_go();
            let reason = running.engine.stop().err().unwrap_or_default();
            self.complain(format!("The client stopped. {reason}"));
        }
        if let Test::Asking(answer) = &self.test {
            let answer = answer.try_recv();
            news |= !matches!(answer, Err(TryRecvError::Empty));
            match answer {
                Ok(result) => {
                    if let Err(error) = &result {
                        self.complain(format!("Self-test: {error}"));
                    }
                    self.test = Test::Done(result.ok());
                }
                Err(TryRecvError::Empty) => {}
                Err(TryRecvError::Disconnected) => self.test = Test::None,
            }
        }
        self.follow_update() || news
    }

    pub fn say(&mut self, text: impl Into<String>) {
        self.notify(text.into(), false);
    }

    pub fn complain(&mut self, text: impl Into<String>) {
        self.notify(text.into(), true);
    }

    fn notify(&mut self, text: String, error: bool) {
        self.record(&text);
        self.notice = Some(Notice { text, error });
    }

    fn record(&mut self, text: &str) {
        let text = text.replace(char::is_control, " ");
        self.log.push_back(format!("{} {text}", clock(Duration::ZERO)));
        if self.log.len() > MAX_LOG {
            self.log.pop_front();
        }
    }
}

/// The local time of day so long ago.
pub fn clock(ago: Duration) -> String {
    let mut local = std::mem::MaybeUninit::<libc::tm>::zeroed();
    // SAFETY: `time` takes a null pointer. `localtime_r` writes only to the
    // value it gets, for which all zeros are valid too, should it fail.
    let local = unsafe {
        let time = libc::time(std::ptr::null_mut()) - ago.as_secs() as libc::time_t;
        libc::localtime_r(&time, local.as_mut_ptr());
        local.assume_init()
    };
    format!("{:02}:{:02}:{:02}", local.tm_hour, local.tm_min, local.tm_sec)
}

#[cfg(test)]
pub mod tests {
    use super::super::super::route::Route;
    use super::super::connections::tests as connections;
    use super::super::engine::tests::closed;
    use super::super::sysproxy::tests::{HTTP_KINDS, Mac, SOCKS_KIND};
    use super::*;
    use crate::update::Source;
    use crate::update::tests as releases;
    use std::net::{TcpListener, TcpStream};

    pub const REALITY: &str = "vless://bbbbbbbb-1111-4111-8111-111111111111@127.0.0.1:1?security=reality\
        &sni=www.example.com&pbk=AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8&sid=0123&flow=xtls-rprx-vision#Home";
    pub const TLS: &str =
        "vless://aaaaaaaa-1111-4111-8111-111111111111@127.0.0.1:2?security=tls&sni=server.test#The office";

    pub struct Fixture {
        pub app: App,
        pub mac: Arc<Mac>,
        pub dir: tempfile::TempDir,
    }

    pub fn fixture(links: &[&str]) -> Fixture {
        let dir = crate::test_dir();
        let (store, mut book) = Store::open_at(dir.path().join("book")).unwrap();
        // Any free port.
        book.listen.set_port(0);
        book.settings.http_listen.set_port(0);
        for link in links {
            let profile = import(link, "").unwrap().remove(0).unwrap();
            book.insert(profile, None).unwrap();
        }
        let mac = Mac::new();
        let proxy = Arc::new(SystemProxy::new(mac.runner(), dir.path()));
        let clipboard: Clipboard = Box::new(|| Ok(format!("look:\n{TLS}\n")));
        let updater = Updater::new(Arc::new(|_| Err("no network".into())), Err("no program".into()));
        let open_tun: OpenTun = Box::new(|| Err("no password".into()));
        let app = App::new(store, book, Some(proxy), open_tun, Some(clipboard), updater);
        Fixture { app, mac, dir }
    }

    impl Fixture {
        pub fn press(&mut self, code: KeyCode) {
            self.app.key(KeyEvent::from(code));
            while self.app.work() {}
        }

        pub fn write(&mut self, text: &str) {
            for c in text.chars() {
                self.press(KeyCode::Char(c));
            }
        }

        fn labels(&self) -> Vec<&str> {
            self.app.book.profiles.iter().map(|p| p.label.as_str()).collect()
        }

        fn notice(&self) -> &str {
            self.app.notice.as_ref().map_or("", |notice| &notice.text)
        }

        fn form(&self) -> &Form {
            match &self.app.modal {
                Some(Modal::Import(form) | Modal::Edit(form, _) | Modal::Settings(form) | Modal::Routing(form)) => form,
                _ => panic!("no form is open"),
            }
        }

        fn error(&self) -> &str {
            self.form().error.as_deref().unwrap_or_default()
        }

        fn proxy_on(&self) -> bool {
            self.app.proxy.as_ref().unwrap().is_on()
        }

        fn socks(&self) -> SocketAddr {
            self.app.running.as_ref().unwrap().engine.socks
        }
    }

    #[test]
    fn an_empty_book_asks_for_links_and_takes_what_share_prints() {
        let mut f = fixture(&[]);
        assert!(matches!(f.app.modal, Some(Modal::Import(_))));
        f.press(KeyCode::Esc);
        assert!(f.app.modal.is_none());
        f.press(KeyCode::Char('A'));
        f.app.paste(&format!("{REALITY}\r{TLS}\r"));
        f.press(KeyCode::Enter);
        assert!(f.app.modal.is_none(), "{}", f.error());
        assert_eq!(f.labels(), ["Home", "The office"]);
        assert_eq!(f.notice(), "Added 2 profiles.");
        assert_eq!(f.app.selection(), Some(0));

        // Known and broken links do not keep the others out.
        let other = REALITY.replace("bbbbbbbb", "cccccccc").replace("Home", "Third");
        f.press(KeyCode::Char('a'));
        f.app.paste(&format!("{TLS}\n{other}\nvless://broken\n"));
        f.press(KeyCode::Enter);
        assert_eq!(f.labels(), ["Home", "The office", "Third"]);
        assert!(
            f.notice()
                .starts_with("Added 1 profile. 1 was already saved. 1 could not be read: ")
        );
        assert_eq!(f.app.selection(), Some(2));

        f.press(KeyCode::Char('a'));
        f.app.paste(TLS);
        f.press(KeyCode::Enter);
        assert!(f.error().contains("already saved"), "{}", f.error());
        f.press(KeyCode::Esc);

        let book = f.dir.path().join("book");
        drop(f.app);
        assert_eq!(Store::open_at(book).unwrap().1.profiles.len(), 3);
    }

    #[test]
    fn connections_are_noted_only_while_the_list_is_open() {
        let mut f = fixture(&[REALITY]);
        f.press(KeyCode::Char('c'));
        assert!(f.app.modal.is_none() && f.notice().starts_with("Connect first"));
        f.press(KeyCode::Enter);
        let stats = Arc::clone(&f.app.running.as_ref().unwrap().engine.stats);
        let tcp = |name: &str| connections::open(&stats, 1, "HTTP", connections::to(name), Route::Proxy);
        let names = |f: &Fixture| match &f.app.modal {
            Some(Modal::Connections(list)) => list.rows.iter().map(|row| row.destination()).collect(),
            _ => vec!["it is closed".into()],
        };
        drop(tcp("before"));
        let _open = tcp("open");
        f.press(KeyCode::Char('C'));
        assert_eq!(names(&f), ["open:443"]);
        drop(tcp("later"));
        // It looks again as often as the other numbers change.
        assert!(!f.app.tick(Instant::now()));
        assert_eq!(names(&f), ["open:443"]);
        assert!(f.app.tick(Instant::now() + TICK));
        assert_eq!(names(&f), ["later:443", "open:443"]);
        f.press(KeyCode::Char('c'));
        assert!(f.app.modal.is_none());
        drop(tcp("closed"));
        f.press(KeyCode::Char('c'));
        assert_eq!(names(&f), ["open:443"]);
        f.press(KeyCode::Char('/'));
        f.app.paste("ope");
        f.press(KeyCode::Char('n'));
        f.press(KeyCode::Esc);
        assert_eq!(names(&f), ["open:443"]);
        f.press(KeyCode::Esc);
        assert!(f.app.modal.is_none());
    }

    #[test]
    fn v_takes_the_links_in_the_clipboard() {
        let mut f = fixture(&[]);
        f.press(KeyCode::Char('v'));
        f.press(KeyCode::Enter);
        assert_eq!(f.labels(), ["The office"]);

        // It is a letter anywhere else.
        f.press(KeyCode::Char('a'));
        f.write("xv");
        let Value::Text(input) = &f.form().fields[0].value else {
            panic!()
        };
        assert_eq!(input.text(), "xv");
        f.press(KeyCode::Esc);
        f.app.clipboard = Some(Box::new(|| Ok("something private".into())));
        f.press(KeyCode::Char('a'));
        f.press(KeyCode::Char('v'));
        assert!(f.error().contains("clipboard") && !f.error().contains("private"));
    }

    #[test]
    fn links_pasted_on_the_main_screen_open_the_import() {
        let mut f = fixture(&[REALITY]);
        f.app.paste("no link");
        assert!(f.app.modal.is_none());
        f.app.paste(TLS);
        f.press(KeyCode::Enter);
        assert_eq!(f.labels(), ["Home", "The office"]);
    }

    #[test]
    fn a_pin_is_entered_with_the_links_or_later() {
        let mut f = fixture(&[]);
        f.app.paste(TLS);
        f.press(KeyCode::Tab);
        f.write("12");
        f.press(KeyCode::Enter);
        assert!(!f.error().is_empty());
        f.press(KeyCode::Backspace);
        f.press(KeyCode::Backspace);
        f.write(&"ab".repeat(32));
        f.press(KeyCode::Enter);
        assert_eq!(f.app.book.profiles[0].effective_pin(), Some([0xab; 32]));

        f.press(KeyCode::Char('e'));
        f.press(KeyCode::End);
        f.write(" 2");
        f.press(KeyCode::BackTab);
        f.app.key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL));
        f.press(KeyCode::Enter);
        assert!(f.app.modal.is_none(), "{}", f.error());
        assert_eq!(f.labels(), ["The office 2"]);
        assert_eq!(f.app.book.profiles[0].effective_pin(), None);

        f.press(KeyCode::Char('e'));
        f.write("!");
        f.press(KeyCode::Tab);
        f.app.paste(REALITY);
        f.press(KeyCode::Enter);
        assert!(f.error().contains("one vless://"), "{}", f.error());
        f.press(KeyCode::Esc);
        assert_eq!(f.labels(), ["The office 2"]);
    }

    #[test]
    fn deleting_asks_first() {
        let mut f = fixture(&[REALITY, TLS]);
        f.press(KeyCode::Char('d'));
        f.press(KeyCode::Char('n'));
        assert!(f.app.modal.is_none());
        assert_eq!(f.labels().len(), 2);
        f.press(KeyCode::Down);
        f.press(KeyCode::Char('d'));
        f.press(KeyCode::Char('y'));
        assert_eq!(f.labels(), ["Home"]);
        assert_eq!(f.app.selection(), Some(0));
    }

    #[test]
    fn the_filter_narrows_the_list() {
        let mut f = fixture(&[REALITY, TLS]);
        f.press(KeyCode::Char('/'));
        f.write("OFF");
        assert_eq!(f.app.shown(), [1]);
        assert_eq!(f.app.selection(), Some(1));
        f.press(KeyCode::Enter);
        assert!(!f.app.filtering);
        f.press(KeyCode::Up);
        assert_eq!(f.app.selection(), Some(1));
        f.press(KeyCode::Esc);
        assert_eq!(f.app.shown(), [0, 1]);
        f.press(KeyCode::Char('/'));
        f.write("nothing like it");
        assert_eq!(f.app.selection(), None);
        f.press(KeyCode::Enter);
        for c in ['e', 'd', ' '] {
            f.press(KeyCode::Char(c));
        }
        f.press(KeyCode::Enter);
        assert!(f.app.modal.is_none() && f.app.running.is_none());
        // The transport and the server count too.
        f.press(KeyCode::Char('/'));
        f.app.key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL));
        f.write("tls 1.3");
        assert_eq!(f.app.shown(), [1]);
        f.press(KeyCode::Esc);
        assert_eq!(f.app.shown().len(), 2);
    }

    #[test]
    fn enter_connects_switches_and_disconnects() {
        let mut f = fixture(&[REALITY, TLS]);
        f.press(KeyCode::Enter);
        let first = f.socks();
        TcpStream::connect(first).unwrap();
        f.press(KeyCode::Down);
        f.press(KeyCode::Char(' '));
        assert_eq!(f.app.running.as_ref().unwrap().profile.label, "The office");
        assert!(closed(first));

        // The one that runs keeps its place when another one goes.
        f.press(KeyCode::Up);
        f.press(KeyCode::Char('d'));
        f.press(KeyCode::Enter);
        assert_eq!(f.app.running.as_ref().unwrap().index, 0);
        f.press(KeyCode::Enter);
        assert!(f.app.running.is_none());

        f.press(KeyCode::Enter);
        f.press(KeyCode::Char('d'));
        f.press(KeyCode::Enter);
        assert!(f.app.running.is_none() && f.labels().is_empty());
    }

    #[test]
    fn a_taken_port_is_a_notice() {
        let mut f = fixture(&[REALITY]);
        let taken = TcpListener::bind("127.0.0.1:0").unwrap();
        f.app.book.listen = taken.local_addr().unwrap();
        f.press(KeyCode::Enter);
        assert!(f.app.running.is_none());
        assert!(f.app.notice.as_ref().unwrap().error);
        assert!(f.notice().contains("already in use"), "{}", f.notice());
        assert!(f.app.log.back().unwrap().contains("already in use"));
    }

    #[test]
    fn the_system_proxy_lasts_as_long_as_the_connection() {
        let mut f = fixture(&[REALITY, TLS]);
        f.press(KeyCode::Char('p'));
        assert!(!f.proxy_on() && f.notice().contains("Connect"));
        f.press(KeyCode::Enter);
        assert!(!f.proxy_on());
        f.press(KeyCode::Char('p'));
        assert!(f.proxy_on(), "{}", f.notice());
        let port = format!("Port: {}\n", f.socks().port());
        assert!(f.mac.get(SOCKS_KIND).contains(&port));

        // The next connection listens elsewhere.
        f.press(KeyCode::Down);
        f.press(KeyCode::Enter);
        assert!(f.proxy_on());
        let http = f.app.running.as_ref().unwrap().engine.http.unwrap();
        assert!(f.mac.get(HTTP_KINDS[0]).contains(&format!("Port: {}\n", http.port())));
        f.press(KeyCode::Char('P'));
        assert!(!f.proxy_on());
        f.press(KeyCode::Char('p'));
        f.press(KeyCode::Enter);
        assert!(f.app.running.is_none() && !f.proxy_on());
        assert!(f.mac.get(SOCKS_KIND).starts_with("Enabled: No\n"));

        f.app.book.settings.system_proxy = true;
        f.press(KeyCode::Enter);
        assert!(f.proxy_on());
        // On the same addresses it can stay as it is.
        f.app.book.listen = f.socks();
        f.app.book.settings.http_listen = f.app.running.as_ref().unwrap().engine.http.unwrap();
        let changes = f.mac.changes.lock().unwrap().len();
        f.press(KeyCode::Up);
        f.press(KeyCode::Enter);
        assert_eq!(f.app.running.as_ref().unwrap().index, 0);
        assert!(f.proxy_on());
        assert_eq!(f.mac.changes.lock().unwrap().len(), changes);

        // A connection that fails leaves nothing pointing at it.
        let taken = TcpListener::bind("127.0.0.1:0").unwrap();
        f.app.book.listen = taken.local_addr().unwrap();
        f.press(KeyCode::Down);
        f.press(KeyCode::Enter);
        assert!(f.app.running.is_none() && !f.proxy_on());
        assert!(f.notice().contains("already in use"), "{}", f.notice());
    }

    #[test]
    fn without_a_tun_device_everything_stays_as_it_is() {
        let mut f = fixture(&[REALITY, TLS]);
        f.press(KeyCode::Char('n'));
        assert!(f.app.running.is_none() && f.notice().starts_with("Connect first"));
        f.press(KeyCode::Enter);
        let first = f.socks();
        f.press(KeyCode::Char('n'));
        assert_eq!(f.notice(), "no password");
        assert!(f.app.notice.as_ref().unwrap().error);
        assert!(f.socks() == first && !closed(first));
        assert!(!f.app.running.as_ref().unwrap().tun);

        // The setting is about new connections, and not about switching.
        f.app.book.settings.tun = true;
        f.press(KeyCode::Down);
        f.press(KeyCode::Enter);
        assert_eq!(f.app.running.as_ref().unwrap().index, 1);
        f.press(KeyCode::Enter);
        assert!(f.app.running.is_none());
        f.press(KeyCode::Enter);
        assert!(f.app.running.is_none());
        assert_eq!(f.notice(), "no password");
    }

    #[test]
    fn a_tun_device_that_fails_is_let_go() {
        use super::super::super::tun::helper::tests::helper;
        // Nobody gave the system the addresses of this one.
        let mut f = fixture(&[REALITY]);
        let (link, commands, _end) = helper("");
        f.app.open_tun = Box::new(move || Ok(link.clone()));
        f.press(KeyCode::Enter);
        f.press(KeyCode::Char('p'));
        assert!(f.proxy_on());
        f.press(KeyCode::Char('n'));
        assert!(f.app.running.is_none() && !f.proxy_on());
        assert!(f.app.notice.as_ref().unwrap().error, "{}", f.notice());
        assert!(f.app.link.is_none());
        f.app.open_tun = Box::new(|| Err("no password".into()));
        while let Ok(command) = commands.recv_timeout(Duration::from_secs(5)) {
            assert!(!command.contains("route add"), "the system never used it: {command}");
        }
    }

    #[test]
    fn quitting_restores_the_system_or_says_that_it_could_not() {
        let mut f = fixture(&[REALITY]);
        f.press(KeyCode::Enter);
        f.press(KeyCode::Char('p'));
        f.mac.broken.lock().unwrap().push("-setsocksfirewallproxystate");
        f.press(KeyCode::Enter);
        assert!(f.app.running.is_some(), "apps still depend on it");
        f.press(KeyCode::Char('q'));
        assert!(!f.app.quit && f.notice().contains("again"), "{}", f.notice());
        f.press(KeyCode::Char('q'));
        assert!(f.app.quit && f.app.farewell.is_some());

        let mut f = fixture(&[REALITY]);
        f.press(KeyCode::Enter);
        f.press(KeyCode::Char('p'));
        f.press(KeyCode::Char('a'));
        f.app.key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL));
        while f.app.work() {}
        assert!(f.app.quit && !f.proxy_on());
    }

    #[test]
    fn settings_are_checked_and_saved() {
        let mut f = fixture(&[REALITY]);
        f.press(KeyCode::Char('s'));
        let field = |f: &Fixture, label: &str| f.form().fields.iter().position(|field| field.label == label).unwrap();
        let (http, spares, updates, tun, auto) = (
            field(&f, "HTTP proxy"),
            field(&f, "Spare tunnels"),
            field(&f, "Look for updates"),
            field(&f, "TUN on connect"),
            field(&f, "System proxy on connect"),
        );
        f.write("x");
        f.press(KeyCode::Enter);
        assert!(f.error().contains("SOCKS5"), "{}", f.error());
        f.app.key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL));
        f.write("127.0.0.1:1081");
        for _ in 0..http {
            f.press(KeyCode::Down);
        }
        f.press(KeyCode::Char(' '));
        for _ in http..spares {
            f.press(KeyCode::Tab);
        }
        f.write("999");
        f.press(KeyCode::Enter);
        assert!(f.error().contains("256"), "{}", f.error());
        f.app.key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL));
        f.write("3");
        for _ in spares..updates {
            f.press(KeyCode::Tab);
        }
        f.press(KeyCode::Char(' '));
        for _ in updates..tun {
            f.press(KeyCode::Tab);
        }
        f.press(KeyCode::Char(' '));
        for _ in tun..auto {
            f.press(KeyCode::Tab);
        }
        f.press(KeyCode::Char(' '));
        f.press(KeyCode::Enter);
        assert!(f.app.modal.is_none());
        let book = f.dir.path().join("book");
        drop(f.app);
        let saved = Store::open_at(book).unwrap().1;
        assert_eq!(saved.listen.port(), 1081);
        assert!(!saved.settings.http && saved.settings.system_proxy && saved.settings.xudp);
        assert!(!saved.settings.check_updates && Settings::default().check_updates);
        assert!(saved.settings.tun && !Settings::default().tun);
        assert_eq!(saved.settings.spare_tunnels, 3);

        let mut f = fixture(&[REALITY]);
        f.app.proxy = None;
        f.press(KeyCode::Char('s'));
        assert!(f.form().fields.iter().all(|field| !field.label.starts_with("System")));
        f.press(KeyCode::Esc);
        f.press(KeyCode::Char('p'));
        assert!(f.notice().contains("macOS"));
    }

    /// Goes to the field with this label and empties it.
    fn go_to(f: &mut Fixture, label: &str) {
        while f.form().fields[f.form().focus].label != label {
            f.press(KeyCode::Tab);
        }
        f.app.key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL));
    }

    #[test]
    fn routing_is_checked_and_saved() {
        let mut f = fixture(&[REALITY]);
        f.press(KeyCode::Char('r'));
        go_to(&mut f, "Block");
        f.write("ads.test, port:x");
        f.press(KeyCode::Enter);
        assert!(f.error().contains("block: `port:x`"), "{}", f.error());
        assert_eq!(f.app.book.settings.routing, Routing::default());
        go_to(&mut f, "Block");
        // As typed, and as a list with one rule per line is pasted.
        f.write("ads.test,port:25  keyword:track,");
        go_to(&mut f, "Direct");
        f.app.paste("example.com\r\n10.0.0.0/8\n");
        go_to(&mut f, "Proxy");
        f.write("file:my list.txt");
        f.press(KeyCode::Enter);
        assert!(f.error().contains("my list.txt"), "{}", f.error());
        std::fs::write(
            f.dir.path().join("book/my list.txt"),
            "full:www.example.com # but this\n",
        )
        .unwrap();
        go_to(&mut f, "Local network direct");
        f.press(KeyCode::Char(' '));
        f.press(KeyCode::Enter);
        assert!(f.app.modal.is_none(), "{}", f.error());
        assert_eq!(f.notice(), "Saved.");

        let list = |rules: &[&str]| rules.iter().map(|rule| rule.to_string()).collect::<Vec<_>>();
        let routing = Routing {
            proxy_by_default: true,
            private_direct: false,
            block: list(&["ads.test", "port:25", "keyword:track"]),
            direct: list(&["example.com", "10.0.0.0/8"]),
            proxy: list(&["file:my list.txt"]),
        };
        assert_eq!(f.app.book.settings.routing, routing);
        // Saving a form without changes keeps them, and so do the other settings.
        for key in ['r', 's'] {
            f.press(KeyCode::Char(key));
            f.press(KeyCode::Enter);
            assert!(f.app.modal.is_none(), "{}", f.error());
            assert_eq!(f.app.book.settings.routing, routing, "{key}");
        }
        let book = f.dir.path().join("book");
        drop(f.app);
        assert_eq!(Store::open_at(book).unwrap().1.settings.routing, routing);
    }

    #[test]
    fn a_connection_follows_the_rules_it_started_with() {
        let mut f = fixture(&[REALITY]);
        let site = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = site.local_addr().unwrap().port();
        // The server of the profile does not exist, so only direct ones get anywhere.
        let dial = |f: &Fixture, host: &str| {
            probe::dial(f.socks(), host, port, Instant::now() + Duration::from_secs(10)).is_ok()
        };
        let counted = |f: &Fixture| {
            let stats = &f.app.running.as_ref().unwrap().engine.stats;
            [&stats.direct, &stats.blocked].map(|count| count.load(Ordering::Relaxed))
        };
        f.press(KeyCode::Enter);
        assert!(dial(&f, "127.0.0.1"));
        assert_eq!(counted(&f), [1, 0]);
        std::fs::write(f.dir.path().join("book/list"), "127.0.0.0/8\n").unwrap();
        f.press(KeyCode::Char('r'));
        go_to(&mut f, "Block");
        f.write("file:list");
        f.press(KeyCode::Enter);
        assert_eq!(f.notice(), "Saved. The next connection uses the changes.");
        assert!(dial(&f, "127.0.0.1"));
        f.press(KeyCode::Enter);
        f.press(KeyCode::Enter);
        assert!(!dial(&f, "127.0.0.1"));
        assert_eq!(counted(&f), [0, 1]);

        // Rules that cannot be read must not leave apps without their connection.
        std::fs::remove_file(f.dir.path().join("book/list")).unwrap();
        f.app.paste(TLS);
        f.press(KeyCode::Enter);
        let socks = f.socks();
        f.press(KeyCode::Enter);
        assert!(f.app.notice.as_ref().unwrap().error);
        assert!(f.notice().contains("list"), "{}", f.notice());
        assert_eq!(f.socks(), socks);
        assert!(!closed(socks));
    }

    #[test]
    fn the_self_test_needs_a_connection_and_reports_failures() {
        let mut f = fixture(&[REALITY]);
        f.app.target = ("127.0.0.1".into(), 9);
        f.press(KeyCode::Char('t'));
        assert!(matches!(f.app.test, Test::None) && f.notice().contains("Connect"));
        f.press(KeyCode::Enter);
        f.press(KeyCode::Char('t'));
        let started = Instant::now();
        while matches!(f.app.test, Test::Asking(_)) {
            assert!(started.elapsed() < Duration::from_secs(12));
            std::thread::sleep(Duration::from_millis(5));
            f.app.tick(Instant::now());
        }
        // Nothing listens where the profile points.
        assert!(matches!(&f.app.test, Test::Done(None)));
        assert!(f.notice().starts_with("Self-test: "));
        // What the client says about it may come a little later.
        while f.app.running.as_ref().unwrap().last_error.is_none() {
            assert!(started.elapsed() < Duration::from_secs(12));
            std::thread::sleep(Duration::from_millis(5));
            f.app.tick(Instant::now());
        }
        assert!(f.app.log.iter().any(|line| line.contains("SOCKS5 session")));
        f.press(KeyCode::Enter);
        assert!(matches!(f.app.test, Test::None), "it was about that connection");
    }

    #[test]
    fn the_screen_changes_once_a_second_or_with_news() {
        let mut f = fixture(&[REALITY]);
        let start = Instant::now();
        let ms = Duration::from_millis;
        assert!(!f.app.tick(start + ms(5000)), "nothing goes on");
        assert_eq!(f.app.pause(start), TICK);
        f.press(KeyCode::Enter);
        let start = f.app.running.as_ref().unwrap().since;
        assert!(!f.app.tick(start + ms(400)));
        assert!(f.app.tick(start + ms(1100)));
        assert!(!f.app.tick(start + ms(1700)));
        // A key in between does not put off the next number.
        let pause = f.app.pause(start + ms(1700));
        assert!(pause <= ms(400) && pause >= ms(300), "{pause:?}");
        assert_eq!(f.app.pause(start + ms(9000)), Duration::ZERO);

        let (send, answer) = channel();
        f.app.test = Test::Asking(answer);
        assert!(!f.app.tick(start + ms(1800)));
        assert!(f.app.pause(start + ms(1200)) <= ms(100));
        send.send(Err("no".into())).unwrap();
        assert!(f.app.tick(start + ms(1800)));
        super::super::engine::tests::fail_a_session(f.socks());
        while !f.app.tick(start + ms(1800)) {
            assert!(start.elapsed() < Duration::from_secs(12));
            std::thread::sleep(ms(5));
        }
        assert!(f.app.running.as_ref().unwrap().last_error.is_some());
    }

    /// Ticks the way the screen does, until something is so.
    #[track_caller]
    fn until(f: &mut Fixture, so: impl Fn(&App) -> bool) {
        let started = Instant::now();
        while !so(&f.app) {
            assert!(started.elapsed() < Duration::from_secs(20), "{}", f.notice());
            f.app.tick(Instant::now());
            f.app.work();
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    fn updates_from(f: &mut Fixture, source: fn() -> Source) -> std::path::PathBuf {
        let exe = releases::installed(f.dir.path());
        f.app.updater = Updater::new(Arc::new(move |_| Ok(source())), Ok(exe.clone()));
        exe
    }

    #[test]
    fn an_update_asks_first_and_leaves_nothing_connected() {
        let mut f = fixture(&[REALITY]);
        let exe = updates_from(&mut f, releases::newer);
        let program = || std::fs::read_to_string(&exe).unwrap();
        f.press(KeyCode::Enter);
        f.press(KeyCode::Char('p'));
        f.app.notice = None;
        f.app.look_for_update(false);
        assert!(f.app.pause(Instant::now()) <= Duration::from_millis(100));
        until(&mut f, |app| app.updater.newer.is_some());
        assert!(f.app.notice.is_none(), "it is in the title");
        assert!(f.app.log.back().unwrap().contains(releases::NEW));

        f.press(KeyCode::Char('u'));
        assert!(matches!(f.app.modal, Some(Modal::Update)));
        f.press(KeyCode::Esc);
        assert!(f.app.modal.is_none() && !f.app.updater.busy());
        f.press(KeyCode::Char('u'));
        f.press(KeyCode::Enter);
        assert!(f.app.running.is_some() && f.proxy_on(), "not before it is needed");
        assert_eq!(program(), "old");
        until(&mut f, |app| app.quit);
        assert!(f.app.running.is_none() && !f.proxy_on());
        assert!(program().contains(releases::NEW));
        let farewell = f.app.farewell.as_ref().unwrap();
        assert!(
            !farewell.error && farewell.text.contains(releases::NEW),
            "{}",
            farewell.text
        );
    }

    #[test]
    fn an_update_waits_for_an_open_form() {
        let mut f = fixture(&[REALITY]);
        let exe = updates_from(&mut f, releases::newer);
        f.press(KeyCode::Char('u'));
        until(&mut f, |app| app.updater.newer.is_some());
        assert!(f.notice().contains(releases::NEW), "{}", f.notice());
        f.press(KeyCode::Char('u'));
        f.press(KeyCode::Char('y'));
        f.press(KeyCode::Char('e'));
        until(&mut f, |app| !app.updater.busy());
        for _ in 0..3 {
            f.app.tick(Instant::now());
            assert!(!f.app.work());
        }
        assert_eq!(std::fs::read_to_string(&exe).unwrap(), "old");
        f.press(KeyCode::Esc);
        until(&mut f, |app| app.quit);
        assert!(exe.with_extension("bak").exists());
    }

    #[test]
    fn an_update_that_fails_changes_nothing() {
        let mut f = fixture(&[REALITY]);
        updates_from(&mut f, releases::newer);
        f.app.updater.exe = Ok("/no/such/place/client".into());
        f.press(KeyCode::Enter);
        f.press(KeyCode::Char('u'));
        until(&mut f, |app| app.updater.newer.is_some());
        f.press(KeyCode::Char('u'));
        f.press(KeyCode::Enter);
        until(&mut f, |app| !app.updater.busy());
        assert!(f.app.notice.as_ref().unwrap().error);
        assert!(f.notice().contains("/no/such/place"), "{}", f.notice());
        assert!(f.app.running.is_some() && !f.app.quit);

        // Apps would lose their way out, so the old version stays.
        let exe = updates_from(&mut f, releases::newer);
        f.press(KeyCode::Char('p'));
        f.press(KeyCode::Char('u'));
        until(&mut f, |app| app.updater.newer.is_some());
        f.mac.broken.lock().unwrap().push("-setsocksfirewallproxystate");
        f.press(KeyCode::Char('u'));
        f.press(KeyCode::Enter);
        until(&mut f, |app| app.notice.as_ref().is_some_and(|notice| notice.error));
        assert!(f.notice().contains("Still connected"), "{}", f.notice());
        assert!(f.app.running.is_some() && !f.app.quit);
        assert_eq!(std::fs::read_to_string(&exe).unwrap(), "old");
    }

    #[test]
    fn only_a_look_that_was_asked_for_tells_that_nothing_came_of_it() {
        let mut f = fixture(&[REALITY]);
        for (source, told) in [
            (Err("no way out"), "no way out"),
            (Ok(releases::up_to_date as fn() -> Source), "newest"),
        ] {
            f.app.updater = Updater::new(
                Arc::new(move |_| source.map(|source| source()).map_err(String::from)),
                Err("unused".into()),
            );
            f.app.notice = None;
            f.app.look_for_update(false);
            until(&mut f, |app| !app.updater.busy());
            assert!(f.app.notice.is_none() && f.app.updater.newer.is_none());
            // Asking while it looks is enough.
            f.app.look_for_update(false);
            f.press(KeyCode::Char('u'));
            until(&mut f, |app| !app.updater.busy());
            assert!(f.notice().contains(told), "{}", f.notice());
            assert_eq!(f.app.notice.as_ref().unwrap().error, source.is_err());
        }
    }

    #[test]
    fn a_look_takes_the_way_that_is_open() {
        let mut f = fixture(&[REALITY]);
        let (send, ways) = channel();
        let find = move |way| {
            send.send(way).unwrap();
            Err(String::new())
        };
        f.app.updater = Updater::new(Arc::new(find), Err(String::new()));
        f.app.look_for_update(false);
        until(&mut f, |app| !app.updater.busy());
        f.press(KeyCode::Enter);
        f.app.look_for_update(false);
        until(&mut f, |app| !app.updater.busy());
        assert_eq!(ways.try_iter().collect::<Vec<_>>(), [None, Some(f.socks())]);
    }

    #[test]
    fn traffic_is_sampled_once_a_second() {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let stats = ClientStats::default();
        let mut traffic = Traffic::new(start);
        stats.tx_bytes.store(500, Ordering::Relaxed);
        traffic.sample(at(900), &stats);
        assert!(traffic.rates.is_empty());
        traffic.sample(at(1000), &stats);
        stats.rx_bytes.store(3000, Ordering::Relaxed);
        // The machine slept: that is one rate, not a peak.
        traffic.sample(at(4000), &stats);
        assert_eq!(traffic.rates, [[0, 1000], [500, 0]]);
        for i in 5..2000 {
            traffic.sample(at(i * 1000), &stats);
        }
        assert_eq!(traffic.rates.len(), MAX_RATES);
    }

    #[test]
    fn the_log_opens_and_stays_bounded() {
        let mut f = fixture(&[REALITY]);
        f.press(KeyCode::Char('L'));
        assert!(f.app.show_log);
        for i in 0..2 * MAX_LOG {
            f.app.say(format!("line {i}\u{1b}[2J"));
        }
        assert_eq!(f.app.log.len(), MAX_LOG);
        let last = f.app.log.back().unwrap();
        assert!(last.contains("line 999") && !last.contains('\u{1b}'));
        f.press(KeyCode::Char('l'));
        assert!(!f.app.show_log);
    }
}
