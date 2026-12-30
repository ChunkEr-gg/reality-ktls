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
use super::input::{Filter, Input, plain, step};
use super::log::Log;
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
    pub filter: Filter,
    pub modal: Option<Modal>,
    pub notice: Option<Notice>,
    pub log: Log,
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
    Log,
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

impl Modal {
    fn form(&mut self) -> Option<&mut Form> {
        match self {
            Modal::Import(form) | Modal::Edit(form, _) | Modal::Settings(form) | Modal::Routing(form) => Some(form),
            Modal::Delete(_) | Modal::Update | Modal::Connections(_) | Modal::Log => None,
        }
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
            filter: Filter::default(),
            modal: None,
            notice: None,
            log: Log::default(),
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
        let text = |SavedProfile { label, details, .. }: &SavedProfile| {
            format!("{label} {} {}", details.endpoint, details.security)
        };
        let profiles = self.book.profiles.iter().enumerate();
        profiles
            .filter(|(_, profile)| self.filter.passes(|| text(profile)))
            .map(|(i, _)| i)
            .collect()
    }

    /// The selected profile, if it is shown.
    pub fn selection(&self) -> Option<usize> {
        self.shown().contains(&self.selected).then_some(self.selected)
    }

    fn runs(&self, profile: usize) -> bool {
        self.running.as_ref().is_some_and(|running| running.index == profile)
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
        if self.filter.typing && self.filter.key(key) {
            if self.filter.typing {
                self.select(0);
            }
            return;
        }
        if modified {
            return;
        }
        let code = plain(key.code);
        if let Some(step) = step(code, 8) {
            return self.select(step);
        }
        let connected = self.running.is_some();
        match code {
            KeyCode::Enter | KeyCode::Char(' ') => match self.selection() {
                Some(i) if self.runs(i) => self.later(Work::Disconnect, "Disconnecting."),
                Some(i) => self.later(Work::Connect(i), "Connecting."),
                None => {}
            },
            KeyCode::Esc => self.filter = Filter::default(),
            KeyCode::Char('/') => self.filter.typing = true,
            KeyCode::Char('a') => self.open_import(""),
            KeyCode::Char('e') => self.open_edit(),
            KeyCode::Char('d') | KeyCode::Delete => self.modal = self.selection().map(Modal::Delete),
            KeyCode::Char('s') => self.open_settings(),
            KeyCode::Char('r') => self.open_routing(),
            KeyCode::Char('l') => {
                self.log.follow();
                self.modal = Some(Modal::Log);
            }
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
            Some(Modal::Connections(connections)) => connections.paste(text),
            Some(modal) => {
                if let Some(form) = modal.form() {
                    form.insert(text);
                }
            }
            None if self.filter.typing => {
                self.filter.input.insert(text);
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
            Modal::Log => {
                if self.log.key(key) {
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
            Modal::Delete(_) | Modal::Update | Modal::Connections(_) | Modal::Log => Ok(()),
        };
        if let (Err(error), Some(form)) = (result, modal.form()) {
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
        self.filter = Filter::default();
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
        self.saved(self.runs(i));
        Ok(())
    }

    fn open_settings(&mut self) {
        let Settings {
            http,
            http_listen,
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
            spare_tunnels: number(3),
            max_connections: number(4),
            check_updates: form.switch(5),
            tun: form.switch(6),
            system_proxy: match self.proxy {
                Some(_) => form.switch(7),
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
            network_domains,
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
            switch(
                "Announced domains",
                *network_domains,
                "On: with the whole system, your network answers for all names under the domains it calls its own.",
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
            network_domains: form.switch(2),
            block: rules(form.text(3)),
            direct: rules(form.text(4)),
            proxy: rules(form.text(5)),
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
        if self.runs(i) {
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
            self.log.push_failure(log_line(&error), now);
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
        self.log.push(log_line(text));
    }
}

fn log_line(text: &str) -> String {
    let text = text.replace(char::is_control, " ");
    format!("{} {text}", clock(Duration::ZERO))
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
pub mod tests;
