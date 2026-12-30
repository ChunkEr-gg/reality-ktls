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
    assert!(!f.app.filter.typing);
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
    assert!(f.app.log.newest().contains("already in use"));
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
    assert!(!saved.settings.http && saved.settings.system_proxy);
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
    for label in ["Local network direct", "Announced domains"] {
        go_to(&mut f, label);
        f.press(KeyCode::Char(' '));
    }
    f.press(KeyCode::Enter);
    assert!(f.app.modal.is_none(), "{}", f.error());
    assert_eq!(f.notice(), "Saved.");

    let list = |rules: &[&str]| rules.iter().map(|rule| rule.to_string()).collect::<Vec<_>>();
    let routing = Routing {
        proxy_by_default: true,
        private_direct: false,
        network_domains: true,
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
    let dial =
        |f: &Fixture, host: &str| probe::dial(f.socks(), host, port, Instant::now() + Duration::from_secs(10)).is_ok();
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
    let log = f.app.log.rows(200, 100);
    assert!(log.iter().any(|row| row.to_string().contains("SOCKS5 session")));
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
    assert!(f.app.log.newest().contains(releases::NEW));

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
fn the_log_has_the_keys_while_it_is_open() {
    let mut f = fixture(&[REALITY, TLS]);
    f.app.say("line\u{1b}[2J");
    assert!(f.app.log.newest().ends_with("line [2J"));
    f.press(KeyCode::Char('L'));
    assert!(matches!(f.app.modal, Some(Modal::Log)));
    f.press(KeyCode::Down);
    assert_eq!(f.app.selection(), Some(0), "the profiles are not what scrolls");
    f.press(KeyCode::Char('l'));
    assert!(f.app.modal.is_none());
    f.press(KeyCode::Char('l'));
    f.press(KeyCode::Esc);
    assert!(f.app.modal.is_none());
}
