//! Line-based prompts with optional ANSI colour. Generic over the input and
//! output so the wizard and menu can be driven by tests.

use std::io::{self, BufRead, Write};

#[derive(Clone, Copy)]
pub enum Color {
    Red,
    Green,
    Yellow,
    Cyan,
    Dim,
    Bold,
}

impl Color {
    fn code(self) -> &'static str {
        match self {
            Color::Red => "31",
            Color::Green => "32",
            Color::Yellow => "33",
            Color::Cyan => "36",
            Color::Dim => "2",
            Color::Bold => "1",
        }
    }
}

/// Colour when stdout is a terminal, `NO_COLOR` is unset and `TERM` is not
/// `dumb`.
pub fn want_color() -> bool {
    // SAFETY: isatty only inspects the descriptor.
    let tty = unsafe { libc::isatty(1) } == 1;
    tty && std::env::var_os("NO_COLOR").is_none() && std::env::var("TERM").map_or(true, |t| t != "dumb")
}

/// Whether stdin is a terminal (someone can answer prompts).
pub fn stdin_is_tty() -> bool {
    // SAFETY: isatty only inspects the descriptor.
    unsafe { libc::isatty(0) == 1 }
}

pub type Res<T> = Result<T, String>;

pub struct Term<R, W> {
    input: R,
    pub out: W,
    color: bool,
}

pub type StdTerm = Term<io::StdinLock<'static>, io::Stdout>;

pub fn std_term() -> StdTerm {
    Term::new(io::stdin().lock(), io::stdout(), want_color())
}

fn eof() -> String {
    "input closed".into()
}

impl<R: BufRead, W: Write> Term<R, W> {
    pub fn new(input: R, out: W, color: bool) -> Self {
        Self { input, out, color }
    }

    pub fn paint(&self, c: Color, s: &str) -> String {
        if self.color {
            format!("\x1b[{}m{s}\x1b[0m", c.code())
        } else {
            s.to_owned()
        }
    }

    pub fn say(&mut self, s: &str) {
        let _ = writeln!(self.out, "{s}");
    }

    pub fn blank(&mut self) {
        self.say("");
    }

    pub fn ok(&mut self, s: &str) {
        let tag = self.paint(Color::Green, "✓");
        self.say(&format!("{tag} {s}"));
    }

    pub fn warn(&mut self, s: &str) {
        let tag = self.paint(Color::Yellow, "!");
        self.say(&format!("{tag} {s}"));
    }

    pub fn err(&mut self, s: &str) {
        let tag = self.paint(Color::Red, "✗");
        self.say(&format!("{tag} {s}"));
    }

    pub fn note(&mut self, s: &str) {
        let s = self.paint(Color::Dim, s);
        self.say(&format!("  {s}"));
    }

    /// A section title: `── Title ─────`.
    pub fn heading(&mut self, s: &str) {
        let rule = "─".repeat(46usize.saturating_sub(s.chars().count() + 4));
        let line = self.paint(Color::Cyan, &format!("── {s} {rule}"));
        self.blank();
        self.say(&line);
    }

    /// A boxed banner.
    pub fn banner(&mut self, lines: &[&str]) {
        let width = lines.iter().map(|l| l.chars().count()).max().unwrap_or(0) + 4;
        let top = self.paint(Color::Cyan, &format!("╔{}╗", "═".repeat(width)));
        let bottom = self.paint(Color::Cyan, &format!("╚{}╝", "═".repeat(width)));
        let side = self.paint(Color::Cyan, "║");
        self.say(&top);
        for l in lines {
            let pad = width - 2 - l.chars().count();
            let text = self.paint(Color::Bold, l);
            self.say(&format!("{side}  {text}{}{side}", " ".repeat(pad)));
        }
        self.say(&bottom);
    }

    /// One line of input without its newline. End of input and a read error
    /// (not UTF-8, the terminal gone) are reported apart, so a bad byte is not
    /// mistaken for the user closing the session.
    fn read_line(&mut self) -> Res<String> {
        let _ = self.out.flush();
        let mut s = String::new();
        loop {
            match self.input.read_line(&mut s) {
                Ok(0) => return Err(eof()),
                Ok(_) => return Ok(s.trim_end_matches(['\n', '\r']).to_owned()),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(format!("reading input: {e}")),
            }
        }
    }

    fn prompt(&mut self, q: &str, default: Option<&str>) {
        let mark = self.paint(Color::Cyan, "?");
        let d = match default {
            Some(d) if !d.is_empty() => self.paint(Color::Dim, &format!(" [{d}]")),
            _ => String::new(),
        };
        let _ = write!(self.out, "{mark} {q}{d}: ");
    }

    /// A free-text answer; empty input takes `default`.
    pub fn ask(&mut self, q: &str, default: Option<&str>) -> Res<String> {
        self.prompt(q, default);
        let s = self.read_line()?;
        let s = s.trim();
        Ok(if s.is_empty() {
            default.unwrap_or("").to_owned()
        } else {
            s.to_owned()
        })
    }

    /// Asks until `check` accepts the answer.
    pub fn ask_valid<T>(
        &mut self,
        q: &str,
        default: Option<&str>,
        check: impl Fn(&str) -> Result<T, String>,
    ) -> Res<T> {
        loop {
            let s = self.ask(q, default)?;
            match check(&s) {
                Ok(v) => return Ok(v),
                Err(e) => self.err(&e),
            }
        }
    }

    pub fn confirm(&mut self, q: &str, default: bool) -> Res<bool> {
        let d = if default { "Y/n" } else { "y/N" };
        loop {
            self.prompt(q, Some(d));
            let s = self.read_line()?;
            match s.trim().to_ascii_lowercase().as_str() {
                "" => return Ok(default),
                "y" | "yes" => return Ok(true),
                "n" | "no" => return Ok(false),
                _ => self.err("answer y or n"),
            }
        }
    }

    /// A numbered choice; returns the index into `options`.
    pub fn choose(&mut self, q: &str, options: &[&str], default: usize) -> Res<usize> {
        for (i, o) in options.iter().enumerate() {
            let n = self.paint(Color::Green, &format!("{:>3}.", i + 1));
            self.say(&format!("{n} {o}"));
        }
        let d = (default + 1).to_string();
        let n = options.len();
        self.ask_valid(q, Some(&d), |s| match s.parse::<usize>() {
            Ok(k) if (1..=n).contains(&k) => Ok(k - 1),
            _ => Err(format!("enter a number from 1 to {n}")),
        })
    }

    pub fn pause(&mut self) {
        let s = self.paint(Color::Dim, "Press Enter to continue");
        let _ = write!(self.out, "{s}");
        let _ = self.read_line();
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn scripted(input: &str) -> Term<io::Cursor<Vec<u8>>, Vec<u8>> {
        Term::new(io::Cursor::new(input.as_bytes().to_vec()), Vec::new(), false)
    }

    pub fn output(t: &Term<io::Cursor<Vec<u8>>, Vec<u8>>) -> String {
        String::from_utf8_lossy(&t.out).into_owned()
    }

    #[test]
    fn prompts_take_defaults_and_retry_bad_answers() {
        let mut t = scripted("\nmaybe\ny\n0\n9\n2\n\n");
        assert_eq!(t.ask("Name", Some("alice")).unwrap(), "alice");
        assert!(t.confirm("Sure", false).unwrap());
        assert_eq!(t.choose("Pick", &["a", "b"], 0).unwrap(), 1);
        assert_eq!(t.choose("Pick", &["a", "b"], 0).unwrap(), 0);
        assert!(t.ask("More", None).is_err(), "end of input is an error");
        let out = output(&t);
        assert!(out.contains("answer y or n"), "{out}");
        assert!(out.contains("enter a number from 1 to 2"), "{out}");
    }

    #[test]
    fn a_read_error_is_not_end_of_input() {
        let mut t = Term::new(io::Cursor::new(b"\xff\xfe\n".to_vec()), Vec::new(), false);
        let e = t.ask("Name", None).unwrap_err();
        assert!(e.starts_with("reading input:"), "{e}");
        assert_eq!(scripted("").ask("Name", None).unwrap_err(), "input closed");
    }
}
