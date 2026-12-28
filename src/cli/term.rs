//! Line-based prompts with optional ANSI colour. Input and output can be
//! anything, so the wizard and menu can be driven by tests.

use std::any::Any;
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

/// Tests ask for what was written as the type it is.
pub trait Output: Write + Any {}
impl<T: Write + Any> Output for T {}

pub struct Term {
    input: Box<dyn BufRead>,
    out: Box<dyn Output>,
    color: bool,
    output_error: Option<io::Error>,
}

pub fn std_term() -> Term {
    Term::new(io::stdin().lock(), io::stdout(), want_color())
}

fn eof() -> String {
    "input closed".into()
}

impl Term {
    pub fn new(input: impl BufRead + 'static, out: impl Output, color: bool) -> Self {
        Self {
            input: Box::new(input),
            out: Box::new(out),
            color,
            output_error: None,
        }
    }

    pub fn paint(&self, c: Color, s: &str) -> String {
        if self.color {
            format!("\x1b[{}m{s}\x1b[0m", c.code())
        } else {
            s.to_owned()
        }
    }

    // Keep the first error until we reach a prompt or finish a command.
    // A failed status line must not interrupt a save or service reload.
    fn write(&mut self, args: std::fmt::Arguments<'_>) {
        if self.output_error.is_none() {
            self.output_error = self.out.write_fmt(args).err();
        }
    }

    pub fn flush(&mut self) -> Res<()> {
        if self.output_error.is_none() {
            self.output_error = self.out.flush().err();
        }
        match &self.output_error {
            Some(e) => Err(format!("writing output: {e}")),
            None => Ok(()),
        }
    }

    pub fn say(&mut self, s: &str) {
        self.write(format_args!("{s}\n"));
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

    /// Only consume input after the question and its context were written.
    fn read_line(&mut self) -> Res<Option<String>> {
        self.flush()?;
        let mut s = String::new();
        loop {
            match self.input.read_line(&mut s) {
                Ok(0) => return Ok(None),
                Ok(_) => return Ok(Some(s.trim().to_owned())),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(format!("reading input: {e}")),
            }
        }
    }

    /// EOF can close a menu normally. An unreadable answer is an error.
    pub fn prompt(&mut self, q: &str, default: Option<&str>) -> Res<Option<String>> {
        let mark = self.paint(Color::Cyan, "?");
        let d = match default {
            Some(d) if !d.is_empty() => self.paint(Color::Dim, &format!(" [{d}]")),
            _ => String::new(),
        };
        self.write(format_args!("{mark} {q}{d}: "));
        self.read_line()
    }

    /// A free-text answer; empty input takes `default`.
    pub fn ask(&mut self, q: &str, default: Option<&str>) -> Res<String> {
        let s = self.prompt(q, default)?.ok_or_else(eof)?;
        Ok(if s.is_empty() {
            default.unwrap_or("").to_owned()
        } else {
            s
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
            let s = self.prompt(q, Some(d))?.ok_or_else(eof)?;
            match s.to_ascii_lowercase().as_str() {
                "" => return Ok(default),
                "y" | "yes" => return Ok(true),
                "n" | "no" => return Ok(false),
                _ => self.err("answer y or n"),
            }
        }
    }

    /// A numbered choice; returns the index into `options`.
    pub fn choose(&mut self, q: &str, options: &[impl AsRef<str>], default: usize) -> Res<usize> {
        for (i, o) in options.iter().enumerate() {
            let n = self.paint(Color::Green, &format!("{:>3}.", i + 1));
            self.say(&format!("{n} {}", o.as_ref()));
        }
        let d = (default + 1).to_string();
        let n = options.len();
        self.ask_valid(q, Some(&d), |s| match s.parse::<usize>() {
            Ok(k) if (1..=n).contains(&k) => Ok(k - 1),
            _ => Err(format!("enter a number from 1 to {n}")),
        })
    }

    pub fn pause(&mut self) -> Res<()> {
        let s = self.paint(Color::Dim, "Press Enter to continue");
        self.write(format_args!("{s}"));
        self.read_line().map(drop)
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn scripted(input: &str) -> Term {
        Term::new(io::Cursor::new(input.as_bytes().to_vec()), Vec::new(), false)
    }

    pub fn output(t: &Term) -> String {
        let out: &dyn Any = &*t.out;
        String::from_utf8_lossy(out.downcast_ref::<Vec<u8>>().unwrap()).into_owned()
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
    fn failed_output_stops_before_reading_any_answer() {
        struct BrokenOutput {
            on_flush: bool,
        }
        impl Write for BrokenOutput {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                if self.on_flush {
                    Ok(bytes.len())
                } else {
                    Err(io::ErrorKind::BrokenPipe.into())
                }
            }
            fn flush(&mut self) -> io::Result<()> {
                if self.on_flush {
                    Err(io::ErrorKind::BrokenPipe.into())
                } else {
                    Ok(())
                }
            }
        }
        for on_flush in [false, true] {
            let mut t = Term::new(io::Cursor::new(b"yes\n"), BrokenOutput { on_flush }, false);
            t.say("Preview");
            assert!(t.confirm("Proceed?", false).unwrap_err().starts_with("writing output:"));
            assert!(t.ask("Next", None).is_err());
            assert_eq!(t.input.fill_buf().unwrap(), b"yes\n");
        }
    }

    #[test]
    fn a_read_error_is_not_end_of_input() {
        let mut t = Term::new(io::Cursor::new(b"\xff\xfe\n".to_vec()), Vec::new(), false);
        let e = t.ask("Name", None).unwrap_err();
        assert!(e.starts_with("reading input:"), "{e}");
        assert_eq!(scripted("").ask("Name", None).unwrap_err(), "input closed");
    }
}
