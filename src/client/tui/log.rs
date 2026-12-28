//! What happened, and which part of it is on the screen.

use std::cell::Cell;
use std::collections::VecDeque;
use std::fmt::Write as _;
use std::time::{Duration, Instant};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::style::Stylize;
use ratatui::text::{Line, Span};

use super::input::{plain, step};

/// How many lines are kept.
const MAX: usize = 500;
/// The columns that the time of day takes.
const CLOCK: usize = "00:00:00 ".len();
/// How long a failure that comes again counts as the same one.
const AGAIN: Duration = Duration::from_secs(60);

struct Entry {
    /// Begins with the time of day.
    line: String,
    failed: Option<Failed>,
}

/// Without a network every app fails, and tries again at once.
struct Failed {
    first: Instant,
    times: usize,
    /// The length of the line without the count.
    len: usize,
}

/// Its lines are known by numbers that stay the same when old ones go.
#[derive(Default)]
pub struct Log {
    lines: VecDeque<Entry>,
    /// How many are gone, which is also the number of the oldest one here.
    gone: usize,
    /// The last line on the screen. Without it that is the newest.
    last: Option<usize>,
    /// The last line on the screen at the top of the log, and how far a page
    /// goes. Only who draws it knows that.
    top: Cell<usize>,
    page: Cell<isize>,
}

impl Log {
    /// Takes a line that begins with the time of day.
    pub fn push(&mut self, line: String) {
        self.add(Entry { line, failed: None });
    }

    /// Takes the line of a failure, or counts it where the same one is already,
    /// so that many do not push out all else. Other lines stay between those
    /// before and after them.
    pub fn push_failure(&mut self, line: String, now: Instant) {
        for entry in self.lines.iter_mut().rev() {
            let Some(failed) = entry.failed.as_mut().filter(|failed| now - failed.first < AGAIN) else {
                break;
            };
            if entry.line[CLOCK..failed.len] == line[CLOCK..] {
                failed.times += 1;
                entry.line.truncate(failed.len);
                let _ = write!(entry.line, " ({} times)", failed.times);
                return;
            }
        }
        let failed = Some(Failed {
            first: now,
            times: 1,
            len: line.len(),
        });
        self.add(Entry { line, failed });
    }

    fn add(&mut self, entry: Entry) {
        self.lines.push_back(entry);
        if self.lines.len() > MAX {
            self.lines.pop_front();
            self.gone += 1;
        }
    }

    #[cfg(test)]
    pub fn newest(&self) -> &str {
        self.lines.back().map_or("", |entry| &entry.line)
    }

    /// Shows the newest line, and those to come.
    pub fn follow(&mut self) {
        self.last = None;
    }

    fn end(&self) -> usize {
        self.gone + self.lines.len().saturating_sub(1)
    }

    fn last(&self) -> usize {
        self.last.unwrap_or(usize::MAX).clamp(self.top.get(), self.end())
    }

    /// How many lines are below those on the screen.
    pub fn newer(&self) -> usize {
        self.end() - self.last()
    }

    /// Returns whether it stays open.
    pub fn key(&mut self, key: KeyEvent) -> bool {
        if key.modifiers.intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) {
            return true;
        }
        let code = plain(key.code);
        if let Some(step) = step(code, self.page.get()) {
            let to = self.last().saturating_add_signed(step).max(self.top.get());
            self.last = Some(to).filter(|&to| to < self.end());
        }
        !matches!(code, KeyCode::Esc | KeyCode::Char('l'))
    }

    /// What a screen of this size shows.
    pub fn rows(&self, width: usize, height: usize) -> Vec<Line<'_>> {
        let mut first_page = Vec::new();
        let mut top = self.gone;
        for (number, entry) in (self.gone..).zip(&self.lines) {
            top = number;
            first_page.extend(wrap(&entry.line, width));
            if first_page.len() >= height {
                break;
            }
        }
        self.top.set(top);
        self.page.set(height.saturating_sub(1).max(1) as isize);
        if self.last() == top {
            first_page.truncate(height);
            return first_page;
        }
        let mut rows = VecDeque::new();
        for entry in self.lines.range(..=self.last() - self.gone).rev() {
            for row in wrap(&entry.line, width).into_iter().rev() {
                if rows.len() == height {
                    return rows.into();
                }
                rows.push_front(row);
            }
        }
        rows.into()
    }
}

/// Breaks a line where it has a blank, if it can, next to the time.
fn wrap(line: &str, width: usize) -> Vec<Line<'_>> {
    let (mut clock, mut rest) = line.split_at(CLOCK);
    let mut rows = Vec::new();
    loop {
        let (mut used, mut end, mut blank) = (CLOCK, rest.len(), None);
        for (i, c) in rest.char_indices() {
            used += Span::raw(c.encode_utf8(&mut [0; 4]) as &str).width();
            if used > width && i > 0 {
                end = blank.unwrap_or(i);
                break;
            }
            if c == ' ' {
                blank = Some(i);
            }
        }
        let (row, more) = rest.split_at(end);
        rows.push(Line::from(vec![clock.dark_gray(), Span::raw(row)]));
        (clock, rest) = ("         ", more.trim_start());
        if rest.is_empty() {
            return rows;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn log(lines: std::ops::Range<usize>) -> Log {
        let mut log = Log::default();
        add(&mut log, lines);
        log
    }

    fn add(log: &mut Log, lines: std::ops::Range<usize>) {
        for i in lines {
            log.push(format!("20:48:33 line {i}"));
        }
    }

    /// What is on a screen of this size.
    fn shown(log: &Log, width: usize, height: usize) -> Vec<String> {
        log.rows(width, height).iter().map(Line::to_string).collect()
    }

    /// The first and the last line on a small screen.
    fn ends(log: &Log) -> (usize, usize) {
        let shown = shown(log, 40, 5);
        assert_eq!(shown.len(), 5, "{shown:?}");
        let number = |line: &String| line.rsplit(' ').next().unwrap().parse().unwrap();
        (number(&shown[0]), number(&shown[4]))
    }

    #[track_caller]
    fn press(log: &mut Log, code: KeyCode) {
        assert!(log.key(KeyEvent::from(code)));
    }

    #[test]
    fn it_scrolls_and_follows_the_newest_again_at_the_end() {
        let mut log = log(0..20);
        assert_eq!(ends(&log), (15, 19));
        press(&mut log, KeyCode::Up);
        assert_eq!((ends(&log), log.newer()), ((14, 18), 1));
        press(&mut log, KeyCode::PageUp);
        assert_eq!(ends(&log), (10, 14), "one line of the last page stays");
        press(&mut log, KeyCode::PageDown);
        press(&mut log, KeyCode::Down);
        assert_eq!((ends(&log), log.newer()), ((15, 19), 0));
        add(&mut log, 20..21);
        assert_eq!(ends(&log), (16, 20));
        press(&mut log, KeyCode::Char('k'));
        press(&mut log, KeyCode::End);
        add(&mut log, 21..22);
        assert_eq!(ends(&log), (17, 21));
    }

    #[test]
    fn new_lines_do_not_move_what_is_being_read() {
        let mut log = log(0..20);
        ends(&log);
        press(&mut log, KeyCode::Up);
        add(&mut log, 20..30);
        assert_eq!((ends(&log), log.newer()), ((14, 18), 11));
        // Not even those that take the place of old ones.
        add(&mut log, 30..MAX + 10);
        assert_eq!(ends(&log), (14, 18));
        // Until it is gone itself.
        add(&mut log, MAX + 10..MAX + 100);
        assert_eq!(ends(&log), (100, 104));
        log.follow();
        assert_eq!(ends(&log).1, MAX + 99);
    }

    #[test]
    fn it_turns_around_at_once_at_the_top() {
        let mut log = log(0..20);
        ends(&log);
        press(&mut log, KeyCode::Home);
        for _ in 0..3 {
            press(&mut log, KeyCode::Up);
            assert_eq!(ends(&log), (0, 4));
        }
        press(&mut log, KeyCode::Down);
        assert_eq!(ends(&log), (1, 5));
    }

    #[test]
    fn few_lines_stay_where_they_are() {
        let mut log = Log::default();
        assert!(shown(&log, 40, 5).is_empty());
        press(&mut log, KeyCode::Up);
        add(&mut log, 0..3);
        for code in [KeyCode::Up, KeyCode::PageUp, KeyCode::Home, KeyCode::Down] {
            assert_eq!(shown(&log, 40, 5).len(), 3);
            press(&mut log, code);
            assert_eq!(log.newer(), 0);
        }
    }

    #[test]
    fn a_failure_that_comes_again_is_counted_in_its_line() {
        let mut log = Log::default();
        let start = Instant::now();
        let fail = |log: &mut Log, seconds: u64, what: &str| {
            let line = format!("20:48:{seconds:02} {what}");
            log.push_failure(line, start + Duration::from_secs(seconds));
        };
        log.push("20:48:00 Connected".into());
        for second in 1..=3 {
            fail(&mut log, second, "no network");
            fail(&mut log, second, "no answer from a.test:80");
        }
        fail(&mut log, 4, "no answer from a.test:8");
        let mut all = vec![
            "20:48:00 Connected",
            "20:48:01 no network (3 times)",
            "20:48:01 no answer from a.test:80 (3 times)",
            "20:48:04 no answer from a.test:8",
        ];
        assert_eq!(shown(&log, 60, 9), all);
        // What happened in between stays in between.
        log.push("20:48:05 Disconnected".into());
        fail(&mut log, 6, "no network");
        // A minute after its first time it has a new line, with the time.
        fail(&mut log, 65, "no network");
        fail(&mut log, 66, "no network");
        all.extend([
            "20:48:05 Disconnected",
            "20:48:06 no network (2 times)",
            "20:48:66 no network",
        ]);
        assert_eq!(shown(&log, 60, 9), all);
    }

    #[test]
    fn long_lines_are_there_to_the_end() {
        let mut log = Log::default();
        log.push("20:48:33 The system does not send its traffic".into());
        log.push(format!("20:48:34 {}", "x".repeat(25)));
        log.push("20:48:35 名字名字名字".into());
        let all = [
            "20:48:33 The system",
            "         does not send",
            "         its traffic",
            "20:48:34 xxxxxxxxxxxxxxx",
            "         xxxxxxxxxx",
            "20:48:35 名字名字名字",
        ];
        assert_eq!(shown(&log, 24, 9), all);
        assert_eq!(shown(&log, 24, 4), all[2..]);
        // The top is the first row of the first line.
        press(&mut log, KeyCode::Home);
        assert_eq!(shown(&log, 24, 4), all[..4]);
        press(&mut log, KeyCode::End);
        assert_eq!(shown(&log, 16, 2), ["20:48:35 名字名", "         字名字"]);
    }
}
