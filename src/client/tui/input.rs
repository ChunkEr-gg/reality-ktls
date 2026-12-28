//! A line of text being edited.

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::text::Span;

#[derive(Clone, Default)]
pub struct Input {
    text: String,
    /// In bytes.
    cursor: usize,
    /// Keeps line ends, which show as a mark.
    lines: bool,
}

impl Input {
    pub fn new(text: &str) -> Self {
        let mut input = Self::default();
        input.insert(text);
        input
    }

    pub fn many_lines() -> Self {
        Input {
            lines: true,
            ..Self::default()
        }
    }

    pub fn text(&self) -> &str {
        &self.text
    }

    /// Types or pastes at the cursor.
    pub fn insert(&mut self, text: &str) {
        let text: String = text
            .replace("\r\n", "\n")
            .chars()
            .map(|c| match c {
                '\r' | '\n' if self.lines => '\n',
                '\r' | '\n' | '\t' => ' ',
                c => c,
            })
            .filter(|&c| c == '\n' || !c.is_control())
            .collect();
        self.text.insert_str(self.cursor, &text);
        self.cursor += text.len();
    }

    /// Whether the key was for editing.
    pub fn key(&mut self, key: KeyEvent) -> bool {
        let before = &self.text[..self.cursor];
        let previous = before.char_indices().next_back().map_or(0, |(i, _)| i);
        let next = self.cursor + self.text[self.cursor..].chars().next().map_or(0, char::len_utf8);
        match (key.modifiers - KeyModifiers::SHIFT, key.code) {
            (KeyModifiers::NONE, KeyCode::Char(c)) => self.insert(c.encode_utf8(&mut [0; 4])),
            (_, KeyCode::Left) => self.cursor = previous,
            (_, KeyCode::Right) => self.cursor = next,
            (_, KeyCode::Home) | (KeyModifiers::CONTROL, KeyCode::Char('a')) => self.cursor = 0,
            (_, KeyCode::End) | (KeyModifiers::CONTROL, KeyCode::Char('e')) => self.cursor = self.text.len(),
            (_, KeyCode::Backspace) => self.remove(previous),
            (_, KeyCode::Delete) => {
                let start = self.cursor;
                self.cursor = next;
                self.remove(start);
            }
            (KeyModifiers::CONTROL, KeyCode::Char('u')) => self.remove(0),
            (KeyModifiers::CONTROL, KeyCode::Char('k')) => self.text.truncate(self.cursor),
            (KeyModifiers::CONTROL, KeyCode::Char('w')) => {
                let word = before.trim_end();
                self.remove(word.rfind(char::is_whitespace).map_or(0, |i| i + 1));
            }
            _ => return false,
        }
        true
    }

    /// Removes what is between `start` and the cursor.
    fn remove(&mut self, start: usize) {
        self.text.drain(start..self.cursor);
        self.cursor = start;
    }

    /// The part around the cursor that fits, and the cursor's column in it.
    pub fn view(&self, width: usize) -> (String, usize) {
        let shown = |c: char| if c == '\n' { '⏎' } else { c };
        let cells = |c: char| Span::raw(shown(c).encode_utf8(&mut [0; 4]) as &str).width();
        let (before, after) = self.text.split_at(self.cursor);
        let mut text = Vec::new();
        let mut column = 0;
        for c in before.chars().rev() {
            // One cell stays free for the cursor.
            if column + cells(c) >= width {
                break;
            }
            column += cells(c);
            text.push(shown(c));
        }
        text.reverse();
        let mut used = column;
        for c in after.chars() {
            used += cells(c);
            if used > width {
                break;
            }
            text.push(shown(c));
        }
        (text.into_iter().collect(), column)
    }
}

/// Words that pick from a list.
#[derive(Default)]
pub struct Filter {
    pub input: Input,
    /// Whether keys go to it.
    pub typing: bool,
}

impl Filter {
    pub fn is_set(&self) -> bool {
        !self.input.text().is_empty()
    }

    /// Whether all words are somewhere in `text`.
    pub fn passes(&self, text: impl FnOnce() -> String) -> bool {
        if !self.is_set() {
            return true;
        }
        let (words, text) = (self.input.text().to_lowercase(), text().to_lowercase());
        words.split_whitespace().all(|word| text.contains(word))
    }

    /// Takes a key while typing. Returns whether it was not one for the list.
    pub fn key(&mut self, key: KeyEvent) -> bool {
        match key.code {
            KeyCode::Enter => self.typing = false,
            KeyCode::Esc | KeyCode::Up | KeyCode::Down | KeyCode::PageUp | KeyCode::PageDown => return false,
            _ => {
                self.input.key(key);
            }
        }
        true
    }
}

/// A key without regard to capital letters.
pub fn plain(code: KeyCode) -> KeyCode {
    match code {
        KeyCode::Char(c) => KeyCode::Char(c.to_ascii_lowercase()),
        code => code,
    }
}

/// How far a key goes in a list that shows a `page` at a time.
pub fn step(code: KeyCode, page: isize) -> Option<isize> {
    match code {
        KeyCode::Up | KeyCode::Char('k') => Some(-1),
        KeyCode::Down | KeyCode::Char('j') => Some(1),
        KeyCode::PageUp => Some(-page),
        KeyCode::PageDown => Some(page),
        KeyCode::Home => Some(isize::MIN),
        KeyCode::End => Some(isize::MAX),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn press(input: &mut Input, code: KeyCode) {
        assert!(input.key(KeyEvent::from(code)));
    }

    fn ctrl(input: &mut Input, c: char) {
        assert!(input.key(KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL)));
    }

    #[test]
    fn keys_edit_at_the_cursor() {
        let mut input = Input::new("hé llo");
        press(&mut input, KeyCode::Char('!'));
        press(&mut input, KeyCode::Home);
        press(&mut input, KeyCode::Right);
        press(&mut input, KeyCode::Delete);
        assert_eq!(input.text(), "h llo!");
        press(&mut input, KeyCode::Char('é'));
        press(&mut input, KeyCode::Backspace);
        press(&mut input, KeyCode::Left);
        press(&mut input, KeyCode::Left);
        press(&mut input, KeyCode::Backspace);
        assert_eq!(input.text(), "h llo!");
        press(&mut input, KeyCode::End);
        press(&mut input, KeyCode::Right);
        ctrl(&mut input, 'w');
        assert_eq!(input.text(), "h ");
        input.insert("two words");
        ctrl(&mut input, 'a');
        press(&mut input, KeyCode::Right);
        ctrl(&mut input, 'k');
        assert_eq!(input.text(), "h");
        ctrl(&mut input, 'e');
        ctrl(&mut input, 'u');
        assert_eq!(input.text(), "");
        assert!(!input.key(KeyEvent::from(KeyCode::Enter)));
        assert!(!input.key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL)));
        assert!(!input.key(KeyEvent::new(KeyCode::Char('x'), KeyModifiers::ALT)));
    }

    #[test]
    fn pasted_line_ends_are_kept_only_where_they_mean_something() {
        let mut one = Input::default();
        one.insert("a\r\nb\tc\u{1b}\rd\n");
        assert_eq!(one.text(), "a b c d ");
        let mut many = Input::many_lines();
        many.insert("a\r\nb\rc\u{7}\n");
        assert_eq!(many.text(), "a\nb\nc\n");
        assert_eq!(many.view(20), ("a⏎b⏎c⏎".into(), 6));
    }

    #[test]
    fn the_view_follows_the_cursor() {
        let mut input = Input::new("abcdefgh");
        assert_eq!(input.view(20), ("abcdefgh".into(), 8));
        // The cursor needs a cell of its own behind the text.
        assert_eq!(input.view(5), ("efgh".into(), 4));
        press(&mut input, KeyCode::Home);
        assert_eq!(input.view(5), ("abcde".into(), 0));
        let mut wide = Input::new("世界abc");
        assert_eq!(wide.view(5), ("abc".into(), 3));
        press(&mut wide, KeyCode::Home);
        assert_eq!(wide.view(5), ("世界a".into(), 0));
        assert_eq!(wide.view(4), ("世界".into(), 0));
        assert_eq!(wide.view(0), (String::new(), 0));
    }
}
