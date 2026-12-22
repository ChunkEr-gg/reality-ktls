//! Edits a TOML config as text, so comments and layout survive. Only the
//! edits the menu needs: set or remove a key in a table, and add or remove a
//! `[[users]]` entry. Reading goes through the real parser (`table`).

/// A TOML string literal.
pub fn string(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            c if (c as u32) < 0x20 || c == '\u{7f}' => out.push_str(&format!("\\u{:04X}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// A TOML array of strings on one line.
pub fn strings(items: &[String]) -> String {
    let inner: Vec<String> = items.iter().map(|s| string(s)).collect();
    format!("[{}]", inner.join(", "))
}

pub struct Doc {
    lines: Vec<String>,
    /// The text this was read from, to tell whether the file changed since.
    source: String,
}

#[derive(PartialEq, Debug)]
enum Header<'a> {
    Table(&'a str),
    Array(&'a str),
}

/// `[name]` or `[[name]]`, ignoring a trailing comment.
fn header(line: &str) -> Option<Header<'_>> {
    let t = line.trim();
    let t = match t.find('#') {
        Some(i) if !t[..i].contains('"') => t[..i].trim_end(),
        _ => t,
    };
    if let Some(rest) = t.strip_prefix("[[") {
        return rest.strip_suffix("]]").map(|n| Header::Array(n.trim()));
    }
    t.strip_prefix('[')?.strip_suffix(']').map(|n| Header::Table(n.trim()))
}

/// The bare or dotted key of an uncommented `key = value` line.
fn key_of(line: &str) -> Option<&str> {
    let t = line.trim_start();
    if t.starts_with('#') || t.starts_with('[') {
        return None;
    }
    let (k, _) = t.split_once('=')?;
    let k = k.trim();
    (!k.is_empty()
        && k.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')))
    .then_some(k)
}

impl Doc {
    pub fn new(text: &str) -> Self {
        Self {
            lines: text.lines().map(str::to_owned).collect(),
            source: text.to_owned(),
        }
    }

    pub fn source(&self) -> &str {
        &self.source
    }

    pub fn text(&self) -> String {
        let mut s = self.lines.join("\n");
        s.push('\n');
        s
    }

    /// The whole document through the real parser.
    pub fn table(&self) -> Result<toml::Table, String> {
        toml::from_str(&self.text()).map_err(|e| e.message().to_owned())
    }

    /// `[start, end)` of the lines after `section`'s header (or of the
    /// top-level keys for `None`), and the header's index.
    fn section(&self, section: Option<&str>) -> Option<(Option<usize>, usize, usize)> {
        let first_header = self.lines.iter().position(|l| header(l).is_some());
        let Some(name) = section else {
            return Some((None, 0, first_header.unwrap_or(self.lines.len())));
        };
        let h = self.lines.iter().position(|l| header(l) == Some(Header::Table(name)))?;
        let end = self.lines[h + 1..]
            .iter()
            .position(|l| header(l).is_some())
            .map_or(self.lines.len(), |i| h + 1 + i);
        Some((Some(h), h + 1, end))
    }

    /// The line range a key's value occupies (multi-line arrays included).
    fn extent(&self, start: usize, end: usize) -> usize {
        for j in start + 1..=end {
            if toml::from_str::<toml::Table>(&self.lines[start..j].join("\n")).is_ok() {
                return j;
            }
        }
        start + 1
    }

    fn find_key(&self, start: usize, end: usize, key: &str) -> Option<(usize, usize)> {
        let i = (start..end).find(|&i| key_of(&self.lines[i]) == Some(key))?;
        Some((i, self.extent(i, end)))
    }

    /// Sets `key = value` (value already TOML) in `section`, replacing an
    /// existing entry in place or adding one after the section's last key. A
    /// missing table is created before the first `[[users]]`.
    pub fn set(&mut self, section: Option<&str>, key: &str, value: &str) {
        if let Some(sec) = section {
            let dotted = format!("{sec}.{key}");
            if let Some((_, start, end)) = self.section(None)
                && let Some((i, j)) = self.find_key(start, end, &dotted)
            {
                self.lines.splice(i..j, [format!("{dotted} = {value}")]);
                return;
            }
        }
        let line = format!("{key} = {value}");
        match self.section(section) {
            Some((header, start, end)) => {
                if let Some((i, j)) = self.find_key(start, end, key) {
                    self.lines.splice(i..j, [line]);
                    return;
                }
                let mut at = header.map_or(start, |h| h + 1);
                let mut i = start;
                while i < end {
                    if key_of(&self.lines[i]).is_some() {
                        i = self.extent(i, end);
                        at = i;
                    } else {
                        i += 1;
                    }
                }
                self.lines.insert(at, line);
            }
            None => {
                let name = section.unwrap_or_default();
                let at = self
                    .lines
                    .iter()
                    .position(|l| matches!(header(l), Some(Header::Array(_))))
                    .unwrap_or(self.lines.len());
                let mut block = vec![format!("[{name}]"), line, String::new()];
                if at > 0 && !self.lines[at - 1].trim().is_empty() {
                    block.insert(0, String::new());
                }
                self.lines.splice(at..at, block);
            }
        }
    }

    /// Removes `key` from `section`; false when it was not there.
    pub fn unset(&mut self, section: Option<&str>, key: &str) -> bool {
        if let Some(sec) = section {
            let dotted = format!("{sec}.{key}");
            if let Some((_, start, end)) = self.section(None)
                && let Some((i, j)) = self.find_key(start, end, &dotted)
            {
                self.lines.drain(i..j);
                return true;
            }
        }
        let Some((_, start, end)) = self.section(section) else {
            return false;
        };
        match self.find_key(start, end, key) {
            Some((i, j)) => {
                self.lines.drain(i..j);
                true
            }
            None => false,
        }
    }

    /// Appends a `[[users]]` entry.
    pub fn add_user(&mut self, name: &str, uuid: &str) {
        while self.lines.last().is_some_and(|l| l.trim().is_empty()) {
            self.lines.pop();
        }
        self.lines.extend([
            String::new(),
            "[[users]]".into(),
            format!("name = {}", string(name)),
            format!("uuid = {}", string(uuid)),
        ]);
    }

    /// Removes the `[[users]]` entry named `name`; false when there is none.
    pub fn remove_user(&mut self, name: &str) -> bool {
        let mut i = 0;
        while i < self.lines.len() {
            if header(&self.lines[i]) != Some(Header::Array("users")) {
                i += 1;
                continue;
            }
            let next = self.lines[i + 1..]
                .iter()
                .position(|l| header(l).is_some())
                .map_or(self.lines.len(), |k| i + 1 + k);
            let hit = self.find_key(i + 1, next, "name").is_some_and(|(a, b)| {
                toml::from_str::<toml::Table>(&self.lines[a..b].join("\n"))
                    .ok()
                    .and_then(|t| t.get("name").and_then(|v| v.as_str()).map(|v| v == name))
                    .unwrap_or(false)
            });
            if !hit {
                i = next;
                continue;
            }
            // Comments right above the next header describe that entry.
            let mut end = next;
            if next < self.lines.len() {
                while end > i + 1 && self.lines[end - 1].trim_start().starts_with('#') {
                    end -= 1;
                }
            }
            // Take the blank line before the entry with it.
            let start = if i > 0 && self.lines[i - 1].trim().is_empty() {
                i - 1
            } else {
                i
            };
            self.lines.drain(start..end);
            return true;
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"# top comment
listen = ["[::]:443"]
log_level = "info"   # keep me

[reality]
private_key = "k"
covers = [
  "a.example:443",
  "b.example:443",
]
server_names = ["a.example"]

[[users]]
name = "alice"
uuid = "u1"

# bob is the second user
[[users]]
name = "bob"
uuid = "u2"
"#;

    #[test]
    fn strings_are_escaped() {
        assert_eq!(string(r#"a"b\c"#), r#""a\"b\\c""#);
        assert_eq!(string("x\ny"), r#""x\ny""#);
        let t: toml::Table = toml::from_str(&format!("k = {}", string("é\"\\\u{1}"))).unwrap();
        assert_eq!(t["k"].as_str(), Some("é\"\\\u{1}"));
        assert_eq!(strings(&["a".into(), "b".into()]), r#"["a", "b"]"#);
    }

    #[test]
    fn set_replaces_in_place_and_keeps_comments() {
        let mut d = Doc::new(SAMPLE);
        d.set(None, "log_level", &string("debug"));
        d.set(Some("reality"), "covers", &strings(&["c.example:443".into()]));
        let text = d.text();
        assert!(text.starts_with("# top comment\n"), "{text}");
        assert!(text.contains("log_level = \"debug\"\n"), "{text}");
        assert!(
            !text.contains("b.example"),
            "the multi-line array is replaced whole: {text}"
        );
        assert!(text.contains("# bob is the second user"), "{text}");
        let t = d.table().unwrap();
        assert_eq!(t["reality"]["covers"].as_array().unwrap().len(), 1);
        assert_eq!(t["reality"]["server_names"][0].as_str(), Some("a.example"));
    }

    #[test]
    fn set_adds_keys_and_tables_where_they_belong() {
        let mut d = Doc::new(SAMPLE);
        d.set(None, "public_address", &string("203.0.113.7"));
        d.set(Some("reality"), "max_time_diff_ms", "60000");
        d.set(Some("outbound"), "block", &strings(&["bittorrent".into()]));
        let t = d.table().unwrap();
        assert_eq!(t["public_address"].as_str(), Some("203.0.113.7"));
        assert_eq!(t["reality"]["max_time_diff_ms"].as_integer(), Some(60000));
        assert_eq!(t["outbound"]["block"][0].as_str(), Some("bittorrent"));
        assert_eq!(t["users"].as_array().unwrap().len(), 2, "users are untouched");
        let text = d.text();
        assert!(
            text.find("[outbound]").unwrap() < text.find("[[users]]").unwrap(),
            "{text}"
        );
        // A key goes after the last key, not after the trailing blank line.
        assert!(
            text.contains("server_names = [\"a.example\"]\nmax_time_diff_ms = 60000\n"),
            "{text}"
        );
    }

    #[test]
    fn unset_removes_a_key() {
        let mut d = Doc::new(SAMPLE);
        assert!(d.unset(Some("reality"), "covers"));
        assert!(!d.unset(Some("reality"), "covers"));
        assert!(!d.unset(Some("nope"), "covers"));
        assert!(d.table().unwrap()["reality"].get("covers").is_none());
    }

    #[test]
    fn users_are_added_and_removed() {
        let mut d = Doc::new(SAMPLE);
        d.add_user("carol", "u3");
        assert!(d.remove_user("alice"));
        assert!(!d.remove_user("alice"));
        let t = d.table().unwrap();
        let names: Vec<&str> = t["users"]
            .as_array()
            .unwrap()
            .iter()
            .map(|u| u["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["bob", "carol"]);
        let text = d.text();
        assert!(
            text.contains("# bob is the second user\n[[users]]\nname = \"bob\""),
            "{text}"
        );
        assert!(d.remove_user("carol") && d.remove_user("bob"));
        assert!(d.table().unwrap().get("users").is_none());
    }
}
