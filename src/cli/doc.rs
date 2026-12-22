//! Small, format-preserving changes to an already validated TOML document.
use toml_edit::{Array, ArrayOfTables, DocumentMut, Item, Table, TableLike, Value};

use super::term::Res;

pub struct Doc {
    source: String,
    document: DocumentMut,
}

impl Doc {
    pub fn new(source: &str) -> Res<Self> {
        // Never include raw TOML (possibly a private key) in a diagnostic.
        let document = source
            .parse()
            .map_err(|_| "cannot edit this TOML document automatically")?;
        Ok(Self {
            source: source.into(),
            document,
        })
    }

    pub fn source(&self) -> &str {
        &self.source
    }

    pub fn text(&self) -> String {
        self.document.to_string()
    }

    fn section(&mut self, section: Option<&str>) -> Option<&mut dyn TableLike> {
        match section {
            None => Some(self.document.as_table_mut()),
            Some(name) => self.document.get_mut(name)?.as_table_like_mut(),
        }
    }

    pub fn set(&mut self, section: Option<&str>, key: &str, value: impl Into<Value>) -> Res<()> {
        if let Some(name) = section
            && !self.document.contains_key(name)
        {
            let mut table = Table::new();
            // Keep settings before the first [[users]] header.
            if let Some(position) = self
                .document
                .get("users")
                .and_then(Item::as_array_of_tables)
                .and_then(|users| users.get(0))
                .and_then(Table::position)
            {
                table.set_position(position.checked_sub(1));
            }
            self.document.insert(name, Item::Table(table));
        }
        let table = self.section(section).ok_or("expected a TOML table")?;
        let mut value = value.into();
        if let Some(old) = table.get_mut(key).and_then(Item::as_value_mut) {
            *value.decor_mut() = old.decor().clone();
            *old = value;
        } else {
            table.insert(key, Item::Value(value));
        }
        Ok(())
    }

    pub fn unset(&mut self, section: Option<&str>, key: &str) -> bool {
        self.section(section).and_then(|table| table.remove(key)).is_some()
    }

    pub fn set_bittorrent_block(&mut self, block: bool) -> Res<()> {
        let section = Some("outbound");
        let Some(item) = self.section(section).and_then(|t| t.get_mut("block")) else {
            return if block {
                self.set(section, "block", Array::from_iter(["bittorrent"]))
            } else {
                Ok(())
            };
        };
        let items = item.as_array_mut().ok_or("expected outbound.block to be an array")?;
        let matches = |value: &Value| {
            value
                .as_str()
                .is_some_and(|s| s.trim().eq_ignore_ascii_case("bittorrent"))
        };
        if block {
            if !items.iter().any(matches) {
                items.push("bittorrent");
            }
        } else {
            remove_array_entries(items, matches);
        }
        Ok(())
    }

    pub fn add_user(&mut self, name: &str, uuid: &str) -> Res<()> {
        let mut user = Table::new();
        user["name"] = toml_edit::value(name);
        user["uuid"] = toml_edit::value(uuid);
        match self
            .document
            .entry("users")
            .or_insert(Item::ArrayOfTables(ArrayOfTables::new()))
        {
            Item::ArrayOfTables(users) => users.push(user),
            Item::Value(Value::Array(users)) => users.push(user.into_inline_table()),
            _ => return Err("expected users to be an array of tables".into()),
        }
        Ok(())
    }

    pub fn remove_user(&mut self, name: &str) -> bool {
        let empty = match self.document.get_mut("users") {
            Some(Item::ArrayOfTables(users)) => {
                let index = users
                    .iter()
                    .position(|u| u.get("name").and_then(Item::as_str) == Some(name));
                let Some(index) = index else { return false };
                users.remove(index);
                users.is_empty()
            }
            Some(Item::Value(Value::Array(users))) => {
                if !remove_array_entries(users, |u| {
                    u.as_inline_table().and_then(|u| u.get("name")).and_then(Value::as_str) == Some(name)
                }) {
                    return false;
                }
                users.is_empty()
            }
            _ => return false,
        };
        if empty {
            self.document.remove("users");
        }
        true
    }

    #[cfg(test)]
    fn table(&self) -> Result<toml::Table, toml::de::Error> {
        toml::from_str(&self.text())
    }
}

/// After a comma, comments belong to the next value's prefix. Before the
/// closing bracket they can also be a suffix. Move them to the next retained
/// value or the end of the array before compacting it in one pass.
fn remove_array_entries(array: &mut Array, remove: impl Fn(&Value) -> bool) -> bool {
    let mut comments = String::new();
    let mut changed = false;
    for value in array.iter_mut() {
        if remove(value) {
            changed = true;
            let decor = value.decor();
            for raw in [decor.prefix(), decor.suffix()].into_iter().flatten() {
                if let Some(s) = raw.as_str().filter(|s| s.contains('#')) {
                    comments.push_str(s);
                }
            }
        } else if !comments.is_empty() {
            comments.push_str(value.decor().prefix().and_then(|s| s.as_str()).unwrap_or_default());
            value.decor_mut().set_prefix(std::mem::take(&mut comments));
        }
    }
    if !changed {
        return false;
    }
    if !comments.is_empty() {
        comments.push_str(array.trailing().as_str().unwrap_or_default());
        array.set_trailing(comments);
    }
    array.retain(|value| !remove(value));
    if array.is_empty() {
        array.set_trailing_comma(false);
    }
    true
}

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
        let mut d = Doc::new(SAMPLE).unwrap();
        d.set(None, "log_level", "debug").unwrap();
        d.set(Some("reality"), "covers", Array::from_iter(["c.example:443"]))
            .unwrap();
        let text = d.text();
        assert!(text.starts_with("# top comment\n"), "{text}");
        assert!(text.contains("log_level = \"debug\"   # keep me\n"), "{text}");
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
        let mut d = Doc::new(SAMPLE).unwrap();
        d.set(None, "public_address", "203.0.113.7").unwrap();
        d.set(Some("reality"), "max_time_diff_ms", 60000i64).unwrap();
        d.set(Some("outbound"), "block", Array::from_iter(["bittorrent"]))
            .unwrap();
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
        let mut d = Doc::new(SAMPLE).unwrap();
        assert!(d.unset(Some("reality"), "covers"));
        assert!(!d.unset(Some("reality"), "covers"));
        assert!(!d.unset(Some("nope"), "covers"));
        assert!(d.table().unwrap()["reality"].get("covers").is_none());
    }

    #[test]
    fn setting_a_block_rule_twice_preserves_the_original_spelling() {
        for before in [
            "outbound = { block = [' BitTorrent '] }\n",
            "outbound.block = ['bittorrent'] # keep\n",
            "[outbound]\nblock = ['site.test', 'BITTORRENT']\n",
        ] {
            let mut doc = Doc::new(before).unwrap();
            doc.set_bittorrent_block(true).unwrap();
            assert_eq!(doc.text(), before);
        }
        for before in ["", "[outbound]\n", "[outbound]\nblock = [] # keep\n"] {
            let mut doc = Doc::new(before).unwrap();
            doc.set_bittorrent_block(false).unwrap();
            assert_eq!(doc.text(), before);
        }
    }

    #[test]
    fn removing_the_last_block_rule_keeps_comments_and_round_trips() {
        let mut doc = Doc::new("[outbound]\n# bypasses\nblock = [\n # comment\n 'BitTorrent',\n] # rules\n").unwrap();
        doc.set_bittorrent_block(false).unwrap();
        assert_eq!(doc.table().unwrap()["outbound"]["block"].as_array().unwrap().len(), 0);
        let text = doc.text();
        for comment in ["# bypasses", "# comment", "# rules"] {
            assert!(text.contains(comment), "{text}");
        }
        doc.set_bittorrent_block(true).unwrap();
        assert_eq!(
            doc.table().unwrap()["outbound"]["block"][0].as_str(),
            Some("bittorrent")
        );
    }

    #[test]
    fn removing_a_rule_retains_a_comment_before_the_closing_bracket() {
        let mut doc = Doc::new("outbound.block = ['bittorrent' # notes\n]\n").unwrap();
        doc.set_bittorrent_block(false).unwrap();
        assert!(doc.text().contains("# notes"));
        doc.table().unwrap();
    }

    #[test]
    fn editing_block_rules_refuses_to_replace_a_non_array() {
        let source = "outbound.block = 'example.com'\n";
        let mut doc = Doc::new(source).unwrap();
        assert!(doc.set_bittorrent_block(true).is_err());
        assert_eq!(doc.text(), source);
    }

    #[test]
    fn modifying_one_block_rule_preserves_others_and_their_comments() {
        let mut doc =
            Doc::new("[outbound]\nblock = [\n    'domain:test.org', # keep\n    ' BitTorrent ',\n] # rules\n").unwrap();
        doc.set_bittorrent_block(false).unwrap();
        assert!(doc.text().contains("# rules"));
        assert!(doc.text().contains("# keep"));
        assert!(!doc.text().contains("BitTorrent"));
        doc.set_bittorrent_block(true).unwrap();
        assert_eq!(
            doc.table().unwrap()["outbound"]["block"][1].as_str(),
            Some("bittorrent")
        );
    }

    #[test]
    fn deleting_a_middle_rule_keeps_both_neighbors() {
        let mut doc = Doc::new("[outbound]\nblock = ['a', # first\n 'bittorrent', 'bittorrent',\n 'b']\n").unwrap();
        doc.set_bittorrent_block(false).unwrap();
        assert!(doc.text().contains("# first"));
        let table = doc.table().unwrap();
        let block = table["outbound"]["block"].as_array().unwrap();
        assert_eq!(block.len(), 2);
        assert_eq!(block[1].as_str(), Some("b"));
    }

    #[test]
    fn removing_an_inline_user_keeps_other_entries() {
        let mut doc =
            Doc::new("users = [{ name = 'alice', uuid = 'a' }, {name = 'bob', uuid = 'b'}] # accounts\n").unwrap();
        assert!(doc.remove_user("alice"));
        doc.add_user("carol", "c").unwrap();
        assert!(doc.text().contains("# accounts"));
        let parsed = doc.table().unwrap();
        let users = parsed["users"].as_array().unwrap();
        assert_eq!(users.len(), 2);
        assert_eq!(users[0]["name"].as_str(), Some("bob"));
        assert_eq!(users[1]["name"].as_str(), Some("carol"));
    }

    #[test]
    fn quoted_keys_inline_tables_and_dotted_keys_survive_edits() {
        for outbound in [
            "outbound = {block = ['old'], ip = 'auto'}",
            "outbound.block = ['old']\noutbound.ip = 'auto'",
            "[outbound]\n'block' = ['old']\nip = 'auto'",
        ] {
            let src = format!("'log_level' = 'info' # keep\n{outbound}\n");
            let mut doc = Doc::new(&src).unwrap();
            doc.set(None, "log_level", "debug").unwrap();
            doc.set(Some("outbound"), "block", Array::from_iter(["new"])).unwrap();
            let parsed = doc.table().unwrap();
            assert_eq!(parsed["log_level"].as_str(), Some("debug"));
            assert!(doc.text().contains("# keep"));
            assert_eq!(parsed["outbound"]["block"][0].as_str(), Some("new"));
            assert!(doc.unset(Some("outbound"), "block"));
            let parsed = doc.table().unwrap();
            assert!(parsed["outbound"].get("block").is_none());
            assert_eq!(parsed["outbound"]["ip"].as_str(), Some("auto"));
        }
    }

    #[test]
    fn users_are_added_and_removed() {
        let mut d = Doc::new(SAMPLE).unwrap();
        d.add_user("carol", "u3").unwrap();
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
