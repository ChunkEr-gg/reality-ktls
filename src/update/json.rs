//! Reads JSON, as far as GitHub's answers need it.

/// Deeper than anything GitHub sends.
const DEEPEST: usize = 32;

#[derive(Debug, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    /// Nobody asks for the value of one.
    Number,
    Text(String),
    List(Vec<Json>),
    Map(Vec<(String, Json)>),
}

impl Json {
    pub fn parse(text: &str) -> Option<Json> {
        let mut rest = Rest(text);
        let value = rest.value(DEEPEST)?;
        rest.0.is_empty().then_some(value)
    }

    /// The value of a key. What is not there is null.
    pub fn get(&self, key: &str) -> &Json {
        match self {
            Json::Map(entries) => entries.iter().find(|(k, _)| k == key).map_or(&Json::Null, |(_, v)| v),
            _ => &Json::Null,
        }
    }

    pub fn text(&self) -> Option<&str> {
        match self {
            Json::Text(text) => Some(text),
            _ => None,
        }
    }

    pub fn list(&self) -> &[Json] {
        match self {
            Json::List(items) => items,
            _ => &[],
        }
    }
}

/// What is still to be read.
struct Rest<'a>(&'a str);

impl Rest<'_> {
    fn space(&mut self) {
        self.0 = self.0.trim_start_matches([' ', '\t', '\r', '\n']);
    }

    /// Takes `token` and the space around it, if it comes next.
    fn take(&mut self, token: &str) -> bool {
        self.space();
        let rest = self.0.strip_prefix(token);
        self.0 = rest.unwrap_or(self.0);
        self.space();
        rest.is_some()
    }

    fn value(&mut self, depth: usize) -> Option<Json> {
        let depth = depth.checked_sub(1)?;
        for (token, value) in [
            ("null", Json::Null),
            ("true", Json::Bool(true)),
            ("false", Json::Bool(false)),
        ] {
            if self.take(token) {
                return Some(value);
            }
        }
        if self.take("[") {
            let mut items = Vec::new();
            if !self.take("]") {
                self.items("]", |rest| {
                    items.push(rest.value(depth)?);
                    Some(())
                })?;
            }
            return Some(Json::List(items));
        }
        if self.take("{") {
            let mut entries = Vec::new();
            if !self.take("}") {
                self.items("}", |rest| {
                    let key = rest.string()?;
                    entries.push((key, rest.take(":").then(|| rest.value(depth))??));
                    Some(())
                })?;
            }
            return Some(Json::Map(entries));
        }
        if self.0.starts_with('"') {
            return self.string().map(Json::Text);
        }
        let end = self
            .0
            .find(|c: char| !matches!(c, '0'..='9' | '+' | '-' | '.' | 'e' | 'E'))
            .unwrap_or(self.0.len());
        let (number, rest) = self.0.split_at(end);
        self.0 = rest;
        self.space();
        (!number.starts_with('+') && number.parse::<f64>().is_ok()).then_some(Json::Number)
    }

    /// Reads one item after another up to `end`.
    fn items(&mut self, end: &str, mut item: impl FnMut(&mut Self) -> Option<()>) -> Option<()> {
        loop {
            item(self)?;
            if self.take(end) {
                return Some(());
            }
            self.take(",").then_some(())?;
        }
    }

    fn string(&mut self) -> Option<String> {
        self.0 = self.0.strip_prefix('"')?;
        let mut text = String::new();
        loop {
            let plain = self.0.find(|c| matches!(c, '"' | '\\' | '\0'..='\x1f'))?;
            text += &self.0[..plain];
            let mut rest = self.0[plain..].chars();
            let special = rest.next()?;
            self.0 = rest.as_str();
            match special {
                '"' => {
                    self.space();
                    return Some(text);
                }
                '\\' => text.push(self.escape()?),
                _ => return None,
            }
        }
    }

    fn escape(&mut self) -> Option<char> {
        let mut rest = self.0.chars();
        let kind = rest.next()?;
        self.0 = rest.as_str();
        Some(match kind {
            '"' | '\\' | '/' => kind,
            'b' => '\u{8}',
            'f' => '\u{c}',
            'n' => '\n',
            'r' => '\r',
            't' => '\t',
            'u' => {
                let first = self.unit()?;
                let units = if matches!(first, 0xd800..=0xdbff) {
                    self.0 = self.0.strip_prefix("\\u")?;
                    vec![first, self.unit()?]
                } else {
                    vec![first]
                };
                char::decode_utf16(units).next()?.ok()?
            }
            _ => return None,
        })
    }

    fn unit(&mut self) -> Option<u16> {
        let digits = self.0.get(..4)?;
        self.0 = &self.0[4..];
        let hex = digits.bytes().all(|b| b.is_ascii_hexdigit());
        hex.then(|| u16::from_str_radix(digits, 16).ok())?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_of_every_kind_are_read() {
        let json = Json::parse(
            " {\"a\" : [1, -2.5e+3, 0, true,false , null], \"b\":{}, \"c\":[],\r\n\t\"d\":\"x\\\"\\\\\\/\\b\\f\\n\\r\\t\\u00e9\\ud83d\\ude00é\"} ",
        )
        .unwrap();
        assert_eq!(
            json.get("a").list(),
            [
                Json::Number,
                Json::Number,
                Json::Number,
                Json::Bool(true),
                Json::Bool(false),
                Json::Null
            ]
        );
        assert_eq!(json.get("b"), &Json::Map(vec![]));
        assert_eq!(json.get("c"), &Json::List(vec![]));
        assert_eq!(json.get("d").text(), Some("x\"\\/\u{8}\u{c}\n\r\té😀é"));
        // What is not there is nothing, however deep one asks.
        assert_eq!(json.get("e").get("f"), &Json::Null);
        assert!(json.get("d").list().is_empty() && json.get("a").text().is_none());
    }

    #[test]
    fn anything_else_is_refused() {
        for text in [
            "",
            " ",
            "{",
            "[",
            "[1",
            "[1,",
            "[1,]",
            "[1 2]",
            "{\"a\"}",
            "{\"a\":}",
            "{\"a\":1,}",
            "{a:1}",
            "\"",
            "\"\\",
            "\"\\x\"",
            "\"\\u12\"",
            "\"\\u12g4\"",
            "\"\\ud83d\"",
            "\"\\ud83dx\"",
            "\"\\ud83d\\u0041\"",
            "\"\\ude00\"",
            "\"a\nb\"",
            "tru",
            "nullx",
            "-",
            "+1",
            "1 2",
            "{} x",
        ] {
            assert_eq!(Json::parse(text), None, "{text:?}");
        }
        // Deep nesting must not exhaust the stack.
        let deep = |n| format!("{}{}", "[".repeat(n), "]".repeat(n));
        assert!(Json::parse(&deep(20)).is_some());
        assert_eq!(Json::parse(&deep(100_000)), None);
    }

    #[test]
    fn every_truncation_is_refused() {
        let text = "{\"a\":[true,{\"b\":\"\\u00e9\"}]}";
        for end in 0..text.len() {
            assert_eq!(Json::parse(&text[..end]), None, "{:?}", &text[..end]);
        }
        assert!(Json::parse(text).is_some());
    }
}
