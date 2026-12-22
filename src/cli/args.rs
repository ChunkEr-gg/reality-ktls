//! Shared spelling and value rules for the server and local client.

pub(crate) struct Arguments<'a> {
    words: std::slice::Iter<'a, String>,
    valued: Vec<&'a str>,
}

impl<'a> Arguments<'a> {
    pub fn new(words: &'a [String]) -> Self {
        Self {
            words: words.iter(),
            valued: Vec::new(),
        }
    }

    pub fn next(&mut self) -> Option<(&'a str, Option<&'a str>)> {
        let word = self.words.next()?.as_str();
        if word.starts_with('-')
            && let Some((name, value)) = word.split_once('=')
        {
            return Some((name, Some(value)));
        }
        Some((word, None))
    }

    /// A bare dash selects stdin. Use --option=-name for a path beginning
    /// with a dash so a missing value cannot consume another flag.
    pub fn value(&mut self, flag: &'a str, inline: Option<&'a str>) -> Result<&'a str, String> {
        let name = if flag == "-c" { "--config" } else { flag };
        if self.valued.contains(&name) {
            return Err(format!("{name} specified more than once"));
        }
        self.valued.push(name);
        inline
            .or_else(|| {
                self.words
                    .next()
                    .map(String::as_str)
                    // Leave negative numbers to the option's range check.
                    // The empty suffix here also accepts a bare dash.
                    .filter(|s| s.strip_prefix('-').is_none_or(|tail| tail.bytes().all(|b| b.is_ascii_digit())))
            })
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("{flag} needs a value"))
    }

    pub fn remaining(self) -> impl Iterator<Item = String> + 'a {
        self.words.cloned()
    }
}
