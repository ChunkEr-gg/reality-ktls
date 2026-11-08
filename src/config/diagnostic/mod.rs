//! Compiler-grade configuration diagnostics.
//!
//! Every configuration failure — malformed JSON, schema violations, and
//! semantic invariant failures — renders as one rustc-style block: severity
//! and title, `file:line:column`, the offending source line with a caret
//! span, the logical configuration path, expected versus actual, and a
//! trustworthy remediation hint. Raw serde wording never reaches the
//! operator, and secret values are redacted before any excerpt is built.
//!
//! Diagnostics are built only on the cold configuration-load path; the
//! network hot path never touches this module.

mod classify;
#[cfg(test)]
mod golden;
mod render;
mod source_map;

use std::{fmt, path::Path};

use classify::{Classified, SpanTarget};
use render::Excerpt;
use source_map::{SourceMap, Span};

/// One source-oriented configuration diagnostic.
///
/// The structured fields are prepared at construction; [`fmt::Display`]
/// renders the final plain-text block (no ANSI color).
#[derive(Debug)]
pub struct Diagnostic {
    severity: &'static str,
    title: String,
    file: String,
    excerpt: Option<Excerpt>,
    label: Option<String>,
    notes: Vec<String>,
}

impl Diagnostic {
    /// Builds the diagnostic for one `serde_json` decode failure at
    /// `serde_path` (the `serde_path_to_error` path, or empty at the root).
    pub(super) fn decode(
        path: &Path,
        text: &str,
        serde_path: &str,
        error: &serde_json::Error,
    ) -> Self {
        let map = SourceMap::scan(text);
        let serde_path = serde_path.to_owned();
        let classified = classify::classify(&serde_path, error);
        let span = resolve_span(&map, &classified, text, error);
        Self::assemble(path, &map, text, classified, span)
    }

    /// Builds the diagnostic for one semantic validation failure.
    ///
    /// Semantic failures carry a configuration path and a rule, never a source
    /// position, so the path is resolved against the scanned document here.
    pub(super) fn validation(path: &Path, text: &str, config_path: &str, message: &str) -> Self {
        let map = SourceMap::scan(text);
        let span = map.lookup(config_path).map(source_map::Node::value_span);
        // A rule about an absent field has no excerpt to hang its label on,
        // so the rule becomes the title instead of being dropped.
        let title = if span.is_some() {
            format!("invalid value for `{config_path}`")
        } else {
            format!("`{config_path}` {message}")
        };
        let mut classified = Classified::plain(title, SpanTarget::None);
        classified.label = Some(message.to_owned());
        Self::assemble(path, &map, text, classified, span)
    }

    fn assemble(
        path: &Path,
        map: &SourceMap,
        text: &str,
        classified: Classified,
        span: Option<Span>,
    ) -> Self {
        let excerpt = span.map(|span| render::build_excerpt(text, map, span));
        let mut notes = classified.notes.clone();
        if let Some(config_path) = &classified.config_path {
            notes.push(format!("configuration path: {config_path}"));
        }
        if classified.quote_actual
            && let Some(span) = span
        {
            notes.push(format!("actual value: {}", actual_value(text, map, span)));
        }
        if let Some(help) = &classified.help {
            notes.push(format!("help: {help}"));
        }
        Self {
            severity: "error",
            title: classified.title,
            file: path.display().to_string(),
            excerpt,
            label: classified.label,
            notes,
        }
    }
}

impl fmt::Display for Diagnostic {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&render::render(
            self.severity,
            &self.title,
            &self.file,
            self.excerpt.as_ref(),
            self.label.as_deref(),
            &self.notes,
        ))
    }
}

/// Resolves the classified span target against the scanned source.
fn resolve_span(
    map: &SourceMap,
    classified: &Classified,
    text: &str,
    error: &serde_json::Error,
) -> Option<Span> {
    match &classified.span {
        SpanTarget::SerdePosition => {
            let offset = serde_offset(text, error.line(), error.column());
            // serde points at the byte where parsing stalled, often the
            // whitespace before the offending token; snap to the token.
            let bytes = text.as_bytes();
            let mut offset = offset;
            while offset < text.len() && matches!(bytes[offset], b' ' | b'\t' | b'\r') {
                offset += 1;
            }
            Some(Span {
                start: offset,
                end: offset,
            })
        }
        SpanTarget::PathValue(path) => map.lookup(path).map(source_map::Node::value_span),
        SpanTarget::PathKey(path) => map
            .lookup(path)
            .map(|node| node.key_span().unwrap_or_else(|| node.value_span())),
        SpanTarget::DuplicateKey { parent, name } => map
            .lookup_member(parent, name)
            .map(|node| node.key_span().unwrap_or_else(|| node.value_span())),
        SpanTarget::None => None,
    }
}

/// Converts serde's 1-based line and 1-based byte column into a byte offset,
/// clamped to the line so a lossy-decoded document can never panic.
fn serde_offset(text: &str, line: usize, column: usize) -> usize {
    let mut current = 1;
    let mut start = 0;
    for (index, ch) in text.char_indices() {
        if current == line {
            break;
        }
        if ch == '\n' {
            current += 1;
            start = index + 1;
        }
    }
    let end = text[start..]
        .find('\n')
        .map_or(text.len(), |newline| start + newline);
    // serde columns count bytes from the line start, 1-based.
    let offset = start + column.saturating_sub(1);
    // Never split a UTF-8 sequence when the source needed lossy decoding.
    let mut offset = offset.min(end);
    while offset > start && !text.is_char_boundary(offset) {
        offset -= 1;
    }
    offset
}

/// Quotes the actual source value for a note, redacted and length-bounded.
fn actual_value(text: &str, map: &SourceMap, span: Span) -> String {
    const MAX_ACTUAL: usize = 60;
    let redacted = map
        .redactions()
        .iter()
        .any(|secret| secret.start < span.end.max(span.start + 1) && span.start < secret.end);
    if redacted {
        return "[REDACTED]".to_owned();
    }
    let raw = &text[span.start..span.end.min(text.len())];
    // Control characters are replaced so hostile values cannot inject
    // terminal control sequences into the rendered block.
    let sanitized = |ch: char| {
        if ch.is_control() {
            char::REPLACEMENT_CHARACTER
        } else {
            ch
        }
    };
    if raw.chars().count() > MAX_ACTUAL {
        raw.chars()
            .take(MAX_ACTUAL)
            .map(sanitized)
            .collect::<String>()
            + "..."
    } else {
        raw.chars().map(sanitized).collect()
    }
}
