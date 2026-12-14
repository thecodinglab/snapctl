//! Human and `--json` output.
//!
//! Results go to stdout: a human-readable text, or with `--json` one
//! pretty-printed JSON document per command. Commands that keep running
//! (`status --watch`, `listen`) print one line per event instead, as JSON
//! Lines with `--json`. Prompts, progress and warnings go to stderr.
//!
//! Under `--dry-run` stdout carries the request dumps; results are not
//! printed, since they would describe the simulator rather than the scanner.

use std::io::Write;

use anyhow::Result;
use serde::Serialize;

use snapctl::protocol::hw_status::Owner;
use snapctl::protocol::profile::ProfileSummary;
use snapctl::types::LocalId;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Human,
    Json,
    /// `--dry-run`: stdout belongs to the request dumps.
    DryRun,
}

#[derive(Clone, Copy, Debug)]
pub struct Output {
    pub mode: Mode,
}

impl Output {
    pub fn new(json: bool, dry_run: bool) -> Output {
        let mode = match (dry_run, json) {
            (true, _) => Mode::DryRun,
            (false, true) => Mode::Json,
            (false, false) => Mode::Human,
        };
        Output { mode }
    }

    /// The result of a command.
    pub fn result<T: Serialize>(&self, value: &T, human: impl FnOnce(&T) -> String) -> Result<()> {
        let text = match self.mode {
            Mode::DryRun => return Ok(()),
            Mode::Json => serde_json::to_string_pretty(value)?,
            Mode::Human => human(value),
        };
        let mut out = std::io::stdout().lock();
        writeln!(out, "{text}")?;
        Ok(())
    }

    /// One event of a long-running command, flushed at once.
    pub fn event<T: Serialize>(&self, value: &T, human: impl FnOnce(&T) -> String) -> Result<()> {
        let text = match self.mode {
            Mode::DryRun => return Ok(()),
            Mode::Json => serde_json::to_string(value)?,
            Mode::Human => human(value),
        };
        let mut out = std::io::stdout().lock();
        writeln!(out, "{text}")?;
        out.flush()?;
        Ok(())
    }

    /// A message for the user on stderr (prompts, progress, hints).
    pub fn note(&self, text: impl std::fmt::Display) {
        eprintln!("{text}");
    }
}

pub fn yes_no(b: bool) -> &'static str {
    if b { "yes" } else { "no" }
}

/// An optional device string, trimmed; `?` if absent.
pub fn text(s: &Option<String>) -> &str {
    s.as_deref().map(str::trim).unwrap_or("?")
}

/// An optional number; `?` if absent.
pub fn number<T: std::fmt::Display>(n: Option<T>) -> String {
    n.map_or_else(|| "?".to_string(), |n| n.to_string())
}

/// The host selected on the panel, as shown to the user. Other hosts' IDs are
/// shortened (`ABCD…`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "host", rename_all = "snake_case")]
pub enum Selection {
    None,
    Us,
    Other { id: String },
}

impl Selection {
    pub fn of(selected: Option<LocalId>, us: &LocalId) -> Selection {
        Selection::from(Owner::of(selected, us))
    }
}

impl From<Owner> for Selection {
    fn from(o: Owner) -> Selection {
        match o {
            Owner::None => Selection::None,
            Owner::Us => Selection::Us,
            Owner::Other(id) => Selection::Other { id: id.redacted() },
        }
    }
}

impl std::fmt::Display for Selection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Selection::None => f.write_str("none"),
            Selection::Us => f.write_str("this PC"),
            Selection::Other { id } => write!(f, "another host ({id})"),
        }
    }
}

/// One profile per line, indented.
pub fn profile_lines(profiles: &[ProfileSummary]) -> String {
    profiles
        .iter()
        .map(|p| {
            format!(
                "\n  {} (destination {}, revision {}, id {})",
                p.prof_name, p.destination, p.prof_revision, p.prof_id
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn other_hosts_are_shortened() {
        let us = LocalId([0x11; 16]);
        let other = LocalId([0xAB; 16]);
        let s = Selection::of(Some(other), &us);
        assert_eq!(
            s.to_string(),
            format!("another host ({})", other.redacted())
        );
        let json = serde_json::to_value(&s).unwrap();
        assert_eq!(json["host"], "other");
        assert!(!json.to_string().contains(&other.to_string()));
        assert_eq!(Selection::of(Some(us), &us), Selection::Us);
        assert_eq!(Selection::of(None, &us), Selection::None);
    }
}
