//! systemd-oomd kills, from the catalog message the service manager logs for
//! the killed unit (MESSAGE_ID d989611b15e44c9dbf31e3c81256e4ed), plus a
//! memory-pressure snapshot taken when the event is read.

use serde::Serialize;
use serde_json::{Map, Value};

use super::{Event, field};
use crate::db::Source;

/// One line of `/proc/pressure/memory`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Pressure {
    pub avg10: f64,
    pub avg60: f64,
    pub avg300: f64,
    pub total: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Psi {
    pub some: Option<Pressure>,
    pub full: Option<Pressure>,
}

/// Parses PSI text such as `some avg10=0.00 avg60=0.00 avg300=0.00 total=9`.
pub fn parse_psi(text: &str) -> Option<Psi> {
    let mut psi = Psi {
        some: None,
        full: None,
    };
    for line in text.lines() {
        let (kind, rest) = line.split_once(' ')?;
        let value = |key: &str| {
            rest.split_whitespace()
                .find_map(|part| part.strip_prefix(key)?.strip_prefix('='))
        };
        let pressure = Pressure {
            avg10: value("avg10")?.parse().ok()?,
            avg60: value("avg60")?.parse().ok()?,
            avg300: value("avg300")?.parse().ok()?,
            total: value("total")?.parse().ok()?,
        };
        match kind {
            "some" => psi.some = Some(pressure),
            "full" => psi.full = Some(pressure),
            _ => return None,
        }
    }
    (psi.some.is_some() || psi.full.is_some()).then_some(psi)
}

/// Builds an event from an oomd catalog entry. `_UID` is the service manager
/// that logged it, so a user unit is attributed to its owner.
pub fn parse(fields: &Map<String, Value>) -> Option<Event> {
    let unit = field(fields, "USER_UNIT").or_else(|| field(fields, "UNIT"))?;
    let mut details = Map::new();
    for key in [
        "MESSAGE",
        "MESSAGE_ID",
        "USER_UNIT",
        "UNIT",
        "_UID",
        "__CURSOR",
        "__REALTIME_TIMESTAMP",
    ] {
        if let Some(value) = fields.get(key) {
            details.insert(key.into(), value.clone());
        }
    }
    if let Some(psi) = std::fs::read_to_string("/proc/pressure/memory")
        .ok()
        .as_deref()
        .and_then(parse_psi)
    {
        details.insert("MEMORY_PSI".into(), serde_json::to_value(psi).ok()?);
    }
    Some(Event {
        source: Source::Oomd,
        program: unit,
        exe: None,
        pid: None,
        signal: Some("oomd".into()),
        bundle_path: None,
        uid: field(fields, "_UID").and_then(|v| v.parse().ok()),
        journal_cursor: field(fields, "__CURSOR"),
        fields: details,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_entry_attributes_user_unit_to_its_owner() {
        // Logged by the user manager; text from systemd's src/core/cgroup.c.
        let fields = serde_json::json!({
            "MESSAGE": "app-firefox-1234.scope: systemd-oomd killed 47 process(es) in this unit.",
            "MESSAGE_ID": "d989611b15e44c9dbf31e3c81256e4ed",
            "USER_UNIT": "app-firefox-1234.scope",
            "_UID": "1000"
        });
        let event = parse(fields.as_object().unwrap()).unwrap();
        assert_eq!(event.program, "app-firefox-1234.scope");
        assert_eq!(event.uid, Some(1000));
        assert_eq!(event.source, Source::Oomd);
    }

    #[test]
    fn parses_psi() {
        let psi = parse_psi(
            "some avg10=12.34 avg60=2.00 avg300=0.50 total=1234\nfull avg10=1.00 avg60=0.20 avg300=0.10 total=42\n",
        )
        .unwrap();
        assert_eq!(psi.some.unwrap().avg10, 12.34);
        assert_eq!(psi.full.unwrap().total, 42);
        assert!(parse_psi("some avg10=x").is_none());
    }
}
