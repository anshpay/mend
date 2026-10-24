//! Pure recognition of stable GPU driver failure messages in kernel logs.
use super::Event;
use crate::db::Source;
use serde_json::{Map, Value};

pub fn parse(message: &str) -> Option<Event> {
    let (driver, reason, process) = if message.contains("amdgpu") {
        if message
            .split_once("ring ")
            .is_some_and(|(_, rest)| rest.contains(" timeout"))
        {
            ("amdgpu", "ring-timeout".to_owned(), process_name(message))
        } else if message.contains("GPU reset begin!")
            || message.contains("GPU reset(")
            || message.contains("GPU reset failed")
        {
            ("amdgpu", "reset".to_owned(), process_name(message))
        } else {
            return None;
        }
    } else if message.contains("i915") {
        if message.contains("GPU HANG:") {
            ("i915", "hang".into(), None)
        } else if message.contains("Resetting chip for ") || message.contains("Resetting rcs0 for ")
        {
            ("i915", "reset".into(), None)
        } else {
            return None;
        }
    } else if message.starts_with("xe ") {
        if message.contains("Timedout job") {
            ("xe", "hang".into(), None)
        } else if message.contains("GT reset") {
            ("xe", "reset".into(), None)
        } else {
            return None;
        }
    } else if message.contains("nouveau") {
        if message.contains("gr: ")
            && (message.contains("recoverable fault") || message.contains("reset"))
        {
            ("nouveau", "reset".into(), None)
        } else if message.contains("fifo")
            && (message.contains("fault") || message.contains("stuck"))
        {
            ("nouveau", "hang".into(), None)
        } else {
            return None;
        }
    } else if message.contains("NVRM: Xid (") {
        let n = message
            .split_once("NVRM: Xid (")?
            .1
            .split_once("):")?
            .1
            .trim_start()
            .split(|c: char| !c.is_ascii_digit())
            .next()?
            .parse::<u32>()
            .ok()?;
        let name = message
            .split_once("name=")
            .and_then(|(_, tail)| tail.split([',', ' ']).next())
            .map(|v| v.trim_matches('\'').to_owned());
        ("nvidia", format!("xid-{n}"), name)
    } else {
        return None;
    };
    let mut fields = Map::new();
    fields.insert("MESSAGE".into(), Value::String(message.into()));
    if let Some(process) = &process {
        fields.insert("SUSPECTED_PROCESS".into(), Value::String(process.clone()));
    }
    Some(Event {
        source: Source::Gpu,
        fields,
        program: driver.into(),
        exe: None,
        pid: None,
        signal: Some(reason),
        bundle_path: None,
        uid: None,
        journal_cursor: None,
    })
}

fn process_name(message: &str) -> Option<String> {
    let (_, tail) = message.split_once("Process information: process ")?;
    let name = tail.split_whitespace().next()?;
    (!name.is_empty()).then(|| name.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    // Formats follow https://github.com/torvalds/linux/tree/master/drivers/gpu/drm/amd/amdgpu, https://github.com/torvalds/linux/tree/master/drivers/gpu/drm/i915, and https://github.com/torvalds/linux/tree/master/drivers/gpu/drm/xe; NVIDIA Xid grammar: https://docs.nvidia.com/deploy/xid-errors/analyzing-xid-catalog.html.
    #[test]
    fn recognizes_gpu_driver_families_with_stable_fields() {
        let cases = [
            (
                "amdgpu: ring gfx_0.0.0 timeout, signaled seq=4, emitted seq=5",
                "amdgpu",
                "ring-timeout",
            ),
            ("amdgpu: GPU reset begin!", "amdgpu", "reset"),
            (
                "i915 0000:00:02.0: GPU HANG: ecode 12:0:85dffffb, in app [42]",
                "i915",
                "hang",
            ),
            ("i915: Resetting chip for hang", "i915", "reset"),
            ("xe 0000:00:02.0: [drm] Timedout job", "xe", "hang"),
            ("xe 0000:00:02.0: GT reset", "xe", "reset"),
            ("nouveau 0000:01:00.0: fifo: fault", "nouveau", "hang"),
            (
                "NVRM: Xid (PCI:0000:0f:00): 79, pid=3456, name=game, GPU has fallen off the bus.",
                "nvidia",
                "xid-79",
            ),
        ];
        for (msg, driver, reason) in cases {
            let event = parse(msg).unwrap();
            assert_eq!(event.program, driver);
            assert_eq!(event.signal.as_deref(), Some(reason));
        }
        let amd = parse("amdgpu: ring gfx_0.0.0 timeout, signaled seq=4, emitted seq=5\namdgpu: Process information: process game pid 55 thread main").unwrap();
        assert_eq!(amd.fields["SUSPECTED_PROCESS"], "game");
        assert!(parse("unrelated kernel message").is_none());
        // "xe" must be the driver prefix, not any substring.
        assert!(parse("xen: GT reset requested by exec fixup").is_none());
    }
}
