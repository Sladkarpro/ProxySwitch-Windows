//! Windows Event Log reader via `EvtQuery`/`EvtNext`/`EvtRender` and XML parser (task 4.8).

use proxyswitch_core::Millis;
use proxyswitch_core::journal::{format_utc, parse_utc};
use proxyswitch_core::report::{DAYS, MAX_SYSTEM_EVENTS, SYSTEM_QUERIES, SystemEvent, SystemLog};
use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_NO_MORE_ITEMS, GetLastError};
use windows::Win32::System::EventLog::{
    EVT_HANDLE, EvtClose, EvtNext, EvtQuery, EvtQueryChannelPath, EvtQueryReverseDirection,
    EvtRender, EvtRenderEventXml,
};
use windows::core::PCWSTR;

struct EvtHandle(EVT_HANDLE);

impl Drop for EvtHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: `self.0` was returned by `EvtQuery` or `EvtNext` and is closed once.
            unsafe {
                let _ = EvtClose(self.0);
            }
        }
    }
}

pub fn read_system_logs(now_ms: Millis) -> Vec<SystemLog> {
    let since_ms = now_ms.saturating_sub(DAYS * 86_400_000);
    let since_iso = format_utc(since_ms);
    std::thread::scope(|scope| {
        let query_threads: Vec<_> = SYSTEM_QUERIES
            .iter()
            .map(|&(log_name, provider, event_ids)| {
                let since_iso_ref = since_iso.as_str();
                scope.spawn(move || SystemLog {
                    name: log_name.to_owned(),
                    events: query_channel(log_name, provider, event_ids, since_iso_ref),
                })
            })
            .collect();
        query_threads
            .into_iter()
            .zip(SYSTEM_QUERIES.iter())
            .map(|(thread_handle, &(log_name, _, _))| {
                thread_handle.join().unwrap_or_else(|_| SystemLog {
                    name: log_name.to_owned(),
                    events: None,
                })
            })
            .collect()
    })
}

fn build_xpath(provider: Option<&str>, ids: &[u32], since_iso: &str) -> String {
    let id_expr = ids
        .iter()
        .map(|id| format!("EventID={id}"))
        .collect::<Vec<_>>()
        .join(" or ");
    match provider {
        Some(p) => format!(
            "*[System[Provider[@Name='{p}'] and ({id_expr}) and TimeCreated[@SystemTime >= '{since_iso}']]]"
        ),
        None => format!("*[System[({id_expr}) and TimeCreated[@SystemTime >= '{since_iso}']]]"),
    }
}

fn query_channel(
    channel: &str,
    provider: Option<&str>,
    ids: &[u32],
    since_iso: &str,
) -> Option<Vec<SystemEvent>> {
    let channel_w: Vec<u16> = channel.encode_utf16().chain([0]).collect();
    let query_w: Vec<u16> = build_xpath(provider, ids, since_iso)
        .encode_utf16()
        .chain([0])
        .collect();
    // SAFETY: both strings are NUL-terminated; returned handle is wrapped in `EvtHandle`.
    let raw = unsafe {
        EvtQuery(
            None,
            PCWSTR(channel_w.as_ptr()),
            PCWSTR(query_w.as_ptr()),
            EvtQueryChannelPath.0 | EvtQueryReverseDirection.0,
        )
    }
    .ok()?;
    let query = EvtHandle(raw);

    let limit = MAX_SYSTEM_EVENTS + 1;
    let mut events = Vec::new();
    let mut batch = [0isize; 64];
    let mut xml_utf16_buffer = vec![0u16; 2048];

    while events.len() < limit {
        let to_read = (limit - events.len()).min(batch.len()) as u32;
        let mut returned = 0u32;
        let res = unsafe {
            EvtNext(
                query.0,
                &mut batch[..to_read as usize],
                2000,
                0,
                &mut returned,
            )
        };
        if res.is_err() {
            let err = unsafe { GetLastError() };
            if err == ERROR_NO_MORE_ITEMS {
                break;
            }
            return None;
        }
        if returned == 0 {
            break;
        }
        for raw_ev in &batch[..returned as usize] {
            let ev_handle = EvtHandle(EVT_HANDLE(*raw_ev));
            if let Some(xml) = render_xml(ev_handle.0, &mut xml_utf16_buffer)
                && let Some(parsed) = parse_event_xml(&xml)
            {
                events.push(parsed);
            }
        }
    }
    Some(events)
}

fn render_xml(event: EVT_HANDLE, utf16_buffer: &mut Vec<u16>) -> Option<String> {
    let mut used = 0u32;
    let mut property_count = 0u32;
    if utf16_buffer.is_empty() {
        utf16_buffer.resize(2048, 0);
    }
    let initial_bytes = (utf16_buffer.len() * 2) as u32;
    let first_attempt = unsafe {
        EvtRender(
            None,
            event,
            EvtRenderEventXml.0,
            initial_bytes,
            Some(utf16_buffer.as_mut_ptr().cast()),
            &mut used,
            &mut property_count,
        )
    };
    if first_attempt.is_err() {
        let last_error = unsafe { GetLastError() };
        if last_error != ERROR_INSUFFICIENT_BUFFER || used == 0 {
            return None;
        }
        let required_units = (used as usize).div_ceil(2);
        utf16_buffer.resize(required_units, 0);
        let resized_bytes = (utf16_buffer.len() * 2) as u32;
        unsafe {
            EvtRender(
                None,
                event,
                EvtRenderEventXml.0,
                resized_bytes,
                Some(utf16_buffer.as_mut_ptr().cast()),
                &mut used,
                &mut property_count,
            )
        }
        .ok()?;
    }
    let units = &utf16_buffer[..(used as usize / 2).min(utf16_buffer.len())];
    let len = units.iter().position(|&c| c == 0).unwrap_or(units.len());
    Some(String::from_utf16_lossy(&units[..len]))
}

/// Parses `<EventID>`, `<TimeCreated SystemTime='...'>` and `<EventData><Data Name='...'>...</Data>`
/// from Windows Event Log XML without pulling in an XML crate.
pub fn parse_event_xml(xml: &str) -> Option<SystemEvent> {
    let id = extract_tag_text(xml, "EventID")?
        .trim()
        .parse::<u32>()
        .ok()?;
    let time_str = extract_attr(xml, "TimeCreated", "SystemTime")?;
    let time = parse_utc(&time_str)?;
    let mut data = Vec::new();
    if let Some(ed_start) = xml.find("<EventData") {
        let rest = &xml[ed_start..];
        let ed_end = rest.find("</EventData>").unwrap_or(rest.len());
        let body = &rest[..ed_end];
        let mut cursor = 0usize;
        while let Some(rel) = body[cursor..].find("<Data") {
            let tag_start = cursor + rel;
            let Some(gt_rel) = body[tag_start..].find('>') else {
                break;
            };
            let tag_head = &body[tag_start..tag_start + gt_rel + 1];
            let name = extract_attr_in_tag(tag_head, "Name").unwrap_or_default();
            if tag_head.ends_with("/>") {
                data.push((name, String::new()));
                cursor = tag_start + gt_rel + 1;
                continue;
            }
            let val_start = tag_start + gt_rel + 1;
            let Some(end_rel) = body[val_start..].find("</Data>") else {
                break;
            };
            let val = unescape_xml(&body[val_start..val_start + end_rel]);
            data.push((name, val));
            cursor = val_start + end_rel + "</Data>".len();
        }
    }
    Some(SystemEvent { id, time, data })
}

fn find_open_tag<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let mut offset = 0usize;
    while let Some(rel) = xml[offset..].find('<') {
        let after_lt = &xml[offset + rel + 1..];
        if let Some(after_name) = after_lt.strip_prefix(tag)
            && after_name.starts_with(['>', ' ', '\t', '\r', '\n', '/'])
        {
            return Some(after_name);
        }
        offset += rel + 1;
    }
    None
}

fn find_close_tag(content: &str, tag: &str) -> Option<usize> {
    let mut offset = 0usize;
    while let Some(rel) = content[offset..].find("</") {
        let pos = offset + rel;
        let after = &content[pos + 2..];
        if let Some(rest) = after.strip_prefix(tag)
            && rest.starts_with('>')
        {
            return Some(pos);
        }
        offset = pos + 2;
    }
    None
}

fn extract_tag_text<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let after = find_open_tag(xml, tag)?;
    if !after.starts_with(['>', ' ']) {
        return None;
    }
    let gt = after.find('>')?;
    let content = &after[gt + 1..];
    let end = find_close_tag(content, tag)?;
    Some(&content[..end])
}

fn extract_attr(xml: &str, tag: &str, attr: &str) -> Option<String> {
    let after = find_open_tag(xml, tag)?;
    let gt = after.find('>')?;
    extract_attr_in_tag(&after[..gt + 1], attr)
}

fn extract_attr_in_tag(tag: &str, attr: &str) -> Option<String> {
    let mut offset = 0usize;
    while let Some(rel) = tag[offset..].find(attr) {
        let pos = offset + rel;
        let after_attr = &tag[pos + attr.len()..];
        if let Some(after_eq) = after_attr.strip_prefix('=') {
            let first = after_eq.as_bytes().first().copied();
            if matches!(first, Some(b'\'' | b'"')) {
                let quote = first.unwrap() as char;
                let rest = &after_eq[1..];
                if let Some(end) = rest.find(quote) {
                    return Some(unescape_xml(&rest[..end]));
                }
            }
        }
        offset = pos + attr.len();
    }
    None
}

fn unescape_xml(s: &str) -> String {
    if !s.contains('&') {
        return s.to_owned();
    }
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ncsi_4042_event_xml() {
        let xml = r#"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
            <System>
                <Provider Name='Microsoft-Windows-NCSI'/>
                <EventID Qualifiers='0'>4042</EventID>
                <TimeCreated SystemTime='2026-11-20T12:00:00.2500000Z'/>
            </System>
            <EventData>
                <Data Name='Family'>0</Data>
                <Data Name='Capability'>2</Data>
                <Data Name='IfLuid'>19984723346456576</Data>
                <Data Name='InterfaceName'>Test &amp; Net</Data>
            </EventData>
        </Event>"#;
        let ev = parse_event_xml(xml).unwrap();
        assert_eq!(ev.id, 4042);
        assert_eq!(ev.time, 1_795_176_000_250);
        assert_eq!(
            ev.data,
            [
                ("Family".into(), "0".into()),
                ("Capability".into(), "2".into()),
                ("IfLuid".into(), "19984723346456576".into()),
                ("InterfaceName".into(), "Test & Net".into()),
            ]
        );
    }

    #[test]
    fn host_event_log_query_runs_read_only() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as Millis;
        let logs = read_system_logs(now);
        assert_eq!(logs.len(), SYSTEM_QUERIES.len());
    }
}
