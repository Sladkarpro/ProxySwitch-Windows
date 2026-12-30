//! A frame is a little-endian u32 length followed by at most 64 KiB of UTF-8 JSON.

use crate::secret::Secret;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io::{self, Read, Write};
use std::net::Ipv4Addr;

pub const VERSION: u32 = 1;
pub const MAX_FRAME: usize = 64 * 1024;
pub const PIPE_NAME: &str = r"\\.\pipe\ProxySwitchCtl";

pub const CODE_INCOMPATIBLE_VERSION: &str = "incompatible_version";
pub const CODE_INVALID_REQUEST: &str = "invalid_request";
pub const CODE_FORBIDDEN: &str = "forbidden";

#[derive(Debug)]
pub enum FrameError {
    /// The peer closed the pipe between frames.
    Closed,
    Truncated,
    TooLarge(usize),
    Io(io::Error),
}

impl std::fmt::Display for FrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Closed => f.write_str("канал закрыт"),
            Self::Truncated => f.write_str("кадр оборван"),
            Self::TooLarge(len) => write!(f, "кадр {len} байт больше {MAX_FRAME}"),
            Self::Io(e) => write!(f, "ошибка канала: {e}"),
        }
    }
}

impl std::error::Error for FrameError {}

pub fn read_frame(reader: &mut impl Read) -> Result<Vec<u8>, FrameError> {
    let mut header = [0u8; 4];
    let mut filled = 0;
    while filled < header.len() {
        match reader.read(&mut header[filled..]) {
            Ok(0) if filled == 0 => return Err(FrameError::Closed),
            Ok(0) => return Err(FrameError::Truncated),
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(FrameError::Io(e)),
        }
    }
    let len = u32::from_le_bytes(header) as usize;
    // Checked before allocation, so a hostile length cannot reserve memory.
    if len > MAX_FRAME {
        return Err(FrameError::TooLarge(len));
    }
    let mut body = vec![0; len];
    reader.read_exact(&mut body).map_err(|e| match e.kind() {
        io::ErrorKind::UnexpectedEof => FrameError::Truncated,
        _ => FrameError::Io(e),
    })?;
    Ok(body)
}

pub fn write_frame(writer: &mut impl Write, body: &[u8]) -> Result<(), FrameError> {
    if body.len() > MAX_FRAME {
        return Err(FrameError::TooLarge(body.len()));
    }
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&(body.len() as u32).to_le_bytes());
    frame.extend_from_slice(body);
    writer.write_all(&frame).map_err(FrameError::Io)?;
    writer.flush().map_err(FrameError::Io)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConnectMode {
    #[default]
    Normal,
    Payment,
}

impl From<ConnectMode> for Desired {
    fn from(mode: ConnectMode) -> Self {
        match mode {
            ConnectMode::Normal => Self::Normal,
            ConnectMode::Payment => Self::Payment,
        }
    }
}

impl Desired {
    pub fn routing_mode_or(self, previous: ConnectMode) -> ConnectMode {
        match self {
            Self::Payment => ConnectMode::Payment,
            Self::Normal => ConnectMode::Normal,
            Self::Off | Self::Unknown => previous,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PasswordChange {
    Replace(Secret),
    Delete,
}

/// Events a client may journal. `action-On/Off/Payment/Reconnect` the service writes itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ClientEvent {
    FeedbackMark,
    ActionFailed,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum Command {
    Hello {
        v: u32,
        #[serde(
            default,
            rename = "noEvents",
            skip_serializing_if = "std::ops::Not::not"
        )]
        no_events: bool,
    },
    GetSnapshot,
    GetSettings,
    SetTsubasa {
        enabled: bool,
        version: u64,
    },
    SelectProfile {
        name: String,
        version: u64,
    },
    Connect {
        mode: ConnectMode,
    },
    Disconnect,
    Reconnect,
    /// Raw dialog fields; the service checks them with `settings::parse`.
    SaveSettings {
        settings: Value,
    },
    SaveProfile {
        name: String,
        settings: Value,
        password: Option<PasswordChange>,
        activate: bool,
        version: u64,
    },
    /// Forgets a saved profile and its password. The active profile cannot be deleted.
    DeleteProfile {
        name: String,
        version: u64,
    },
    SaveBypassDomains {
        domains: Vec<String>,
        version: u64,
    },
    SetPassword {
        password: PasswordChange,
    },
    MigratePassword {
        value: Secret,
    },
    Journal {
        event: ClientEvent,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Caller {
    Owner,
    /// SYSTEM or a member of Administrators.
    Admin,
    Other,
}

impl Command {
    pub fn permitted(&self, caller: Caller) -> bool {
        match caller {
            Caller::Owner => true,
            Caller::Admin => matches!(
                self,
                Self::Hello { .. } | Self::GetSnapshot | Self::GetSettings
            ),
            Caller::Other => false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Request {
    pub v: u32,
    pub id: u64,
    pub cmd: Command,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum Reply {
    Hello {
        v: u32,
    },
    Snapshot {
        snapshot: Box<Snapshot>,
    },
    /// Machine settings without the password, in the `settings.json` field names.
    Settings {
        settings: Value,
    },
    Done,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorBody {
    pub code: String,
    pub message: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    Ok(Reply),
    Err(ErrorBody),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Response {
    pub v: u32,
    pub id: u64,
    #[serde(flatten)]
    pub outcome: Outcome,
}

impl Response {
    pub fn ok(id: u64, reply: Reply) -> Self {
        Self {
            v: VERSION,
            id,
            outcome: Outcome::Ok(reply),
        }
    }

    pub fn err(id: u64, code: &str, message: impl Into<String>) -> Self {
        let body = ErrorBody {
            code: code.into(),
            message: message.into(),
        };
        Self {
            v: VERSION,
            id,
            outcome: Outcome::Err(body),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    pub v: u32,
    pub seq: u64,
    pub snapshot: Snapshot,
}

impl Event {
    pub fn new(snapshot: Snapshot) -> Self {
        Self {
            v: VERSION,
            seq: snapshot.seq,
            snapshot,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ServerFrame {
    Event(Event),
    Response(Response),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Desired {
    Off,
    Normal,
    Payment,
    /// The saved state is damaged while ProxySwitch filters are present.
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protection {
    Absent,
    Installing,
    Active,
    Removing,
}

/// Times are Unix UTC milliseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "lowercase")]
pub enum Tunnel {
    Down,
    Starting,
    Waiting {
        since: u64,
    },
    Checking {
        since: u64,
    },
    Retrying {
        since: u64,
    },
    Verified {
        at: u64,
        #[serde(rename = "latencyMs")]
        latency_ms: u32,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    On,
    Off,
    Payment,
    Reconnect,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SettingsSummary {
    #[serde(default)]
    pub tsubasa: bool,
    #[serde(default)]
    pub tsubasa_configured: bool,
    #[serde(default)]
    pub normal_configured: bool,
    #[serde(default)]
    pub proxy_profiles: ProxyProfiles,
    pub configured: bool,
    pub password_stored: bool,
    pub password_migration_pending: bool,
    pub version: u64,
    pub health_interval: u32,
    /// Display text such as `HTTP 203.0.113.5:8080`; `None` while not configured.
    #[serde(default)]
    pub proxy: Option<String>,
    #[serde(default)]
    pub bypass_domains: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyProfiles {
    pub active: String,
    pub names: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Snapshot {
    pub seq: u64,
    pub desired: Desired,
    #[serde(default)]
    pub routing_mode: ConnectMode,
    pub protection: Protection,
    pub tunnel: Tunnel,
    pub uplink: Option<String>,
    pub session: Option<u64>,
    pub engine: Option<u32>,
    pub busy: Option<Action>,
    pub settings: SettingsSummary,
    pub last_error: Option<String>,
    /// First verification of the running engine, Unix UTC ms: the start of the uptime.
    #[serde(default)]
    pub connected_since: Option<u64>,
    /// The address sites see, from the latest successful probe of the running engine.
    #[serde(default)]
    pub exit_ip: Option<Ipv4Addr>,
}

impl Snapshot {
    pub fn can_select_proxy_profile(&self) -> bool {
        self.busy.is_none()
            && !self.settings.password_migration_pending
            && matches!(
                (self.desired, self.protection),
                (Desired::Off, Protection::Absent)
                    | (Desired::Normal | Desired::Payment, Protection::Active)
            )
    }

    pub fn can_edit_bypass_domains(&self) -> bool {
        self.can_select_proxy_profile()
    }

    pub fn can_save_bypass_domains(&self) -> bool {
        matches!(self.busy, None | Some(Action::Reconnect))
            && !self.settings.password_migration_pending
            && matches!(
                (self.desired, self.protection),
                (Desired::Off, Protection::Absent)
                    | (Desired::Normal | Desired::Payment, Protection::Active)
            )
    }
}

fn incompatible(theirs: u64) -> String {
    format!(
        "Версии ProxySwitch не совпадают: служба поддерживает протокол {VERSION}, а клиент — {theirs}. Переустановите ProxySwitch целиком."
    )
}

pub fn encode<T: Serialize>(message: &T) -> Vec<u8> {
    serde_json::to_vec(message).expect("protocol types always serialize")
}

pub fn decode_request(body: &[u8]) -> Result<Request, Response> {
    if let Ok(request) = serde_json::from_slice::<Request>(body)
        && request.v == VERSION
    {
        return Ok(request);
    }
    let value: Value = serde_json::from_slice(body)
        .map_err(|_| Response::err(0, CODE_INVALID_REQUEST, "Запрос не разобран."))?;
    let id = value.get("id").and_then(Value::as_u64).unwrap_or(0);
    match value.get("v").and_then(Value::as_u64) {
        Some(v) if v == u64::from(VERSION) => {}
        Some(v) => {
            return Err(Response::err(
                id,
                CODE_INCOMPATIBLE_VERSION,
                incompatible(v),
            ));
        }
        None => {
            return Err(Response::err(
                id,
                CODE_INVALID_REQUEST,
                "В запросе нет версии протокола.",
            ));
        }
    }
    serde_json::from_value(value).map_err(|_| {
        Response::err(
            id,
            CODE_INVALID_REQUEST,
            "Неизвестная команда или неверные аргументы.",
        )
    })
}

pub fn decode_server(body: &[u8]) -> Result<ServerFrame, String> {
    if let Ok(frame) = serde_json::from_slice::<ServerFrame>(body) {
        let frame_version = match &frame {
            ServerFrame::Event(event) => event.v,
            ServerFrame::Response(response) => response.v,
        };
        if frame_version == VERSION {
            return Ok(frame);
        }
        return Err(
            "Версии ProxySwitch и службы не совпадают. Переустановите ProxySwitch целиком.".into(),
        );
    }
    let value: Value =
        serde_json::from_slice(body).map_err(|_| "Ответ службы не разобран.".to_owned())?;
    if value.get("v").and_then(Value::as_u64) != Some(u64::from(VERSION)) {
        return Err(
            "Версии ProxySwitch и службы не совпадают. Переустановите ProxySwitch целиком.".into(),
        );
    }
    serde_json::from_value(value).map_err(|_| "Ответ службы не разобран.".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::io::Cursor;

    fn snapshot() -> Snapshot {
        Snapshot {
            seq: 7,
            desired: Desired::Payment,
            routing_mode: ConnectMode::Payment,
            protection: Protection::Active,
            tunnel: Tunnel::Verified {
                at: 1_795_000_000_000,
                latency_ms: 84,
            },
            uplink: Some("Wi-Fi".into()),
            session: Some(3),
            engine: Some(4242),
            busy: None,
            settings: SettingsSummary {
                tsubasa: false,
                tsubasa_configured: false,
                normal_configured: true,
                proxy_profiles: Default::default(),
                configured: true,
                password_stored: true,
                password_migration_pending: false,
                version: 2,
                health_interval: 15,
                proxy: Some("HTTP 203.0.113.5:8080".into()),
                bypass_domains: vec!["portal.example.org".into()],
            },
            last_error: None,
            connected_since: Some(1_794_999_000_000),
            exit_ip: Some(Ipv4Addr::new(198, 51, 100, 7)),
        }
    }

    fn through_pipe(body: &[u8]) -> Vec<u8> {
        let mut pipe = Vec::new();
        write_frame(&mut pipe, body).unwrap();
        read_frame(&mut Cursor::new(pipe)).unwrap()
    }

    #[test]
    fn every_command_round_trips() {
        let commands = [
            Command::Hello {
                v: VERSION,
                no_events: false,
            },
            Command::Hello {
                v: VERSION,
                no_events: true,
            },
            Command::GetSnapshot,
            Command::GetSettings,
            Command::Connect {
                mode: ConnectMode::Normal,
            },
            Command::Connect {
                mode: ConnectMode::Payment,
            },
            Command::Disconnect,
            Command::Reconnect,
            Command::SaveSettings {
                settings: json!({"proxyHost": "192.0.2.10", "proxyPort": "8080"}),
            },
            Command::DeleteProfile {
                name: "Работа".into(),
                version: 2,
            },
            Command::SaveBypassDomains {
                domains: vec!["portal.example.org".into()],
                version: 2,
            },
            Command::SetPassword {
                password: PasswordChange::Replace(Secret::new("test-пароль".into())),
            },
            Command::SetPassword {
                password: PasswordChange::Delete,
            },
            Command::MigratePassword {
                value: Secret::new("test-пароль".into()),
            },
            Command::Journal {
                event: ClientEvent::FeedbackMark,
            },
            Command::SetTsubasa {
                enabled: true,
                version: 2,
            },
            Command::Journal {
                event: ClientEvent::ActionFailed,
            },
        ];
        for (id, cmd) in commands.into_iter().enumerate() {
            let request = Request {
                v: VERSION,
                id: id as u64,
                cmd,
            };
            assert_eq!(
                decode_request(&through_pipe(&encode(&request))).unwrap(),
                request
            );
        }
    }

    #[test]
    fn wire_shape_matches_the_plan() {
        let request = Request {
            v: 1,
            id: 9,
            cmd: Command::Connect {
                mode: ConnectMode::Payment,
            },
        };
        assert_eq!(
            serde_json::to_value(&request).unwrap(),
            json!({"v": 1, "id": 9, "cmd": {"type": "connect", "mode": "payment"}})
        );
        let ok = serde_json::to_value(Response::ok(9, Reply::Done)).unwrap();
        assert_eq!(ok, json!({"v": 1, "id": 9, "ok": {"type": "done"}}));
        let err = serde_json::to_value(Response::err(9, CODE_FORBIDDEN, "x")).unwrap();
        assert_eq!(
            err,
            json!({"v": 1, "id": 9, "err": {"code": "forbidden", "message": "x"}})
        );
        let event = serde_json::to_value(Event::new(snapshot())).unwrap();
        assert_eq!(event["seq"], 7);
        assert_eq!(
            event["snapshot"]["tunnel"],
            json!({"state": "verified", "at": 1_795_000_000_000u64, "latencyMs": 84})
        );
        assert_eq!(event["snapshot"]["exitIp"], "198.51.100.7");
        // A snapshot from a service without connection details still decodes.
        let mut older = event["snapshot"].clone();
        for key in ["connectedSince", "exitIp"] {
            older.as_object_mut().unwrap().remove(key);
        }
        older["settings"].as_object_mut().unwrap().remove("proxy");
        let decoded: Snapshot = serde_json::from_value(older).unwrap();
        assert_eq!(
            (
                decoded.connected_since,
                decoded.exit_ip,
                decoded.settings.proxy
            ),
            (None, None, None)
        );
    }

    #[test]
    fn every_reply_and_event_round_trips() {
        let frames = [
            ServerFrame::Response(Response::ok(1, Reply::Hello { v: VERSION })),
            ServerFrame::Response(Response::ok(
                2,
                Reply::Snapshot {
                    snapshot: Box::new(snapshot()),
                },
            )),
            ServerFrame::Response(Response::ok(
                3,
                Reply::Settings {
                    settings: json!({"proxyHost": "192.0.2.10"}),
                },
            )),
            ServerFrame::Response(Response::ok(4, Reply::Done)),
            ServerFrame::Response(Response::err(
                5,
                CODE_FORBIDDEN,
                "Команда доступна только владельцу.",
            )),
            ServerFrame::Event(Event::new(snapshot())),
        ];
        for frame in frames {
            assert_eq!(
                decode_server(&through_pipe(&encode(&frame))).unwrap(),
                frame
            );
        }
        for tunnel in [
            Tunnel::Down,
            Tunnel::Starting,
            Tunnel::Waiting { since: 1 },
            Tunnel::Checking { since: 2 },
            Tunnel::Retrying { since: 3 },
        ] {
            let mut s = snapshot();
            s.tunnel = tunnel;
            s.desired = Desired::Unknown;
            s.protection = Protection::Removing;
            s.busy = Some(Action::Reconnect);
            s.last_error = Some("Нет активного физического сетевого адаптера.".into());
            let frame = ServerFrame::Event(Event::new(s));
            assert_eq!(decode_server(&encode(&frame)).unwrap(), frame);
        }
    }

    #[test]
    fn oversized_frame_is_rejected_before_allocation() {
        // The header claims 64 KiB + 1 and no body follows: reading the body would report Truncated.
        let header = ((MAX_FRAME + 1) as u32).to_le_bytes();
        assert!(
            matches!(read_frame(&mut Cursor::new(header)), Err(FrameError::TooLarge(len)) if len == MAX_FRAME + 1)
        );
        let huge = u32::MAX.to_le_bytes();
        assert!(matches!(
            read_frame(&mut Cursor::new(huge)),
            Err(FrameError::TooLarge(_))
        ));
        assert!(matches!(
            write_frame(&mut Vec::new(), &vec![b' '; MAX_FRAME + 1]),
            Err(FrameError::TooLarge(_))
        ));
        assert_eq!(through_pipe(&vec![b' '; MAX_FRAME]).len(), MAX_FRAME);
    }

    #[test]
    fn truncated_and_closed_frames() {
        assert!(matches!(
            read_frame(&mut Cursor::new(Vec::<u8>::new())),
            Err(FrameError::Closed)
        ));
        assert!(matches!(
            read_frame(&mut Cursor::new([5u8, 0])),
            Err(FrameError::Truncated)
        ));
        let mut cut = Vec::new();
        write_frame(&mut cut, b"{\"v\":1}").unwrap();
        cut.pop();
        assert!(matches!(
            read_frame(&mut Cursor::new(cut)),
            Err(FrameError::Truncated)
        ));
    }

    #[test]
    fn foreign_version_gets_a_clear_answer() {
        let body = br#"{"v":2,"id":41,"cmd":{"type":"futureCommand"}}"#;
        let response = decode_request(body).unwrap_err();
        assert_eq!(response.id, 41);
        let Outcome::Err(err) = response.outcome else {
            panic!("expected an error")
        };
        assert_eq!(err.code, CODE_INCOMPATIBLE_VERSION);
        assert_eq!(
            err.message,
            "Версии ProxySwitch не совпадают: служба поддерживает протокол 1, а клиент — 2. Переустановите ProxySwitch целиком."
        );
        assert!(
            decode_server(br#"{"v":2,"seq":1}"#)
                .unwrap_err()
                .contains("не совпадают")
        );
    }

    #[test]
    fn malformed_requests() {
        for body in [
            &b"not json"[..],
            &br#"{"id":3,"cmd":{"type":"getSnapshot"}}"#[..],
            &br#"{"v":1,"id":3,"cmd":{"type":"connect","mode":"turbo"}}"#[..],
        ] {
            let Outcome::Err(err) = decode_request(body).unwrap_err().outcome else {
                panic!()
            };
            assert_eq!(err.code, CODE_INVALID_REQUEST);
        }
    }

    #[test]
    fn admins_only_read() {
        let read = [
            Command::Hello {
                v: 1,
                no_events: false,
            },
            Command::GetSnapshot,
            Command::GetSettings,
        ];
        let write = [
            Command::Disconnect,
            Command::Connect {
                mode: ConnectMode::Normal,
            },
            Command::DeleteProfile {
                name: "Работа".into(),
                version: 2,
            },
            Command::Journal {
                event: ClientEvent::FeedbackMark,
            },
        ];
        for cmd in &read {
            assert!(
                cmd.permitted(Caller::Owner)
                    && cmd.permitted(Caller::Admin)
                    && !cmd.permitted(Caller::Other)
            );
        }
        for cmd in &write {
            assert!(
                cmd.permitted(Caller::Owner)
                    && !cmd.permitted(Caller::Admin)
                    && !cmd.permitted(Caller::Other)
            );
        }
    }

    #[test]
    fn debug_hides_passwords() {
        let cmd = Command::MigratePassword {
            value: Secret::new("test-пароль".into()),
        };
        assert!(!format!("{cmd:?}").contains("test-пароль"));
    }
}
