use core::{fmt, future::Pending, time::Duration};
use std::{env, fs};

use nitori_clock::MonotonicClock;
use nitori_hetero::List;
use sakuya_connection::v1::{
    Part,
    events::{ConnectionEvents, EventsStart, PacketEvents, PlainPacket},
};
use sakuya_wire_v1::{connection_id::ConnectionId, encryption_level::EncryptionLevel, role::Role};

use crate::{QlogConfig, QlogWriter};

#[derive(Clone)]
struct ZeroClock;

impl MonotonicClock for ZeroClock {
    type Instant = Duration;
    type Sleep = Pending<()>;

    fn now(&self) -> Duration {
        Duration::ZERO
    }

    fn checked_add(&self, at: Duration, by: Duration) -> Option<Duration> {
        at.checked_add(by)
    }

    fn sleep_until(&self, _: Duration) -> Self::Sleep {
        core::future::pending()
    }

    fn timer_granularity(&self) -> Duration {
        Duration::ZERO
    }
}

#[derive(Debug)]
struct InnerError;

impl fmt::Display for InnerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ticket table is full")
    }
}

impl core::error::Error for InnerError {}

#[derive(Debug)]
struct OuterError(InnerError);

impl fmt::Display for OuterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ticket sealing failed")
    }
}

impl core::error::Error for OuterError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        Some(&self.0)
    }
}

#[test]
fn session_ticket_issue_failed_writes_warning_with_source_chain() {
    let dir = env::temp_dir().join(format!(
        "sakuya_qlog_ticket_issue_failed_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let odcid = ConnectionId::try_from([0x12, 0x34].as_slice()).unwrap();
    let config = QlogConfig {
        dir: Some(dir.clone()),
        clock: Some(ZeroClock),
    };
    let start = EventsStart {
        role: Role::Server,
        original_destination_connection_id: odcid,
    };
    let mut writer =
        <QlogWriter<List![Part], ZeroClock> as ConnectionEvents<Duration>>::new(&config, &start);
    writer.session_ticket_issue_failed(Duration::ZERO, &OuterError(InnerError));
    drop(writer);

    let log = fs::read_to_string(dir.join("1234_server.sqlog")).unwrap();
    let _ = fs::remove_dir_all(&dir);

    assert!(log.contains(r#""name":"loglevel:warning""#), "{log}");
    assert!(
        log.contains(
            r#""message":"session ticket issue failed: ticket sealing failed: ticket table is full""#
        ),
        "{log}"
    );
}

#[test]
fn packet_sent_writes_packet_sent_and_transport_to_network_data_moved() {
    let dir = env::temp_dir().join(format!("sakuya_qlog_packet_sent_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let odcid = ConnectionId::try_from([0xab, 0xcd].as_slice()).unwrap();
    let config = QlogConfig {
        dir: Some(dir.clone()),
        clock: Some(ZeroClock),
    };
    let start = EventsStart {
        role: Role::Client,
        original_destination_connection_id: odcid,
    };
    let mut writer =
        <QlogWriter<List![Part], ZeroClock> as ConnectionEvents<Duration>>::new(&config, &start);
    // 1-RTT header (1-byte PN=1) + STREAM frame (0x08, stream_id=0, data=b"hi").
    let bytes = [0x40, 0x01, 0x08, 0x00, b'h', b'i'];
    writer.packet_sent(
        Duration::from_millis(42),
        &PlainPacket {
            level: EncryptionLevel::OneRtt,
            number: 1,
            bytes: &bytes,
            header_len: 2,
            wire_len: bytes.len() + 16,
            pmtu_probe: false,
        },
    );
    drop(writer);

    let log = fs::read_to_string(dir.join("abcd_client.sqlog")).unwrap();
    let _ = fs::remove_dir_all(&dir);

    assert!(log.contains(r#""name":"quic:packet_sent""#), "{log}");
    assert!(log.contains(r#""name":"quic:stream_data_moved""#), "{log}");
    assert!(
        log.contains(r#""from":"transport","to":"network""#),
        "{log}"
    );
}
