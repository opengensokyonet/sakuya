use core::{future::Pending, time::Duration};
use std::{env, fs};

use nitori_clock::MonotonicClock;
use nitori_hetero::List;
use sakuya_connection::connection_id::local::ConnectionIdGenerationError;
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

#[test]
fn a_preferred_address_that_is_not_offered_is_written_as_a_warning() {
    let dir = env::temp_dir().join(format!("sakuya_qlog_no_offer_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let config = QlogConfig {
        dir: Some(dir.clone()),
        clock: Some(ZeroClock),
    };
    let start = EventsStart {
        role: Role::Server,
        original_destination_connection_id: ConnectionId::try_from([0xab, 0xce].as_slice())
            .unwrap(),
    };
    let mut writer =
        <QlogWriter<List![Part], ZeroClock> as ConnectionEvents<Duration>>::new(&config, &start);
    writer.preferred_address_issue_failed(
        Duration::from_millis(1),
        ConnectionIdGenerationError::Exhausted,
    );
    drop(writer);

    let log = fs::read_to_string(dir.join("abce_server.sqlog")).unwrap();
    let _ = fs::remove_dir_all(&dir);
    assert!(log.contains(r#""name":"loglevel:warning""#), "{log}");
    assert!(
        log.contains("no preferred address is offered: connection ID generator exhausted"),
        "{log}"
    );
}

#[test]
fn a_retry_packet_is_written_as_received_without_its_token() {
    let dir = env::temp_dir().join(format!("sakuya_qlog_retry_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let config = QlogConfig {
        dir: Some(dir.clone()),
        clock: Some(ZeroClock),
    };
    let start = EventsStart {
        role: Role::Client,
        original_destination_connection_id: ConnectionId::try_from([0xab, 0xcf].as_slice())
            .unwrap(),
    };
    let mut writer =
        <QlogWriter<List![Part], ZeroClock> as ConnectionEvents<Duration>>::new(&config, &start);
    // version 1, a DCID of 1 byte, a SCID of 2, the token and the tag
    let mut packet = vec![0xf0, 0, 0, 0, 1, 1, 0xaa, 2, 0xbb, 0xcc];
    packet.extend_from_slice(b"secret");
    packet.extend_from_slice(&[0x99; 16]);
    writer.retry_received(Duration::from_millis(1), &packet);
    drop(writer);

    let log = fs::read_to_string(dir.join("abcf_client.sqlog")).unwrap();
    let _ = fs::remove_dir_all(&dir);
    assert!(
        log.ends_with(concat!(
            r#""name":"quic:packet_received","data":{"header":{"packet_type":"retry","#,
            r#""version":"00000001","dcil":1,"dcid":"aa","scil":2,"scid":"bbcc","#,
            r#""token":{"type":"retry","raw":{"length":6}}},"raw":{"length":32}}}"#,
            "\n"
        )),
        "{log}"
    );
}

#[test]
fn discarded_keys_report_only_known_triggers() {
    use sakuya_connection::v1::events::{EventInitiator, KeyChange};
    let dir = env::temp_dir().join(format!("sakuya_qlog_keys_{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let config = QlogConfig {
        dir: Some(dir.clone()),
        clock: Some(ZeroClock),
    };
    let start = EventsStart {
        role: Role::Client,
        original_destination_connection_id: ConnectionId::try_from([0xaa].as_slice()).unwrap(),
    };
    let mut writer =
        <QlogWriter<List![Part], ZeroClock> as ConnectionEvents<Duration>>::new(&config, &start);
    let mut key = KeyChange::new(EncryptionLevel::OneRtt, Role::Server);
    writer.key_discarded(Duration::ZERO, key);
    key.key_phase = Some(0);
    writer.key_discarded(Duration::ZERO, key);
    for (generation, trigger) in [(1, EventInitiator::Remote), (2, EventInitiator::Local)] {
        key.key_phase = Some(generation);
        writer.key_updated(
            Duration::ZERO,
            KeyChange {
                trigger: Some(trigger),
                ..key
            },
        );
        writer.key_discarded(Duration::ZERO, key);
    }
    drop(writer);
    let log = fs::read_to_string(dir.join("aa_client.sqlog")).unwrap();
    fs::remove_dir_all(dir).unwrap();
    let mut events = log.lines().filter(|line| line.contains("quic:key_"));
    let unknown = events.next().unwrap();
    assert!(unknown.contains("quic:key_discarded"));
    assert!(!unknown.contains(r#""trigger""#), "{unknown}");
    assert!(!unknown.contains(r#""key_phase""#), "{unknown}");
    for (name, generation, trigger) in [
        ("discarded", 0, Some("tls")),
        ("updated", 1, Some("remote_update")),
        ("discarded", 1, None),
        ("updated", 2, Some("local_update")),
        ("discarded", 2, None),
    ] {
        let event = events.next().unwrap();
        assert!(event.contains(&format!("quic:key_{name}")));
        assert!(event.contains(&format!(r#""key_phase":{generation}"#)));
        match trigger {
            Some(value) => assert!(event.contains(&format!(r#""trigger":"{value}""#))),
            None => assert!(!event.contains("\"trigger\""), "{event}"),
        }
    }
    assert!(events.next().is_none());
}

#[test]
fn incomplete_frame_type_keeps_the_prefix_and_packet_lengths() {
    let dir = env::temp_dir().join(format!("sakuya_qlog_prefix_{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let config = QlogConfig {
        dir: Some(dir.clone()),
        clock: Some(ZeroClock),
    };
    let start = EventsStart {
        role: Role::Client,
        original_destination_connection_id: ConnectionId::try_from([0xab].as_slice()).unwrap(),
    };
    let mut writer =
        <QlogWriter<List![Part], ZeroClock> as ConnectionEvents<Duration>>::new(&config, &start);
    writer.packet_received(
        Duration::ZERO,
        &PlainPacket {
            level: EncryptionLevel::OneRtt,
            number: 1,
            bytes: &[0x40, 1, 1, 0x40],
            header_len: 2,
            wire_len: 20,
            pmtu_probe: false,
        },
    );
    drop(writer);
    let log = fs::read_to_string(dir.join("ab_client.sqlog")).unwrap();
    fs::remove_dir_all(dir).unwrap();
    assert!(
        log.contains(r#""frames":[{"frame_type":"ping"}],"raw":{"length":20,"payload_length":2}"#),
        "{log}"
    );
}
