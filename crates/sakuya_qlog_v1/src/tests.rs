use core::{fmt, future::Pending, time::Duration};
use std::{env, fs};

use nitori_clock::MonotonicClock;
use nitori_hetero::List;
use sakuya_connection::v1::{
    Part,
    events::{ConnectionEvents, EventsStart},
};
use sakuya_wire_v1::{connection_id::ConnectionId, role::Role};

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
