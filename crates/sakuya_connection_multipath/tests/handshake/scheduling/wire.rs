//! The client against the real server of the claim-cap fixture, with a
//! path one of its own: the network between them drops what a test cuts
//! on path one, and the datagrams the client sent are kept with what
//! they carry.

use super::*;
use crate::{
    claim_cap::fixture::ExtParts,
    fixtures::ready,
    path_status::{Net, Sent},
};
use core::{
    marker::PhantomData,
    pin::Pin,
    task::{Context, Poll, Waker},
    time::Duration,
};
use nitori_driver::nitori_hetero::sum::Sum3;

/// One datagram the client sent.
#[derive(Debug)]
pub(super) struct Flight {
    pub(super) at: Duration,
    pub(super) on_path_one: bool,
    /// Whether the network took it to the server.
    pub(super) delivered: bool,
    pub(super) stream: Vec<(StreamId, Range<u64>)>,
}

/// The network between the client and the server: what it cuts on path
/// one, in each direction, and what the client sent.
pub(super) struct Wire {
    pub(super) net: Net,
    /// Path one drops what the client sends.
    pub(super) cut_to_server: bool,
    /// Path one drops what the server sends.
    pub(super) cut_to_client: bool,
    /// Path zero drops what the client sends.
    pub(super) cut_zero_to_server: bool,
    /// Path zero drops what the server sends.
    pub(super) cut_zero_to_client: bool,
    pub(super) log: Vec<Flight>,
}

impl Wire {
    /// The connection with path one open.
    pub(super) fn open() -> Self {
        Self {
            net: Net::open(),
            cut_to_server: false,
            cut_to_client: false,
            cut_zero_to_server: false,
            cut_zero_to_client: false,
            log: Vec::new(),
        }
    }

    /// The connection with path one open and path zero marked as backup by
    /// the client, the status delivered.
    pub(super) fn with_path_zero_as_backup() -> Self {
        let mut wire = Self::open();
        wire.net
            .client
            .set_path_status(PathId::ZERO, PathStatus::Backup)
            .unwrap();
        wire.run(50);
        wire.log.clear();
        wire
    }

    pub(super) fn step(&mut self) {
        advance_to(common::now() + ms(1));
        let before = common::events::sent_details(Role::Client).len();
        let sent: Vec<Sent> = self.net.poll_client();
        let details = common::events::sent_details(Role::Client);
        assert_eq!(details.len() - before, sent.len(), "a packet a datagram");
        for (sent, detail) in sent.into_iter().zip(&details[before..]) {
            let mut stream = Vec::new();
            for frame in Frames::new(&detail.3[..], PhantomData::<ExtParts>) {
                if let Sum3::V0(FrameRun::Stream(frame)) = frame.unwrap()
                    && !frame.data().is_empty()
                {
                    let start = frame.data_offset().get();
                    let end = start + frame.data().len() as u64;
                    stream.push((frame.stream_id().get(), start..end));
                }
            }
            let delivered = !if sent.on_path_one {
                self.cut_to_server
            } else {
                self.cut_zero_to_server
            };
            self.log.push(Flight {
                at: common::now(),
                on_path_one: sent.on_path_one,
                delivered,
                stream,
            });
            if delivered {
                self.net
                    .pair
                    .server_routing
                    .deliver(sent.datagram, &sent.target);
            }
        }
        for sent in self.net.poll_server() {
            let cut = if sent.on_path_one {
                self.cut_to_client
            } else {
                self.cut_zero_to_client
            };
            if !cut {
                self.net
                    .pair
                    .client_routing
                    .deliver(sent.datagram, &sent.target);
            }
        }
    }

    pub(super) fn run(&mut self, milliseconds: u64) {
        for _ in 0..milliseconds {
            self.step();
        }
    }

    /// Open a stream and queue `len` bytes on it; the streams stay open
    /// while the returned value lives.
    #[must_use]
    pub(super) fn queue_stream(&self, len: usize) -> impl Sized + use<> {
        let layer = ready(self.net.client.established()).expect("the handshake completed");
        let (mut writer, reader) = layer.try_open_bi().expect("the peer grants streams");
        let data = vec![7; len];
        let mut input = &data[..];
        let written = Pin::new(&mut writer).poll_write(
            &mut Context::from_waker(Waker::noop()),
            &mut input,
            &(),
        );
        assert!(matches!(written, Poll::Ready(Ok(_))), "{written:?}");
        assert!(input.is_empty(), "the stream takes all {len} bytes");
        (layer, writer, reader)
    }

    /// The datagrams the client sent from the `from`th on, with the stream
    /// data of `id` in them: `(at, on path one, delivered, ranges)`.
    pub(super) fn of_stream(&self, from: usize, id: StreamId) -> Vec<(&Flight, Vec<Range<u64>>)> {
        self.log[from..]
            .iter()
            .map(|flight| {
                let ranges = flight
                    .stream
                    .iter()
                    .filter(|(stream, _)| *stream == id)
                    .map(|(_, range)| range.clone())
                    .collect();
                (flight, ranges)
            })
            .filter(|(_, ranges): &(&Flight, Vec<Range<u64>>)| !ranges.is_empty())
            .collect()
    }
}
