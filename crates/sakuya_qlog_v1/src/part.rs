//! qlog's parts, each standing for a part of a connection: how the frames
//! and the shared events of that part are written ([`QlogPart`]), and of
//! a list of parts ([`QlogParts`]).

use nitori_hetero::{for_list_sum_shapes, list::FullList, sum::FullSum};
use sakuya_connection::v1::events::{PartEventsOf, SharedEventsOfParts, SharedEventsPart};
use sakuya_wire_v1::{
    frame::set::{FrameSet, FrameSetPart},
    stream_id::StreamId,
};

use crate::json::{ArrayWriter, ObjectWriter};

/// The application data a frame carries, which moves between the transport
/// and the network with its packet (quic-events §5.15, §5.16).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CarriedData {
    /// Data of a stream, as a STREAM frame carries it.
    Stream {
        /// The stream.
        stream_id: StreamId,
        /// Where in the stream the data starts.
        offset: u64,
        /// How many bytes.
        length: u64,
    },
    /// The payload of a datagram, as a DATAGRAM frame carries it.
    Datagram {
        /// How many bytes.
        length: u64,
    },
}

/// A part of qlog's writer: how the frames of the part of a connection it
/// stands for ([`Connection`](Self::Connection)) are written as qlog's
/// frame objects (quic-events §8.13), and its own shared events as qlog's
/// events.
///
/// The part of the connection reads its frames ([`FrameSetPart`]) and
/// gives the type of its events ([`SharedEventsPart`]); its runs are read
/// again from the plaintext of a packet, a byte slice. Version 1 is its
/// own part of qlog's writer; an extension's is in the package of the
/// extension, as `sakuya_connection_datagram::qlog::Part`.
pub trait QlogPart {
    /// The part of the connection.
    type Connection: FrameSetPart + SharedEventsPart;

    /// Writes the frames of `run` into `frames`, one object each.
    fn write_run(
        run: &<Self::Connection as FrameSetPart>::Run<&[u8]>,
        frames: &mut ArrayWriter<'_>,
    );

    /// The application data `run` carries, if any; by default none.
    fn carried_data(run: &<Self::Connection as FrameSetPart>::Run<&[u8]>) -> Option<CarriedData> {
        let _ = run;
        None
    }

    /// qlog's name of the event `event`, one of the part's own.
    fn shared_event_name(
        event: &<Self::Connection as SharedEventsPart>::SharedEvent,
    ) -> &'static str;

    /// Writes the data of `event` into `data`.
    fn write_shared_event(
        event: &<Self::Connection as SharedEventsPart>::SharedEvent,
        data: &mut ObjectWriter<'_>,
    );
}

/// How the frames and the shared events of the list of parts of a
/// connection a list of qlog's parts stands for are written
/// ([`Connection`](Self::Connection)): as the part each run, or each
/// event, belongs to writes it.
pub trait QlogParts {
    /// The list of parts of the connection, in the order of the list.
    type Connection: FrameSet + SharedEventsOfParts;

    /// Writes the frames of `run` into `frames`, one object each.
    fn write_run(run: &<Self::Connection as FrameSet>::Run<&[u8]>, frames: &mut ArrayWriter<'_>);

    /// The application data `run` carries, if any.
    fn carried_data(run: &<Self::Connection as FrameSet>::Run<&[u8]>) -> Option<CarriedData>;

    /// qlog's name of the event `event`, one of a part's own.
    fn shared_event_name(event: &PartEventsOf<Self::Connection>) -> &'static str;

    /// Writes the data of `event` into `data`.
    fn write_shared_event(event: &PartEventsOf<Self::Connection>, data: &mut ObjectWriter<'_>);
}

macro_rules! qlog_parts {
    (empty $empty_list:path, $empty_sum:path) => {
        impl QlogParts for $empty_list {
            type Connection = $empty_list;

            fn write_run(run: &$empty_sum, _: &mut ArrayWriter<'_>) {
                match *run {}
            }

            fn carried_data(run: &$empty_sum) -> Option<CarriedData> {
                match *run {}
            }

            fn shared_event_name(event: &$empty_sum) -> &'static str {
                match *event {}
            }

            fn write_shared_event(event: &$empty_sum, _: &mut ObjectWriter<'_>) {
                match *event {}
            }
        }
    };
    (segment $klist:ident::list::$list:ident, $ksum:ident::sum::$sum:ident;
        $r:ident $tail:ident, $s:ident $next:ident;
        $(($part:ident $st:ident $val:ident $variant:ident $idx:literal))+
    ) => {
        impl<$($part: QlogPart,)+ $r> QlogParts for $klist::list::$list<$($part,)+ $r>
        where
            $r: FullList + QlogParts<Connection: FullList>,
            for<'a> <$r::Connection as FrameSet>::Run<&'a [u8]>: FullSum,
            PartEventsOf<$r::Connection>: FullSum,
            $klist::list::$list<$($part::Connection,)+ $r::Connection>: for<'a> FrameSet<
                Run<&'a [u8]> = $ksum::sum::$sum<
                    $(<$part::Connection as FrameSetPart>::Run<&'a [u8]>,)+
                    <$r::Connection as FrameSet>::Run<&'a [u8]>,
                >,
            > + SharedEventsOfParts<
                PartEvents = $ksum::sum::$sum<
                    $(<$part::Connection as SharedEventsPart>::SharedEvent,)+
                    PartEventsOf<$r::Connection>,
                >,
            >,
        {
            type Connection = $klist::list::$list<$($part::Connection,)+ $r::Connection>;

            fn write_run(
                run: &<Self::Connection as FrameSet>::Run<&[u8]>,
                frames: &mut ArrayWriter<'_>,
            ) {
                match run {
                    $($ksum::sum::$sum::$variant(run) => $part::write_run(run, frames),)+
                    $ksum::sum::$sum::$next(run) => $r::write_run(run, frames),
                }
            }

            fn carried_data(run: &<Self::Connection as FrameSet>::Run<&[u8]>) -> Option<CarriedData> {
                match run {
                    $($ksum::sum::$sum::$variant(run) => $part::carried_data(run),)+
                    $ksum::sum::$sum::$next(run) => $r::carried_data(run),
                }
            }

            fn shared_event_name(event: &PartEventsOf<Self::Connection>) -> &'static str {
                match event {
                    $($ksum::sum::$sum::$variant(event) => $part::shared_event_name(event),)+
                    $ksum::sum::$sum::$next(event) => $r::shared_event_name(event),
                }
            }

            fn write_shared_event(event: &PartEventsOf<Self::Connection>, data: &mut ObjectWriter<'_>) {
                match event {
                    $($ksum::sum::$sum::$variant(event) => $part::write_shared_event(event, data),)+
                    $ksum::sum::$sum::$next(event) => $r::write_shared_event(event, data),
                }
            }
        }
    };
}

for_list_sum_shapes!(qlog_parts);
