//! qlog's parts, each standing for a part of a connection: how the frames
//! and the shared events of that part are written ([`QlogPart`]), and of
//! a list of parts ([`QlogParts`]).

use nitori_hetero::{
    list::{FullList, List0, List1, List2, List3, List4, List5, List6, List7},
    sum::{FullSum, Sum0, Sum1, Sum2, Sum3, Sum4, Sum5, Sum6, Sum7},
};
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
/// extension, as `sakuya_qlog_datagram::Part`.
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

impl QlogParts for List0 {
    type Connection = List0;

    fn write_run(run: &Sum0, _: &mut ArrayWriter<'_>) {
        match *run {}
    }

    fn carried_data(run: &Sum0) -> Option<CarriedData> {
        match *run {}
    }

    fn shared_event_name(event: &Sum0) -> &'static str {
        match *event {}
    }

    fn write_shared_event(event: &Sum0, _: &mut ObjectWriter<'_>) {
        match *event {}
    }
}

macro_rules! qlog_parts {
    ($list:ident, $sum:ident; $(($part:ident, $variant:ident))+) => {
        impl<$($part: QlogPart,)+ R> QlogParts for $list<$($part,)+ R>
        where
            R: FullList + QlogParts<Connection: FullList>,
            for<'a> <R::Connection as FrameSet>::Run<&'a [u8]>: FullSum,
            PartEventsOf<R::Connection>: FullSum,
            $list<$($part::Connection,)+ R::Connection>: for<'a> FrameSet<
                Run<&'a [u8]> = $sum<
                    $(<$part::Connection as FrameSetPart>::Run<&'a [u8]>,)+
                    <R::Connection as FrameSet>::Run<&'a [u8]>,
                >,
            > + SharedEventsOfParts<
                PartEvents = $sum<
                    $(<$part::Connection as SharedEventsPart>::SharedEvent,)+
                    PartEventsOf<R::Connection>,
                >,
            >,
        {
            type Connection = $list<$($part::Connection,)+ R::Connection>;

            fn write_run(
                run: &<Self::Connection as FrameSet>::Run<&[u8]>,
                frames: &mut ArrayWriter<'_>,
            ) {
                match run {
                    $($sum::$variant(run) => $part::write_run(run, frames),)+
                    $sum::Next(run) => R::write_run(run, frames),
                }
            }

            fn carried_data(run: &<Self::Connection as FrameSet>::Run<&[u8]>) -> Option<CarriedData> {
                match run {
                    $($sum::$variant(run) => $part::carried_data(run),)+
                    $sum::Next(run) => R::carried_data(run),
                }
            }

            fn shared_event_name(event: &PartEventsOf<Self::Connection>) -> &'static str {
                match event {
                    $($sum::$variant(event) => $part::shared_event_name(event),)+
                    $sum::Next(event) => R::shared_event_name(event),
                }
            }

            fn write_shared_event(event: &PartEventsOf<Self::Connection>, data: &mut ObjectWriter<'_>) {
                match event {
                    $($sum::$variant(event) => $part::write_shared_event(event, data),)+
                    $sum::Next(event) => R::write_shared_event(event, data),
                }
            }
        }
    };
}

qlog_parts!(List1, Sum1; (A, V0));
qlog_parts!(List2, Sum2; (A, V0) (B, V1));
qlog_parts!(List3, Sum3; (A, V0) (B, V1) (C, V2));
qlog_parts!(List4, Sum4; (A, V0) (B, V1) (C, V2) (D, V3));
qlog_parts!(List5, Sum5; (A, V0) (B, V1) (C, V2) (D, V3) (E, V4));
qlog_parts!(List6, Sum6; (A, V0) (B, V1) (C, V2) (D, V3) (E, V4) (F, V5));
qlog_parts!(List7, Sum7; (A, V0) (B, V1) (C, V2) (D, V3) (E, V4) (F, V5) (G, V6));
