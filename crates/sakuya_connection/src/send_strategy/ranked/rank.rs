use super::*;

// ---- ranks ----

/// The ranks of content, first to last.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SendPriority {
    /// ACK frames.
    Acknowledgment,
    /// PATH_CHALLENGE and PATH_RESPONSE frames. Their datagram is expanded
    /// to 1200 bytes, unless the anti-amplification limit allows less (RFC
    /// 9000 §8.2.1, §8.2.2), so they go once the congestion window and
    /// pacing have room for that; for a PATH_CHALLENGE, the window without
    /// the bytes that came along with the recovery layer, with a limit on
    /// what goes past the whole window that way
    /// ([`DatagramLimits::path_challenge_window_left`]).
    PathValidation,
    /// CRYPTO and HANDSHAKE_DONE frames.
    Handshake,
    /// Flow control updates and other control frames.
    Control,
    /// Path MTU probes.
    PathMtuProbe,
    /// STREAM and DATAGRAM frames.
    ApplicationData,
}

/// Where content ranks, and whether, when it does not fit, it keeps
/// content ranked after it out of the datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SendRank {
    /// Its rank.
    pub priority: SendPriority,
    /// Whether it holds its place when it does not fit.
    pub holds_place: bool,
}

/// What [`RankedSendStrategy`] needs of an intent: its rank. The parts
/// implement it for their intents; a sum of intents ranks as the one it
/// holds.
pub trait RankedIntent {
    /// Where the intent ranks. The strategy reads it as it takes the intent
    /// in: it stays the same while the intent is published, and so do the
    /// answers of the other methods but [`ready_len`](Self::ready_len).
    fn rank(&self) -> SendRank;

    /// How urgent the intent is among application data
    /// ([`SendPriority::ApplicationData`]): a smaller urgency goes first.
    /// Other ranks do not read it. The default urgency of RFC 9218 unless
    /// the intent gives its own.
    fn urgency(&self) -> Urgency {
        Urgency::default()
    }

    /// Whether this intent supplies STREAM frames. An ordinary 1-RTT
    /// STREAM may ride with other content while pacing or the congestion
    /// window holds back the rest of the datagram it could otherwise open.
    /// Such an intent is application data in flight that does not hold its
    /// place, goes in 0-RTT and 1-RTT packets, and its least room is that of
    /// a STREAM frame with one byte of data or none, which every datagram of
    /// 1200 bytes has.
    fn is_stream(&self) -> bool {
        false
    }

    /// How many bytes the frame source of this intent could write in one
    /// supply if the room allowed, as its holder counted them when it
    /// published or last changed it; 0 by default.
    ///
    /// The ranked strategy reads it only for an ordinary 1-RTT STREAM:
    /// while the congestion window leaves less than a full datagram, bytes
    /// are in flight and no probe permit is held, a STREAM whose count is
    /// more than the datagram the window leaves could carry does not open
    /// a new datagram. An intent that leaves it at 0 never waits so. For
    /// an intent with a ticket, publishing takes it from the intent, and
    /// the holder changes it through its ticket
    /// ([`IntentTicketChanges::set_ready_len`],
    /// [`IntentTicketResize::set_ready_len`]) without waking a planner.
    fn ready_len(&self) -> usize {
        0
    }

    /// Whether the intent stays after a supply that wrote something: the
    /// strategy does not consume it, and its frame source, which may have
    /// written part of what it wants, resizes or withdraws it under its own
    /// lock before the supply returns. An intent that stays is planned again
    /// by the least room its ticket gives then. By default an intent is
    /// consumed by the first supply that writes anything.
    fn stays_after_writing(&self) -> bool {
        false
    }

    /// The size of the whole datagram the intent goes in, if it is one of
    /// exactly that size, as a path MTU probe's
    /// ([`SendPriority::PathMtuProbe`]): it then leads its datagram, goes
    /// only when the link path can send a datagram of that size now
    /// ([`DatagramLimits::pmtu_probe_capacity`]), and nothing is planned
    /// after it. Other ranks do not read it. By default an intent takes
    /// what room the datagram has.
    fn exact_datagram_size(&self) -> Option<usize> {
        None
    }
}

macro_rules! ranked_intent_sum {
    (empty $sum:path) => {
        impl RankedIntent for $sum {
            fn rank(&self) -> SendRank {
                match *self {}
            }

            fn urgency(&self) -> Urgency {
                match *self {}
            }

            fn stays_after_writing(&self) -> bool {
                match *self {}
            }

            fn exact_datagram_size(&self) -> Option<usize> {
                match *self {}
            }
        }

    };
    (segment $root:tt::sum::$sum:ident; $rest:ident $tail:ident;
        $(($item:ident $binding:ident $variant:ident))+
    ) => {
        impl<$($item: RankedIntent,)+ $rest: sakuya_wire::parts::FullSum + RankedIntent>
            RankedIntent for $root::sum::$sum<$($item,)+ $rest>
        {
            fn rank(&self) -> SendRank {
                match self {
                    $(Self::$variant(intent) => intent.rank(),)+
                    Self::Next(rest) => rest.rank(),
                }
            }

            fn urgency(&self) -> Urgency {
                match self {
                    $(Self::$variant(intent) => intent.urgency(),)+
                    Self::Next(rest) => rest.urgency(),
                }
            }

            fn is_stream(&self) -> bool {
                match self {
                    $(Self::$variant(intent) => intent.is_stream(),)+
                    Self::Next(rest) => rest.is_stream(),
                }
            }

            fn ready_len(&self) -> usize {
                match self {
                    $(Self::$variant(intent) => intent.ready_len(),)+
                    Self::Next(rest) => rest.ready_len(),
                }
            }

            fn stays_after_writing(&self) -> bool {
                match self {
                    $(Self::$variant(intent) => intent.stays_after_writing(),)+
                    Self::Next(rest) => rest.stays_after_writing(),
                }
            }

            fn exact_datagram_size(&self) -> Option<usize> {
                match self {
                    $(Self::$variant(intent) => intent.exact_datagram_size(),)+
                    Self::Next(rest) => rest.exact_datagram_size(),
                }
            }
        }
    };
}

sakuya_wire::parts::for_sum_shapes!(ranked_intent_sum);
