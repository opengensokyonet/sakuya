use super::*;

/// Bring the intent kept in `slot` to `wanted`, the intent due now if any:
/// publish one through `publish` where there is none, resize it and set
/// how much one supply could write where only those changed, publish it
/// again where its parameters changed, and withdraw it where nothing is
/// due. `publish` is the set's intake, or the strategy's publisher placed
/// for the stream intents: the logic is the same over either.
pub(in crate::v1::streams) fn sync_ticket<K, P, H>(
    slot: &mut Option<Ticketed<K, P>>,
    wanted: Option<StreamIntent<P>>,
    publish: &mut H,
) where
    P: Clone + PartialEq,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
{
    crate::shared::writer_wakes::isolate(|| {
        let wanted = match (&mut *slot, wanted) {
            (None, None) => return,
            // most often: changed where it is, as an intent is large to move
            (Some(kept), Some(wanted)) if same_but_for_room(&kept.intent, &wanted) => {
                if kept.intent.min_lengths() != wanted.min_lengths() {
                    publish.resize(&mut kept.ticket, wanted.min_lengths());
                }
                let ready_len = ready_len_of(&wanted);
                if ready_len_of(&kept.intent) != ready_len {
                    publish.set_ready_len(&mut kept.ticket, ready_len);
                }
                kept.intent = wanted;
                return;
            }
            (_, wanted) => wanted,
        };
        if let Some(kept) = slot.take() {
            crate::shared::writer_wakes::isolate(|| publish.withdraw(kept.ticket));
        }
        *slot = wanted.map(|wanted| Ticketed {
            ticket: publish.publish_to(wanted.clone(), AnyActiveLinkPath),
            intent: wanted,
        });
    });
}

/// Whether `kept` and `wanted` are the same intent but for the room they
/// need and, for STREAM, how much one supply could write: the same key
/// and, for STREAM, the same parameters.
pub(in crate::v1::streams) fn same_but_for_room<P: PartialEq>(
    kept: &StreamIntent<P>,
    wanted: &StreamIntent<P>,
) -> bool {
    match (kept, wanted) {
        (
            StreamIntent::Stream {
                stream_id: kept_id,
                parameters: kept_parameters,
                ..
            },
            StreamIntent::Stream {
                stream_id: wanted_id,
                parameters: wanted_parameters,
                ..
            },
        ) => kept_id == wanted_id && kept_parameters == wanted_parameters,
        _ => kept.key() == wanted.key(),
    }
}

/// How many bytes one supply of `intent` could write: a STREAM's ready
/// length, 0 for the other frames.
pub(super) fn ready_len_of<P>(intent: &StreamIntent<P>) -> usize {
    match intent {
        StreamIntent::Stream { ready_len, .. } => *ready_len,
        _ => 0,
    }
}

/// Withdraw the intent kept in `slot`, if any, through `publish`: the
/// strategy ended it, and withdrawing what it ended changes nothing more.
pub(in crate::v1::streams) fn forget_ticket<K, P, H>(
    slot: &mut Option<Ticketed<K, P>>,
    publish: &mut H,
) where
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
{
    if let Some(kept) = slot.take() {
        crate::shared::writer_wakes::isolate(|| publish.withdraw(kept.ticket));
    }
}

/// The frame of the intent kept in `slot` was written: the plan that gave
/// it consumes the intent, and its ticket goes through `publish` without
/// withdrawing it.
pub(in crate::v1::streams) fn release_ticket<K, P, H>(
    slot: &mut Option<Ticketed<K, P>>,
    publish: &mut H,
) where
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
{
    if let Some(kept) = slot.take() {
        publish.release_written(kept.ticket);
    }
}

/// Write `frame` into `packet` with `summary`; whether it fitted.
pub(in crate::v1::streams) fn write_frame<W, F, S, Q, Idx>(
    packet: &mut OpenPacket<W, InFlightClass, Q>,
    frame: F,
    summary: S,
) -> bool
where
    W: PacketWriting,
    F: DelimitedFrame<Class = InFlightClass>,
    SummaryOf<W>: InjectSummary<S, Idx>,
{
    packet
        .write_frame(frame, <SummaryOf<W>>::inject_summary(summary))
        .is_ok()
}
