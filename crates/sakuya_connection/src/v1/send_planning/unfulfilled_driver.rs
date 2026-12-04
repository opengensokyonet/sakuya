//! Return intents that a planner releases when its link path changes role or ends.

use core::marker::PhantomData;

use nitori_driver::{
    capability::{Capability, Contribute, EachRun},
    id::Numbered,
    need::{At, Cap, Fire, Members, Mut, Pos, SequentialNeeds, Under, View},
    nitori_hetero::{
        List, list_pat,
        sum::{Sum4, Sum7},
    },
    react::Reaction,
};
use sakuya_stream_sets::resets::{StreamResetsOf, StreamResetsOfParts};
use sakuya_stream_v1::send_options::destination::Unfulfilled;
use sakuya_wire::parts::{Alternative, get};

use crate::{
    error::ConnectionErrorsOf,
    part::PartPosition,
    send_strategy::{SendIntentsOf, SendStrategyTypes},
    v1::{
        Choices, CloseCauseOf, Part, SendParametersOf, StreamSetFamilyOf,
        component_events::SendIntentsChanged,
        confirmation::HandshakeConfirmation,
        send::{SendIntents, SendTypes},
        streams::{
            StreamSet, StreamsOf,
            native_set::{DriverStreamSetOf, StreamSetPositions},
            send::StreamIntent,
        },
    },
};

use super::{
    ComponentPublishing, HostSendStrategyTypes, PublisherOf, SendStrategyPublisher,
    StrategyPublisherFor, link_path_driver::SendIntentsUnfulfilled,
};

/// Contributions that return an ended intent to the part that owns it.
#[doc(hidden)]
#[derive(Numbered)]
pub struct EndedIntentFeedback;

/// Short loans for the parts of a native composition.
#[doc(hidden)]
pub trait ReturnEndedIntents<J>: Capability {
    fn return_intent<I: Pos>(loan: &mut Self::Object<'_, I>, intent: &J);
}

type ReturnIntentTypes<T, P, F> = fn() -> (T, P, F);

/// Return the intents in the order in which the planner released them.
#[doc(hidden)]
pub struct ReturnUnfulfilledIntents<T, P, F>(PhantomData<ReturnIntentTypes<T, P, F>>);

#[nitori_driver::export_needs(export)]
impl<T, P, F> Reaction<SendIntentsUnfulfilled<T, P>> for ReturnUnfulfilledIntents<T, P, F>
where
    T: Choices,
    P: SendIntentsOf<SendIntents: 'static> + 'static,
    SendTypes<T, P>: SendStrategyTypes<SendIntents = P::SendIntents>,
    F: ReturnEndedIntents<P::SendIntents>,
{
    type Needs = Cap<F>;

    fn run<I: Pos>(mut needs: View<'_, Self::Needs, I>, intents: &[P::SendIntents]) {
        for intent in intents {
            F::return_intent::<I::Inner>(&mut needs, intent);
        }
    }
}

/// Return stream and flow-control intents to the established stream set.
#[doc(hidden)]
pub struct ReturnV1EndedIntent<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Contribute<EndedIntentFeedback> for ReturnV1EndedIntent<T, P>
where
    T: Choices,
    P: ConnectionErrorsOf + StreamResetsOf + StreamSetPositions + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: 'static,
    StreamsOf<T, P>: 'static,
{
    type Needs = SequentialNeeds<
        List![
            List![
                Under<HandshakeConfirmation, Mut<DriverStreamSetOf<T, P>>>,
                Mut<SendStrategyPublisher<PublisherOf<T, P>>>,
            ],
            At<HandshakeConfirmation, Fire<SendIntentsChanged>>,
        ],
    >;
}

impl<T, P> EachRun<EndedIntentFeedback, &P::SendIntents> for ReturnV1EndedIntent<T, P>
where
    T: Choices,
    P: ConnectionErrorsOf
        + StreamResetsOf
        + StreamSetPositions
        + PartPosition<Part>
        + SendIntentsOf<SendIntents: Alternative<SendIntents, <P as PartPosition<Part>>::Index>>
        + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
    StreamsOf<T, P>: StreamSet<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            StreamResetsOfParts<P>,
            SendParameters = SendParametersOf<T>,
        > + 'static,
{
    fn each_run<I: Pos>(needs: View<'_, Self::Needs, I>, intent: &mut &P::SendIntents) {
        // The other v1 frame sources have no unfulfilled-intent work.
        let Some(Sum4::Next(Sum7::V1(stream))) =
            get::<SendIntents, <P as PartPosition<Part>>::Index, _>(*intent)
        else {
            return;
        };
        let (changed, notify) = needs.next(|list_pat![mut sets, publisher]| {
            let Some((_, set)) = sets.iter_mut().next() else {
                return false;
            };
            set.streams_mut().on_intent_unfulfilled::<P::Intent, _>(
                publisher.publisher_mut(),
                stream.key(),
                Unfulfilled::Ended,
            );
            publisher.take_changed().is_some()
        });
        if changed {
            notify.next(|mut firing| firing.fire(()));
        }
    }
}
