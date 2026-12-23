//! Move one component to the next layer or prepare a new one.

use super::Participant;
use crate::{
    error::ConnectionErrorsOf,
    protocol::StreamResetsOfParts,
    send_strategy::SendIntent,
    v1::{
        Choices, CloseCauseOf, SendParametersOf,
        send::SendTypes,
        send_planning::{
            ComponentIntake, ComponentPublishing, HostSendStrategyTypes, PublisherOf,
            SendStrategyOf, StrategyPublisherFor,
        },
        streams::{
            StreamSetFamily,
            access::InDriver,
            held_ends::HeldEnds,
            native_set::StreamSetPositions,
            owner::{SelectedSetOf, SelectedStreams},
            send::StreamIntent,
        },
    },
};

/// Access to the chosen send strategy when selecting components. No
/// component factory is stored in the transport.
pub struct Start<'a, T: Choices, P>
where
    SendTypes<T, P>: HostSendStrategyTypes,
{
    pub(super) strategy: &'a mut SendStrategyOf<T, P>,
}
impl<T: Choices, P> Start<'_, T, P>
where
    SendTypes<T, P>: HostSendStrategyTypes,
{
    /// Take an intake for the selected implementation now. A component
    /// that only uses the publisher normally receives the unit value.
    pub fn intake<F, J: SendIntent, Index>(&mut self) -> F::Intake
    where
        F: ComponentIntake<SendTypes<T, P>, J, Index>,
    {
        F::intake(self.strategy)
    }
}

/// A component author's conversion for a layer boundary.
///
/// The connection supplies the previous selection exactly when it is
/// valid, including a configuration not used yet. An implementation given
/// a previous selection must preserve its live operations, waiters, flow
/// control state, send tickets and outstanding feedback.
pub trait ContinueFrom<T: Choices, P, Previous>
where
    SendTypes<T, P>: HostSendStrategyTypes,
{
    /// The representation the successor will use.
    type Next: Participant<T, P>;
    /// Transfer any valid predecessor, filling in missing components.
    fn continue_from(self, previous: Option<Previous>, start: &mut Start<'_, T, P>) -> Self::Next;
}

impl<T: Choices, P> ContinueFrom<T, P, InDriver> for InDriver
where
    SendTypes<T, P>: HostSendStrategyTypes,
{
    type Next = InDriver;
    fn continue_from(self, _: Option<InDriver>, _: &mut Start<'_, T, P>) -> InDriver {
        self
    }
}

/// Select a stream set on first use, preserving a valid earlier selection
/// of the same type. Only a fresh layer uses the new configuration.
///
/// The set is one of this crate's
/// ([`OwnedStreamSetFamily`](crate::v1::streams::owned::OwnedStreamSetFamily),
/// [`LockedStreamSetFamily`](crate::v1::streams::locked::LockedStreamSetFamily)):
/// no other can take the operations of the halves its owner lends.
pub struct UseStreams<F: StreamSetFamily> {
    config: F::Config,
}

impl<F: StreamSetFamily> UseStreams<F> {
    /// Settings for a new set when there is no earlier selection.
    pub fn new(config: F::Config) -> Self {
        Self { config }
    }
}

impl<T: Choices, P, F> Participant<T, P> for SelectedStreams<T, P, F>
where
    P: ConnectionErrorsOf + StreamSetPositions,
    SendTypes<T, P>: HostSendStrategyTypes,
    F: StreamSetFamily<SendParameters = SendParametersOf<T>>
        + ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
    SelectedSetOf<T, P, F>: HeldEnds<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            StreamResetsOfParts<P>,
            SendParameters = SendParametersOf<T>,
        >,
{
    const SELECTED: bool = true;
    fn register(&mut self, waker: &core::task::Waker) {
        SelectedStreams::register(self, waker);
    }
    fn synchronize(&mut self, publisher: Option<&mut PublisherOf<T, P>>) {
        SelectedStreams::synchronize(self, publisher);
    }
}

impl<T: Choices, P, F> ContinueFrom<T, P, InDriver> for UseStreams<F>
where
    P: ConnectionErrorsOf + StreamSetPositions,
    SendTypes<T, P>: HostSendStrategyTypes,
    F: StreamSetFamily<SendParameters = SendParametersOf<T>>
        + ComponentIntake<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>, P::Intent>,
    SelectedStreams<T, P, F>: Participant<T, P>,
{
    type Next = SelectedStreams<T, P, F>;
    fn continue_from(self, _: Option<InDriver>, start: &mut Start<'_, T, P>) -> Self::Next {
        SelectedStreams::new(
            self.config,
            start.intake::<F, StreamIntent<SendParametersOf<T>>, P::Intent>(),
        )
    }
}
impl<T: Choices, P, F> ContinueFrom<T, P, SelectedStreams<T, P, F>> for UseStreams<F>
where
    P: ConnectionErrorsOf + StreamSetPositions,
    SendTypes<T, P>: HostSendStrategyTypes,
    F: StreamSetFamily<SendParameters = SendParametersOf<T>>
        + ComponentIntake<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>, P::Intent>,
    SelectedStreams<T, P, F>: Participant<T, P>,
{
    type Next = SelectedStreams<T, P, F>;
    fn continue_from(
        self,
        previous: Option<Self::Next>,
        start: &mut Start<'_, T, P>,
    ) -> Self::Next {
        previous.unwrap_or_else(|| self.continue_from(None::<InDriver>, start))
    }
}
