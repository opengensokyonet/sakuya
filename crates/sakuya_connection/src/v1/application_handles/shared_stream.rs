//! What the application borrows of an established layer to reach its streams
//! ([`StreamAccess`]), through the shared connection.

use std::panic::resume_unwind;

use kasen_handshake::role::HandshakeRole;
use nitori_driver::{
    driver::Lend,
    need::{At, Fire, Mut, SequentialNeeds},
    nitori_hetero::{List, list, list_pat},
};
use sakuya_stream_v1::connection::LayerEndedError;

use super::{
    connection::{ConnectionAccess, LayerSelectionOf},
    entry::LayerLoan,
    established_layer::{LayerSelection, SharedEstablishedLayer},
};
use crate::{
    SAKUYA_AUTH,
    connection_driver::ConnectionComposition,
    error::ConnectionErrorsOf,
    kind,
    protocol::StreamResetsOfParts,
    shared::{ConnectionState, SharedState},
    v1::{
        Choices, CloseCauseOf, SendParametersOf, SharedEventsOf, StreamSetConfigOf,
        StreamSetFamilyOf,
        close_request::DatagramAcceptance,
        component_events::SendIntentsChanged,
        send::SendTypes,
        send_planning::{self, ComponentPublishing, HostSendStrategyTypes, SendStrategyPublisher},
        streams::{
            StreamSet, StreamsOf,
            native_set::{DriverStreamSetOf, StreamSetPositions},
            send::StreamIntent,
        },
    },
};

/// What the entry to an established layer's streams borrows of the layer: the
/// stream set and the send strategy's publisher, and then, when the publisher
/// changed, the reactions to the changed send intents.
#[doc(hidden)]
pub type HeldSetNeeds<T, L> = SequentialNeeds<
    List![
        List![
            Mut<DriverStreamSetOf<T, L>>,
            Mut<SendStrategyPublisher<send_planning::PublisherOf<T, L>>>,
        ],
        At<DatagramAcceptance, Fire<SendIntentsChanged>>,
    ],
>;

/// A composition whose connections' streams the application reaches through the
/// shared connection (`StreamAccess`): its established layer lends the stream
/// set with the send strategy's publisher. Every composition `composition!`
/// writes is one, unless its application holds the set outside the connection;
/// one written by hand becomes one with [`stream_access!`](crate::stream_access).
///
/// Only `stream_access!` implements it: nothing else checks that the associated
/// types are those of the composition.
///
/// The types of the streams name the shared connection, so each bound on them
/// asks for this trait. An implementation belongs to one composition. That the
/// layer of the whole composition lends the set is proved there, once; a bound
/// proves only that the set is in the layer. One implementation for all
/// compositions would prove the lending again for each bound, and a crate that
/// builds a protocol on these streams would run the compiler out of memory.
#[diagnostic::on_unimplemented(
    message = "the streams of a connection of `{Self}` are not reached through the shared connection",
    note = "a composition written by hand needs `sakuya_connection::stream_access!(impl for ...);`"
)]
pub trait StreamAccess: ConnectionAccess {
    /// The layer's stream set.
    type Set: 'static;
    /// The send strategy's publisher.
    type Publisher: 'static;
    /// Where the stream intents are in the composition's sum of intents, as
    /// [`StreamSetPositions`] has it.
    type Intent: 'static;
    /// This side's role, as [`LayerSelection`] has it.
    type Role: HandshakeRole;

    /// Lend `op` the stream set of `layer` and the publisher. When the
    /// publisher changed, the reactions to the changed send intents run before
    /// the layer is let go.
    ///
    /// A panic of the operation, of a reaction or of a waker stops the driver,
    /// and the connection ends for it. It goes on to the caller once the
    /// connection is let go and what `op` gave is dropped.
    ///
    /// # Errors
    ///
    /// [`LayerEndedError`] once the layer ended; `op` does not run then.
    fn lend_streams<S: SharedState + Clone + ConnectionState<Composition = Self>, R>(
        layer: &SharedEstablishedLayer<S>,
        op: impl FnOnce(&mut Self::Set, &mut Self::Publisher) -> R,
    ) -> Result<R, StreamsEndedError<Self>>;
}

/// Implement [`StreamAccess`](crate::v1::application_handles::shared_stream::StreamAccess)
/// for the composition `$c`, which implements
/// [`ConnectionComposition`](crate::connection_driver::ConnectionComposition)
/// by hand: `stream_access!(impl for Mine)`, and
/// `stream_access!(impl [T: Choices] for Mine<T>)` for a generic one.
/// [`composition!`](macro@crate::composition) does it for the compositions it
/// writes.
///
/// A composition whose application holds the stream set may be given here too.
/// It compiles, and the composition still has no `StreamAccess`.
#[macro_export]
macro_rules! stream_access {
    (impl for $c:ty) => {
        $crate::stream_access!(impl [] for $c);
    };
    (impl [$($generics:tt)*] for $c:ty) => {
        impl<$($generics)*> $crate::v1::application_handles::shared_stream::StreamAccess for $c
        where
            for<'__a> $c: $crate::v1::application_handles::shared_stream::SetInLayer<'__a>,
        {
            type Set = $crate::v1::application_handles::shared_stream::SetOf<$c>;
            type Publisher = $crate::v1::application_handles::shared_stream::PublisherOf<$c>;
            type Intent = $crate::v1::application_handles::shared_stream::IntentOf<$c>;
            type Role = $crate::v1::application_handles::shared_stream::RoleOf<$c>;

            fn lend_streams<__S: $crate::shared::SharedState + Clone + $crate::shared::ConnectionState<Composition = Self>, __R>(
                layer: &$crate::v1::application_handles::established_layer::SharedEstablishedLayer<
                    __S,
                >,
                op: impl ::core::ops::FnOnce(&mut Self::Set, &mut Self::Publisher) -> __R,
            ) -> ::core::result::Result<
                __R,
                $crate::v1::application_handles::shared_stream::StreamsEndedError<$c>,
            > {
                $crate::v1::application_handles::shared_stream::lend_streams(layer, op)
            }
        }
    };
}

type ChoicesOf<C> = <C as ConnectionComposition>::Choices;
type ProtocolOf<C> = <C as ConnectionComposition>::Protocol;

/// The end of the established layer of a connection of `C`, with that
/// composition's reason for closing.
pub type StreamsEndedError<C> = LayerEndedError<CloseCauseOf<ChoicesOf<C>, ProtocolOf<C>>>;
#[doc(hidden)]
pub type SetOf<C> = StreamsOf<ChoicesOf<C>, ProtocolOf<C>>;
#[doc(hidden)]
pub type DriverSetOf<C> = DriverStreamSetOf<ChoicesOf<C>, ProtocolOf<C>>;
#[doc(hidden)]
pub type PublisherOf<C> = send_planning::PublisherOf<ChoicesOf<C>, ProtocolOf<C>>;
#[doc(hidden)]
pub type IntentOf<C> = <ProtocolOf<C> as StreamSetPositions>::Intent;
#[doc(hidden)]
pub type RoleOf<C> = <LayerSelectionOf<ChoicesOf<C>> as LayerSelection>::Role;

/// A composition whose layer keeps the stream set itself. The application of a
/// composition may hold the set instead, and leave only its notices in the
/// layer.
///
/// A bound for every `'a` may fail for the composition it is written for, which
/// then has no [`StreamAccess`]; without `'a` it would be an error there. The
/// trait has no supertrait for two reasons: one without `'a` would be such an
/// error again, and one on the composition would make the compiler forget which
/// choices and parts a generic composition has.
#[doc(hidden)]
pub trait SetInLayer<'a> {
    /// The set the layer keeps, made on first use.
    fn streams_mut(layer: &mut DriverSetOf<Self>) -> &mut SetOf<Self>
    where
        Self: ConnectionComposition<
                Choices: Choices,
                Protocol: StreamSetPositions + ConnectionErrorsOf,
            >,
        SendTypes<ChoicesOf<Self>, ProtocolOf<Self>>: HostSendStrategyTypes,
        StreamSetFamilyOf<ChoicesOf<Self>>: ComponentPublishing<
                SendTypes<ChoicesOf<Self>, ProtocolOf<Self>>,
                StreamIntent<SendParametersOf<ChoicesOf<Self>>>,
            >;
}

impl<C> SetInLayer<'_> for C
where
    C: ConnectionComposition<Choices: Choices, Protocol: StreamSetPositions + ConnectionErrorsOf>,
    SendTypes<ChoicesOf<C>, ProtocolOf<C>>: HostSendStrategyTypes,
    StreamSetFamilyOf<ChoicesOf<C>>: ComponentPublishing<
            SendTypes<ChoicesOf<C>, ProtocolOf<C>>,
            StreamIntent<SendParametersOf<ChoicesOf<C>>>,
        >,
    SetOf<C>: StreamSet<
            CloseCauseOf<ChoicesOf<C>, ProtocolOf<C>>,
            SendTypes<ChoicesOf<C>, ProtocolOf<C>>,
            StreamResetsOfParts<ProtocolOf<C>>,
            Config = StreamSetConfigOf<ChoicesOf<C>>,
            Events = SharedEventsOf<ChoicesOf<C>, ProtocolOf<C>>,
            Intake = <StreamSetFamilyOf<ChoicesOf<C>> as ComponentPublishing<
                SendTypes<ChoicesOf<C>, ProtocolOf<C>>,
                StreamIntent<SendParametersOf<ChoicesOf<C>>>,
            >>::Intake,
        >,
{
    fn streams_mut(layer: &mut DriverSetOf<Self>) -> &mut SetOf<Self> {
        layer.streams_mut()
    }
}

/// [`StreamAccess::lend_streams`] of a composition whose established layer
/// lends the needs ([`HeldSetNeeds`]).
#[doc(hidden)]
pub fn lend_streams<C, S, R>(
    layer: &SharedEstablishedLayer<S>,
    op: impl FnOnce(&mut SetOf<C>, &mut PublisherOf<C>) -> R,
) -> Result<R, StreamsEndedError<C>>
where
    S: SharedState + Clone + ConnectionState<Composition = C>,
    C: ConnectionAccess<
            Protocol: StreamSetPositions,
            Driver: Lend<
                kind::Established<ChoicesOf<C>, ProtocolOf<C>>,
                HeldSetNeeds<ChoicesOf<C>, ProtocolOf<C>>,
            >,
        >,
    SendTypes<ChoicesOf<C>, ProtocolOf<C>>: HostSendStrategyTypes,
    StreamSetFamilyOf<ChoicesOf<C>>: ComponentPublishing<
            SendTypes<ChoicesOf<C>, ProtocolOf<C>>,
            StreamIntent<SendParametersOf<ChoicesOf<C>>>,
        >,
    C: for<'a> SetInLayer<'a>,
    SetOf<C>: 'static,
    PublisherOf<C>: 'static,
{
    // A handle in what `op` gives borrows the connection again as it is
    // dropped, and `op` is not the last to run while it is borrowed: a
    // panic after it must find the handle out here.
    let mut output = None;
    let lent = layer.try_lend_layer_with::<HeldSetNeeds<ChoicesOf<C>, ProtocolOf<C>>, (), _>(
        list![list![SAKUYA_AUTH, SAKUYA_AUTH], SAKUYA_AUTH],
        (),
        |loan| match loan {
            LayerLoan::Live(needs) => {
                let (changed, notify) = needs.next(|list_pat![set, publisher]| {
                    output = Some(Ok(op(C::streams_mut(set), publisher.publisher_mut())));
                    publisher.take_changed().is_some()
                });
                if changed {
                    notify.next(|mut firing| firing.fire(()));
                }
            }
            LayerLoan::Ended(ended) => {
                output = Some(Err(LayerEndedError::new(ended.end)));
            }
        },
    );
    if let Err(panic) = lent {
        // before the panic goes on, as a drop that panicked too would
        // abort the process
        drop(output);
        resume_unwind(panic);
    }
    // invariant: the loan ran one of its branches, or panicked
    output.expect("the layer was lent, or has its end")
}
