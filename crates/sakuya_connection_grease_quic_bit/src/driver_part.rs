//! Constructors and parameter contributions. No wire frames are defined.
use super::Part;
use core::marker::PhantomData;
use nitori_driver::{
    call::Composition,
    capability::{Contribute, Contribution},
    component::Part as DriverPart,
    driver::Driver,
    id::Numbered,
    need::{Pos, View},
    nitori_hetero::List,
};
use sakuya_connection::{
    connection_driver::{PartKeeps, RetainPart, Retained},
    dispatch::FrameReceivers,
    error::ConnectionErrorsOf,
    kind,
    share::LogicalPathKeys,
    v1::{
        Choices,
        packet_service::frame::ReceiveWith,
        parameters::{
            LocalParameterResumers, LocalParameterWriters, LocalTransportParameters,
            PartResumedParametersPolicy, ResumePartParameters, UseConfiguredParameters,
            WritePartParameters,
        },
    },
};
use sakuya_wire::parts::Sum0;
impl<T, P> PartKeeps<T, P> for Part<T> {
    type Remains = ();
}
impl<T, P, Q: Composition> RetainPart<T, P, Q> for Part<T> {
    fn retain(_: &mut Driver<Q>) -> Retained<()> {
        Retained::new()
    }
}
#[doc(hidden)]
pub struct GreaseQuicBitDriverPart<T, P>(PhantomData<fn() -> (T, P)>);
impl<T, P> Numbered for GreaseQuicBitDriverPart<T, P> {
    type Number = <Part<T> as Numbered>::Number;
}
nitori_driver::part! {
    pub impl<T, P, L> DriverPart<L> for GreaseQuicBitDriverPart<T, P>
    where
        T: Choices,
        P: LogicalPathKeys + 'static,
    {
        type Args = ();
        type Contributions = List![
            Contribution<FrameReceivers, NoFrames<T, P>>,
            Contribution<
                LocalParameterWriters,
                WritePartParameters<sakuya_connection_grease_quic_bit::Part<T>>,
            >,
            Contribution<
                LocalParameterResumers,
                ResumePartParameters<sakuya_connection_grease_quic_bit::Part<T>, UseConfiguredParameters>,
            >,
        ];
        constructors [
            kind::Open<T, P>: [
                One<LocalTransportParameters<sakuya_connection_grease_quic_bit::Part<T>>>,
            ],
            kind::Handshake<T, P>: [
                One<PartResumedParametersPolicy<
                    sakuya_connection_grease_quic_bit::Part<T>, UseConfiguredParameters
                >>,
            ],
        ];
    }
}

/// Empty contribution to preserve the frame dispatch positions of later parts.
#[doc(hidden)]
pub struct NoFrames<T, P>(PhantomData<fn() -> (T, P)>);
sakuya_connection::__native_composition! {
    @frame_receiver
    impl<T, P> for NoFrames<T, P>
    where [T: Choices, P: LogicalPathKeys + ConnectionErrorsOf + 'static,]
    needs { List![] }
    receive (Sum0)
    where []
    |_view, item, _facts, _closing| { match item {} }
}
impl<T: Choices, P: LogicalPathKeys + ConnectionErrorsOf + 'static, X, A, R>
    ReceiveWith<X, Sum0, A, R> for NoFrames<T, P>
{
    fn receive_with<I: Pos>(_: View<'_, Self::Needs, I>, _: &mut X, item: Sum0, _: A) -> R {
        match item {}
    }
}
#[doc(hidden)]
#[macro_export]
macro_rules! __grease_quic_bit_entry {
    ([$choices:ty] [$($next:tt)+] [$($state:tt)*]) => {
        $($next)+! { $($state)* [ext {
            use $crate::driver_declarations::*;
        } [GreaseQuicBitDriverPart<Choices, Protocol>] [empty] []] }
    };
}
