//! Passing the first flight from the start to the root and initial path.

use nitori_driver::{
    component::{ArgsOf, Component, PartList},
    id::Numbered,
    need::{Mut, Pos, Ref, View},
};
use sakuya_link::Link;
use sakuya_packet_protection_v1::backend::CryptoBackend;

use crate::{
    kind,
    part::DriverPart,
    share::LogicalPathKeys,
    start::{ConnectionStartOf, FindPartStart, PartStarts, part_start},
    v1::{
        Choices, DriverConnectionArgs, Part,
        amplification::{AntiAmplification, AntiAmplificationFactor},
        crypto::CryptoReceiver,
        input::{
            InitialPathReceiver, LogicalPathDatagramReceiver, LogicalPathInput,
            LogicalPathReceivingLimits, initial_path_input,
        },
        keys::{InitialKeys, initial_keys},
        link::{FirstLinkStart, LinkFacts},
        state_choices::{CryptoReceiveBufferOf, StateSide},
    },
};

use super::FirstFlightStart;

mod number {
    use super::Numbered;

    #[derive(Numbered)]
    pub struct InitialKeys;
    #[derive(Numbered)]
    pub struct CryptoReceiver;
    #[derive(Numbered)]
    pub struct InitialPathReceiver;
    #[derive(Numbered)]
    pub struct FirstFlightStart;
    #[derive(Numbered)]
    pub struct LogicalPathInput;
}

// The choices fix one type of each of these components in the composition.
impl<B: CryptoBackend> Numbered for InitialKeys<B> {
    type Number = <number::InitialKeys as Numbered>::Number;
}
impl<B> Numbered for CryptoReceiver<B> {
    type Number = <number::CryptoReceiver as Numbered>::Number;
}
impl<R> Numbered for InitialPathReceiver<R> {
    type Number = <number::InitialPathReceiver as Numbered>::Number;
}
impl<T: Choices> Numbered for FirstFlightStart<T> {
    type Number = <number::FirstFlightStart as Numbered>::Number;
}
impl<Lk: Link, R: LogicalPathDatagramReceiver<Lk>> Numbered for LogicalPathInput<Lk, R> {
    type Number = <number::LogicalPathInput as Numbered>::Number;
}

impl<T, P, L> nitori_driver::component::Build<DriverPart<Part, T, P>, L, kind::Connection<T, P>>
    for InitialKeys<T::Crypto>
where
    T: Choices,
    P: LogicalPathKeys + FindPartStart<Part, T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        start: &mut ConnectionStartOf<T, P>,
        own: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        part_start::<Part, T, P>(start)
            .state
            .initial_keys
            .take()
            .unwrap_or_else(|| initial_keys::<T>(&own.state.crypto, &own.common.client_dcid))
    }
}

impl<T, P, L> Component<DriverPart<Part, T, P>, L, kind::Connection<T, P>>
    for InitialKeys<T::Crypto>
where
    T: Choices,
    P: LogicalPathKeys + FindPartStart<Part, T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

impl<T, P, L> nitori_driver::component::Build<DriverPart<Part, T, P>, L, kind::Connection<T, P>>
    for CryptoReceiver<CryptoReceiveBufferOf<T>>
where
    T: Choices,
    P: LogicalPathKeys + FindPartStart<Part, T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        start: &mut ConnectionStartOf<T, P>,
        own: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        part_start::<Part, T, P>(start)
            .state
            .crypto_receiver
            .take()
            .unwrap_or_else(|| Self::new(&own.state.crypto_receive))
    }
}

impl<T, P, L> Component<DriverPart<Part, T, P>, L, kind::Connection<T, P>>
    for CryptoReceiver<CryptoReceiveBufferOf<T>>
where
    T: Choices,
    P: LogicalPathKeys + FindPartStart<Part, T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

impl<T, P, L> nitori_driver::component::Build<DriverPart<Part, T, P>, L, kind::Connection<T, P>>
    for InitialPathReceiver<T::Receiver>
where
    T: Choices,
    P: LogicalPathKeys + FindPartStart<Part, T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        start: &mut ConnectionStartOf<T, P>,
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        part_start::<Part, T, P>(start).initial_receiver.moved()
    }
}

impl<T, P, L> Component<DriverPart<Part, T, P>, L, kind::Connection<T, P>>
    for InitialPathReceiver<T::Receiver>
where
    T: Choices,
    P: LogicalPathKeys + FindPartStart<Part, T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

impl<T, P, L> nitori_driver::component::Build<DriverPart<Part, T, P>, L, kind::Connection<T, P>>
    for FirstFlightStart<T>
where
    T: Choices,
    P: LogicalPathKeys + FindPartStart<Part, T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        start: &mut ConnectionStartOf<T, P>,
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        part_start::<Part, T, P>(start)
            .first_flight
            .take()
            .expect("the connection root takes the first flight once")
    }
}

impl<T, P, L> Component<DriverPart<Part, T, P>, L, kind::Connection<T, P>> for FirstFlightStart<T>
where
    T: Choices,
    P: LogicalPathKeys + FindPartStart<Part, T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

impl<T, P, L> nitori_driver::component::Build<DriverPart<Part, T, P>, L, kind::Connection<T, P>>
    for LogicalPathReceivingLimits
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        _: &mut ConnectionStartOf<T, P>,
        own: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        Self {
            max_datagrams_per_poll: own.max_datagrams_per_poll,
            max_held_inputs: own.max_held_inputs,
        }
    }
}

impl<T, P, L> Component<DriverPart<Part, T, P>, L, kind::Connection<T, P>>
    for LogicalPathReceivingLimits
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

impl<T, P, L> nitori_driver::component::Build<DriverPart<Part, T, P>, L, kind::LogicalPath<T, P>>
    for LogicalPathInput<T::Link, T::Receiver>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    type BuildNeeds = ::nitori_driver::nitori_hetero::List![
        Mut<InitialPathReceiver<T::Receiver>>,
        Ref<LogicalPathReceivingLimits>,
        Mut<FirstFlightStart<T>>
    ];
    fn build<I: Pos>(
        _: &mut (),
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        ::nitori_driver::nitori_hetero::list_pat![receiver, limits, first_flight]: View<
            '_,
            Self::BuildNeeds,
            I,
        >,
    ) -> Self {
        initial_path_input::<T>(receiver.take(), *limits, first_flight)
    }
}

impl<T, P, L> Component<DriverPart<Part, T, P>, L, kind::LogicalPath<T, P>>
    for LogicalPathInput<T::Link, T::Receiver>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

impl<T, P, L> nitori_driver::component::Build<DriverPart<Part, T, P>, L, kind::Connection<T, P>>
    for FirstLinkStart
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        _: &mut ConnectionStartOf<T, P>,
        own: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        Self::new(own.common.first_link)
    }
}

impl<T, P, L> Component<DriverPart<Part, T, P>, L, kind::Connection<T, P>> for FirstLinkStart
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

impl<T, P, L> nitori_driver::component::Build<DriverPart<Part, T, P>, L, kind::LinkEntry<T, P>>
    for LinkFacts
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    type BuildNeeds = ::nitori_driver::nitori_hetero::List![Mut<FirstLinkStart>];
    fn build<I: Pos>(
        _: &mut Option<T::Link>,
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        ::nitori_driver::nitori_hetero::list_pat![first_link]: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        first_link.take_facts().unwrap_or_else(|| Self {
            validation: T::Side::later_link_validation(),
        })
    }
}

impl<T, P, L> Component<DriverPart<Part, T, P>, L, kind::LinkEntry<T, P>> for LinkFacts
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

impl<T, P, L> nitori_driver::component::Build<DriverPart<Part, T, P>, L, kind::LinkEntry<T, P>>
    for AntiAmplification
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    type BuildNeeds = ::nitori_driver::nitori_hetero::List![
        Ref<AntiAmplificationFactor>,
        Mut<FirstFlightStart<T>>
    ];
    fn build<I: Pos>(
        _: &mut Option<T::Link>,
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        ::nitori_driver::nitori_hetero::list_pat![factor, first_flight]: View<
            '_,
            Self::BuildNeeds,
            I,
        >,
    ) -> Self {
        Self::with_received(*factor, first_flight.take_received_bytes())
    }
}

impl<T, P, L> Component<DriverPart<Part, T, P>, L, kind::LinkEntry<T, P>> for AntiAmplification
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}
