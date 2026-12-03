//! The packet spaces' send journals at a logical path.

use nitori_driver::{
    component::{ArgsOf, Build, Component, PartList},
    id::Numbered,
    need::{Pos, Ref, View},
};

use crate::{
    feedback::{FeedbackSummariesOf, FeedbackSummaryOf},
    kind,
    part::DriverPart,
    share::LogicalPathKeys,
    v1::{
        Choices, DriverConnectionArgs, Part,
        keys::{HandshakeKeys, InitialKeys},
        state_choices::StateMakerChoices,
    },
};

use super::{SendJournalsOf, driver::live_spaces};

/// The driver's logical-path send journals.
pub struct PathSendJournals<J>(pub(in crate::v1) J);

#[cfg(feature = "test-util")]
impl<J> PathSendJournals<J> {
    /// Borrow the journals for constructing a test flight.
    pub fn journals_mut(&mut self) -> &mut J {
        &mut self.0
    }
}

/// The send journals selected for the protocol and host choices.
#[doc(hidden)]
pub type PathSendJournalsOf<T, P> = PathSendJournals<SendJournalsOf<T, P>>;

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct PathSendJournals;
}

impl<J> Numbered for PathSendJournals<J> {
    type Number = <number::PathSendJournals as Numbered>::Number;
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Build<DriverPart<Part, T, P, Layout>, L, kind::LogicalPath<T, P>>
    for PathSendJournalsOf<T, P>
where
    T: Choices,
    P: LogicalPathKeys + FeedbackSummariesOf + 'static,
    FeedbackSummaryOf<T, P>: 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    type BuildNeeds = ::nitori_driver::nitori_hetero::List![
        Ref<InitialKeys<<T as StateMakerChoices>::Crypto>>,
        Ref<HandshakeKeys<<T as StateMakerChoices>::Crypto>>
    ];

    fn build<I: Pos>(
        _: &mut (),
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        ::nitori_driver::nitori_hetero::list_pat![initial, handshake]: View<
            '_,
            Self::BuildNeeds,
            I,
        >,
    ) -> Self {
        Self(live_spaces(initial, handshake, |_| Default::default()))
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::LogicalPath<T, P>>
    for PathSendJournalsOf<T, P>
where
    T: Choices,
    P: LogicalPathKeys + FeedbackSummariesOf + 'static,
    FeedbackSummaryOf<T, P>: 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}
