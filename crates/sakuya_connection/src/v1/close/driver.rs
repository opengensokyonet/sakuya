//! The reason recorded by the connection driver, and the end of the
//! connection with its last link path once the reason is written.

use core::marker::PhantomData;

use nitori_driver::{
    component::{ArgsOf, Build, Component, PartList},
    id::Numbered,
    need::{Members, Pos, Ref, Requests, Under, View},
    react::{NodeEnding, Reaction, ReactionPoint},
    request::NodeRequest,
    structure::KeyAddress,
};
use nitori_hetero::list::List0;

use crate::{
    clock::InstantOf,
    error::ConnectionErrorsOf,
    kind::{self, ConnectionRequest},
    part::DriverPart,
    role::LinkPathRole,
    share::LogicalPathKeys,
    start::{ConnectionStartOf, PartStarts},
    v1::{
        Choices, CloseCauseOf, DriverConnectionArgs, Part, component_events::CloseReasonWritten,
        confirmation::HandshakeConfirmation,
    },
};

use super::CloseReasonRecord;

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct CloseReasonRecord;

    #[derive(nitori_driver::id::Numbered)]
    pub struct CloseReasonWritten;
}

impl<C> Numbered for CloseReasonRecord<C> {
    type Number = <number::CloseReasonRecord as Numbered>::Number;
}

impl Numbered for CloseReasonWritten {
    type Number = <number::CloseReasonWritten as Numbered>::Number;
}

impl ReactionPoint for CloseReasonWritten {
    type Payload<'a> = ();
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, C, Layout> Build<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for CloseReasonRecord<C>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    C: 'static,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        _: &mut ConnectionStartOf<T, P>,
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, List0, I>,
    ) -> Self {
        Self::new()
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, C, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for CloseReasonRecord<C>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    C: 'static,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

/// Ends the connection with its last link path once the reason for closing
/// is written (`EndWithLastLinkPath`): the closing or draining period of
/// the last link path is over, or the last link path ended otherwise
/// (connection-driver «连接结束由订阅关闭原因写下的那个组件请求»). Without a
/// written reason it does nothing; the reaction runs while the ending link
/// path is still in the tree, so it is the last when it is the only one.
#[doc(hidden)]
pub struct EndWithLastLinkPath<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<NodeEnding<kind::LinkPath<T, P>>> for EndWithLastLinkPath<T, P>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
{
    type Needs = ::nitori_driver::nitori_hetero::List![
        Ref<CloseReasonRecord<CloseCauseOf<T, P>>>,
        Under<HandshakeConfirmation, Ref<LinkPathRole<InstantOf<T>>>>,
        Requests<NodeRequest<kind::Connection<T, P>, kind::Connection<T, P>>>,
    ];

    fn run<I: Pos>(
        ::nitori_driver::nitori_hetero::list_pat![record, paths, requests]: View<
            '_,
            Self::Needs,
            I,
        >,
        (): (),
    ) {
        if !record.is_written() || paths.len() > 1 {
            return;
        }
        requests.push(NodeRequest::new(
            KeyAddress::here(),
            ConnectionRequest::EndConnection,
        ));
    }
}
