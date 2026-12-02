//! Dispatch path validation frames to the right link path.

use sakuya_wire_v1::frame::PATH_DATA_LEN;

use crate::{
    clock::{InstantOf, LinkIdOf},
    dispatch::DispatchFacts,
    share::{LinkPathIdentifierOf, LogicalPathKeys, PathKey},
    v1::Choices,
};

/// The path's link keys and the phases that may borrow a selected link.
#[doc(hidden)]
pub trait PathValidationFramePhases<T: Choices, P: LogicalPathKeys> {
    fn path_key(&self) -> &PathKey<P>;
    fn link_keys(&mut self) -> Vec<LinkIdOf<T>>;
    fn echo(&mut self, link: &LinkIdOf<T>, data: [u8; PATH_DATA_LEN]);
    fn response_pending(&mut self, link: &LinkIdOf<T>);
    fn accept_response(
        &mut self,
        link: &LinkIdOf<T>,
        data: [u8; PATH_DATA_LEN],
        here: bool,
        at: InstantOf<T>,
    ) -> Option<bool>;
    fn validation_timing_changed(&mut self, link: &LinkIdOf<T>);
    fn validate_link(&mut self, link: &LinkIdOf<T>);
    fn validation_concluded(&mut self, link: &LinkIdOf<T>);
    fn challenge_pending(&mut self, link: &LinkIdOf<T>);
}

/// Schedule an echo only on the link that carried this challenge.
pub fn receive_path_challenge<T, P>(
    mut needs: impl PathValidationFramePhases<T, P>,
    data: [u8; PATH_DATA_LEN],
    packet: &DispatchFacts<InstantOf<T>, LinkPathIdentifierOf<T, P>>,
) where
    T: Choices,
    P: LogicalPathKeys + 'static,
{
    for link in needs.link_keys() {
        if P::link_path_identifier(needs.path_key(), &link) == *packet.link_path() {
            needs.echo(&link, data);
            needs.response_pending(&link);
        }
    }
}

/// Find the path whose outstanding challenge is echoed and validate that
/// link. Only a response on the challenge's own link can sample RTT.
pub fn receive_path_response<T, P>(
    mut needs: impl PathValidationFramePhases<T, P>,
    data: [u8; PATH_DATA_LEN],
    packet: &DispatchFacts<InstantOf<T>, LinkPathIdentifierOf<T, P>>,
) where
    T: Choices,
    P: LogicalPathKeys + 'static,
{
    for link in needs.link_keys() {
        let here = P::link_path_identifier(needs.path_key(), &link) == *packet.link_path();
        let Some(due) = needs.accept_response(&link, data, here, packet.at()) else {
            continue;
        };
        needs.validation_timing_changed(&link);
        needs.validate_link(&link);
        needs.validation_concluded(&link);
        if due {
            needs.challenge_pending(&link);
        }
        return;
    }
}

/// Record the data echoed by a PATH_CHALLENGE on this link.
#[doc(hidden)]
pub fn queue_path_echo(
    response: &mut crate::v1::path_response::PendingPathResponse,
    data: [u8; PATH_DATA_LEN],
) {
    let _ = response.challenged(data);
}

/// Record a response and indicate whether a minimum-size probe is now due.
#[doc(hidden)]
pub fn accept_path_echo<T: Choices>(
    validation: &mut crate::v1::path_validation::PathValidationOf<T>,
    data: [u8; PATH_DATA_LEN],
    here: bool,
    at: InstantOf<T>,
) -> Option<bool> {
    validation.responded(data, here, at)?;
    Some(validation.is_due())
}

/// Bind path validation frames to the selected logical path and its link entries.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_path_validation_frames {
    ($q:ty, $choices:ty, $parts:ty, $timing:ty, $credit:ty) => {
        /// The phase selected for PATH_CHALLENGE and PATH_RESPONSE.
        pub struct ReceivePathValidationFrames;

        /// Each operation borrows its fields at the selected link in this batch.
        pub struct PathValidationFrameLoan<'a> {
            root: ::nitori_driver::call::RootMut<'a, $q>,
            path: $crate::share::PathKey<$parts>,
            context: &'a mut ::nitori_driver::call::ContextOf<$q>,
        }

        impl ::nitori_driver::driver::PlanDepth<$q, $crate::kind::LogicalPath<$choices, $parts>>
            for ReceivePathValidationFrames
        {
            const DEPTH: usize = {
                let timing = <$timing as ::nitori_driver::driver::PlanDepth<
                    $q,
                    $crate::kind::LinkPath<$choices, $parts>,
                >>::DEPTH;
                let credit = <$credit as ::nitori_driver::driver::PlanDepth<
                    $q,
                    $crate::kind::LinkEntry<$choices, $parts>,
                >>::DEPTH;
                if timing > credit {
                    timing + 1
                } else {
                    credit + 1
                }
            };
        }

        impl
            ::nitori_driver::driver::ScopedOperation<
                $q,
                $crate::kind::LogicalPath<$choices, $parts>,
            > for ReceivePathValidationFrames
        {
            type View<'a> = PathValidationFrameLoan<'a>;

            fn lend<R>(
                root: ::nitori_driver::call::RootMut<'_, $q>,
                at: &::nitori_driver::structure::KeyAddress<
                    ::nitori_driver::call::RootOf<$q>,
                    $crate::kind::LogicalPath<$choices, $parts>,
                >,
                context: &mut ::nitori_driver::call::ContextOf<$q>,
                run: impl for<'a> FnOnce(Self::View<'a>) -> R,
            ) -> Option<R> {
                use ::nitori_driver::driver::child_key_step;
                type Root = $crate::kind::Connection<$choices, $parts>;
                type Path = $crate::kind::LogicalPath<$choices, $parts>;
                ::nitori_driver::structure::resolve_node(&root, at.route())?;
                let path = child_key_step::<Root, Path, _>(at.route())?.key.clone();
                Some(run(PathValidationFrameLoan {
                    root,
                    path,
                    context,
                }))
            }
        }

        impl PathValidationFrameLoan<'_> {
            fn validation_link_at(
                &self,
                over: &$crate::clock::LinkIdOf<$choices>,
            ) -> ::nitori_driver::structure::KeyAddress<
                $crate::kind::Connection<$choices, $parts>,
                $crate::kind::LinkPath<$choices, $parts>,
            > {
                use ::nitori_driver::structure::KeyAddress;
                type Root = $crate::kind::Connection<$choices, $parts>;
                type Path = $crate::kind::LogicalPath<$choices, $parts>;
                type Link = $crate::kind::LinkPath<$choices, $parts>;
                KeyAddress::<Root, Root>::below::<Path, _, _>(
                    self.path.clone(),
                    KeyAddress::<Path, Path>::child::<Link, _>(over.clone()),
                )
            }
        }

        impl $crate::v1::dispatch::path_driver::PathValidationFramePhases<$choices, $parts>
            for PathValidationFrameLoan<'_>
        {
            fn path_key(&self) -> &$crate::share::PathKey<$parts> {
                &self.path
            }

            fn link_keys(&mut self) -> Vec<$crate::clock::LinkIdOf<$choices>> {
                use ::nitori_driver::driver::child_storage_ref;
                type Root = $crate::kind::Connection<$choices, $parts>;
                type Path = $crate::kind::LogicalPath<$choices, $parts>;
                type Link = $crate::kind::LinkPath<$choices, $parts>;
                let paths = child_storage_ref::<Root, Path, _, _>(&self.root);
                paths
                    .find(&self.path)
                    .and_then(|handle| paths.get(handle))
                    .map(|path| {
                        child_storage_ref::<Path, Link, _, _>(path)
                            .iter()
                            .map(|(key, _)| key.clone())
                            .collect()
                    })
                    .unwrap_or_default()
            }

            fn echo(
                &mut self,
                over: &$crate::clock::LinkIdOf<$choices>,
                data: [u8; ::sakuya_wire_v1::frame::PATH_DATA_LEN],
            ) {
                use ::nitori_driver::driver::OperationView;
                type Link = $crate::kind::LinkPath<$choices, $parts>;
                let at = self.validation_link_at(over);
                if let Some(view) =
                    <$q as OperationView<Link>>::view(self.root.reborrow(), &at, self.context)
                {
                    $crate::v1::dispatch::path_driver::queue_path_echo(
                        view.pending_path_response,
                        data,
                    );
                }
            }

            fn response_pending(&mut self, over: &$crate::clock::LinkIdOf<$choices>) {
                use ::nitori_driver::driver::{OperationView, ShortReaction};
                type Link = $crate::kind::LinkPath<$choices, $parts>;
                let at = self.validation_link_at(over);
                if let Some(view) =
                    <$q as OperationView<Link>>::view(self.root.reborrow(), &at, self.context)
                {
                    ShortReaction::<PathResponsePendingChangedReaction>::HANDLE.fire(
                        PathResponsePendingChangedLoan::from_fields(view.planner),
                        (),
                    );
                }
            }

            fn accept_response(
                &mut self,
                over: &$crate::clock::LinkIdOf<$choices>,
                data: [u8; ::sakuya_wire_v1::frame::PATH_DATA_LEN],
                here: bool,
                at: $crate::clock::InstantOf<$choices>,
            ) -> Option<bool> {
                use ::nitori_driver::driver::OperationView;
                type Link = $crate::kind::LinkPath<$choices, $parts>;
                let address = self.validation_link_at(over);
                let view = <$q as OperationView<Link>>::view(
                    self.root.reborrow(),
                    &address,
                    self.context,
                )?;
                $crate::v1::dispatch::path_driver::accept_path_echo::<$choices>(
                    view.path_validation,
                    data,
                    here,
                    at,
                )
            }

            fn validation_timing_changed(&mut self, over: &$crate::clock::LinkIdOf<$choices>) {
                use ::nitori_driver::driver::ScopedOperation;
                type Link = $crate::kind::LinkPath<$choices, $parts>;
                // The outstanding challenge was just resolved on this live link path.
                let at = self.validation_link_at(over);
                <$timing as ScopedOperation<$q, Link>>::lend(
                    self.root.reborrow(),
                    &at,
                    self.context,
                    |mut firing| firing.fire(None),
                )
                .flatten()
                .expect("the responding link path must lend its timing reaction");
            }

            fn validate_link(&mut self, over: &$crate::clock::LinkIdOf<$choices>) {
                use ::nitori_driver::{
                    driver::{OperationView, ScopedOperation},
                    structure::KeyAddress,
                };
                type Root = $crate::kind::Connection<$choices, $parts>;
                type Entry = $crate::kind::LinkEntry<$choices, $parts>;
                let at = KeyAddress::<Root, Root>::child::<Entry, _>(over.clone());
                // The response matched a live link path, which owns an entry with this key.
                let view =
                    <$q as OperationView<Entry>>::view(self.root.reborrow(), &at, self.context)
                        .expect("the responding link path must have a link entry");
                if $crate::v1::dispatch::path_driver::validate_path_response_link(
                    view.anti_amplification,
                    view.link_facts,
                ) {
                    // The entry was just borrowed to apply this validation.
                    <$credit as ScopedOperation<$q, Entry>>::lend(
                        self.root.reborrow(),
                        &at,
                        self.context,
                        |mut firing| firing.fire(()),
                    )
                    .flatten()
                    .expect("the validated link entry must lend its credit reaction");
                }
            }

            fn validation_concluded(&mut self, over: &$crate::clock::LinkIdOf<$choices>) {
                use ::nitori_driver::driver::{OperationView, ShortReaction};
                type Link = $crate::kind::LinkPath<$choices, $parts>;
                let at = self.validation_link_at(over);
                if let Some(view) =
                    <$q as OperationView<Link>>::view(self.root.reborrow(), &at, self.context)
                {
                    ShortReaction::<PathValidationConcludedReaction>::HANDLE.fire(
                        PathValidationConcludedLoan::from_fields(view.parent.path_input),
                        (),
                    );
                }
            }

            fn challenge_pending(&mut self, over: &$crate::clock::LinkIdOf<$choices>) {
                use ::nitori_driver::driver::{OperationView, ShortReaction};
                type Link = $crate::kind::LinkPath<$choices, $parts>;
                let at = self.validation_link_at(over);
                if let Some(view) =
                    <$q as OperationView<Link>>::view(self.root.reborrow(), &at, self.context)
                {
                    ShortReaction::<PathChallengePendingChangedReaction>::HANDLE.fire(
                        PathChallengePendingChangedLoan::from_fields(view.planner),
                        (),
                    );
                }
            }
        }
    };
}

/// Lift anti-amplification on the link whose challenge elicited a response.
#[doc(hidden)]
pub fn validate_path_response_link(
    credit: &mut crate::v1::amplification::AntiAmplification,
    facts: &mut crate::v1::link::LinkFacts,
) -> bool {
    crate::v1::input::driver::validate_received_link(credit, facts)
}
