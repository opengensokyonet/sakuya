//! Dispatch path validation frames to the right link path.

use sakuya_wire_v1::frame::PATH_DATA_LEN;

use crate::{
    clock::{InstantOf, LinkIdOf},
    dispatch::DispatchFacts,
    share::{LinkPathIdentifierOf, LogicalPathKeys},
    v1::Choices,
};

/// The link that accepted a response and whether its next challenge is due.
#[doc(hidden)]
pub struct AcceptedPathResponse<T: Choices> {
    /// The link whose challenge was answered.
    pub link: LinkIdOf<T>,
    /// Whether validation now needs to send a minimum-size challenge.
    pub challenge_due: bool,
}

/// Short loans for selecting a link and processing its validation notices.
#[doc(hidden)]
pub trait PathValidationFramePhases<T: Choices, P: LogicalPathKeys> {
    fn queue_echo(
        &mut self,
        data: [u8; PATH_DATA_LEN],
        received_over: &LinkPathIdentifierOf<T, P>,
    ) -> Option<LinkIdOf<T>>;
    fn response_pending(&mut self, link: &LinkIdOf<T>);
    fn accept_response(
        &mut self,
        data: [u8; PATH_DATA_LEN],
        received_over: &LinkPathIdentifierOf<T, P>,
        at: InstantOf<T>,
    ) -> Option<AcceptedPathResponse<T>>;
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
    if let Some(link) = needs.queue_echo(data, packet.link_path()) {
        needs.response_pending(&link);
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
    let Some(AcceptedPathResponse {
        link,
        challenge_due,
    }) = needs.accept_response(data, packet.link_path(), packet.at())
    else {
        return;
    };
    needs.validation_timing_changed(&link);
    needs.validate_link(&link);
    needs.validation_concluded(&link);
    if challenge_due {
        needs.challenge_pending(&link);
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
        $crate::__v1_bind_path_inputs! { $q, $choices, $parts;
            PathChallengeFields on Path: [List![
                OwnKey<PathKey<Protocol>>, Under<KeyPhaseNumbers, Mut<PendingPathResponse>>,
            ]];
            PathResponseFields on Path: [List![
                OwnKey<PathKey<Protocol>>, Under<KeyPhaseNumbers, Mut<PathValidationOf<Choices>>>,
            ]];
            PathResponseCredit on Path: [Under<HandshakeConfirmation, List![
                Mut<AntiAmplification>, Mut<LinkFacts>,
            ]>];
            ConcludedPathInput on Link: [Mut<LogicalPathInput<<Choices as ConnectionChoices>::Link, <Choices as MakerChoices>::Receiver>>];
        }

        /// The phase selected for PATH_CHALLENGE and PATH_RESPONSE.
        pub struct ReceivePathValidationFrames;

        /// Each operation borrows its fields at the selected link in this batch.
        pub struct PathValidationFrameLoan<'a> {
            root: ::nitori_driver::call::RootMut<'a, $q>,
            path: ::nitori_driver::structure::KeyAddress<
                $crate::kind::Connection<$choices, $parts>,
                $crate::kind::LogicalPath<$choices, $parts>,
            >,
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
                ::nitori_driver::structure::resolve_node(&root, at.route())?;
                Some(run(PathValidationFrameLoan {
                    root,
                    path: at.clone(),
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
                use ::nitori_driver::{driver::child_key_step, structure::KeyAddress};
                type Root = $crate::kind::Connection<$choices, $parts>;
                type Path = $crate::kind::LogicalPath<$choices, $parts>;
                type Link = $crate::kind::LinkPath<$choices, $parts>;
                let path = child_key_step::<Root, Path, _>(self.path.route())
                    .expect("the live logical path has a key");
                KeyAddress::<Root, Root>::below::<Path, _, _>(
                    path.key.clone(),
                    KeyAddress::<Path, Path>::child::<Link, _>(over.clone()),
                )
            }
        }

        impl $crate::v1::dispatch::path_driver::PathValidationFramePhases<$choices, $parts>
            for PathValidationFrameLoan<'_>
        {
            fn queue_echo(
                &mut self,
                data: [u8; ::sakuya_wire_v1::frame::PATH_DATA_LEN],
                received_over: &$crate::share::LinkPathIdentifierOf<$choices, $parts>,
            ) -> Option<$crate::clock::LinkIdOf<$choices>> {
                use ::nitori_driver::{driver::ScopedOperation, nitori_hetero::list_pat};
                use $crate::{share::LogicalPathKeys, v1::dispatch::path_driver::queue_path_echo};
                type Path = $crate::kind::LogicalPath<$choices, $parts>;
                <PathChallengeFields as ScopedOperation<$q, Path>>::lend(
                    self.root.reborrow(), &self.path, self.context, |list_pat![path, mut rows]| {
                        let (over, response) = rows.iter_mut().find(|(over, _)| {
                            <$parts as LogicalPathKeys>::link_path_identifier(&path, *over) == *received_over
                        })?;
                        queue_path_echo(response, data);
                        Some(over.clone())
                    },
                ).flatten()
            }

            fn response_pending(&mut self, over: &$crate::clock::LinkIdOf<$choices>) {
                let at = self.validation_link_at(over);
                $crate::__v1_bind_path_validation_frames!(@planner
                    $q, $choices, $parts, self, at; response
                );
            }

            fn accept_response(
                &mut self,
                data: [u8; ::sakuya_wire_v1::frame::PATH_DATA_LEN],
                received_over: &$crate::share::LinkPathIdentifierOf<$choices, $parts>,
                at: $crate::clock::InstantOf<$choices>,
            ) -> Option<$crate::v1::dispatch::path_driver::AcceptedPathResponse<$choices>> {
                use ::nitori_driver::{driver::ScopedOperation, nitori_hetero::list_pat};
                use $crate::{
                    share::LogicalPathKeys,
                    v1::dispatch::path_driver::{AcceptedPathResponse, accept_path_echo},
                };
                type Path = $crate::kind::LogicalPath<$choices, $parts>;
                <PathResponseFields as ScopedOperation<$q, Path>>::lend(
                    self.root.reborrow(), &self.path, self.context, |list_pat![path, mut rows]| {
                        rows.iter_mut().find_map(|(over, validation)| {
                            let here = <$parts as LogicalPathKeys>::link_path_identifier(&path, over) == *received_over;
                            let challenge_due = accept_path_echo::<$choices>(validation, data, here, at)?;
                            Some(AcceptedPathResponse { link: over.clone(), challenge_due })
                        })
                    },
                ).flatten()
            }

            fn validation_timing_changed(&mut self, over: &$crate::clock::LinkIdOf<$choices>) {
                use ::nitori_driver::driver::ScopedOperation;
                type Link = $crate::kind::LinkPath<$choices, $parts>;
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
                    driver::ScopedOperation,
                    nitori_hetero::list_pat,
                    structure::KeyAddress,
                };
                type Root = $crate::kind::Connection<$choices, $parts>;
                type Path = $crate::kind::LogicalPath<$choices, $parts>;
                type Entry = $crate::kind::LinkEntry<$choices, $parts>;
                let changed = <PathResponseCredit as ScopedOperation<$q, Path>>::lend(
                    self.root.reborrow(), &self.path, self.context, |mut entries| {
                        let list_pat![credit, facts] = entries.get_mut(over)?;
                        Some($crate::v1::dispatch::path_driver::validate_path_response_link(credit, facts))
                    },
                ).flatten().expect("the responding link path must have a link entry");
                if changed {
                    let at = KeyAddress::<Root, Root>::child::<Entry, _>(over.clone());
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
                use ::nitori_driver::driver::{ScopedOperation, ShortReaction};
                type Link = $crate::kind::LinkPath<$choices, $parts>;
                let at = self.validation_link_at(over);
                <ConcludedPathInput as ScopedOperation<$q, Link>>::lend(
                    self.root.reborrow(), &at, self.context, |input| {
                        ShortReaction::<PathValidationConcludedReaction>::HANDLE.fire(
                            PathValidationConcludedLoan::from_fields(input), (),
                        );
                    },
                );
            }

            fn challenge_pending(&mut self, over: &$crate::clock::LinkIdOf<$choices>) {
                let at = self.validation_link_at(over);
                $crate::__v1_bind_path_validation_frames!(@planner
                    $q, $choices, $parts, self, at; challenge
                );
            }
        }

        $crate::__v1_bind_path_validation_frames!(@bind_planner
            $q, $choices, $parts;
            [SequentialNeeds<List![Fire<PathResponsePendingChanged>, Fire<PathChallengePendingChanged>]>]
        );
    };
    (@planner $q:ty, $choices:ty, $parts:ty, $loan:ident, $at:ident; $point:ident) => {{
        use ::nitori_driver::{call::BindLoan, need::{Fire, SequentialNeeds}, nitori_hetero::List};
        use $crate::v1::component_events::{PathChallengePendingChanged, PathResponsePendingChanged};
        type Link = $crate::kind::LinkPath<$choices, $parts>;
        type Needs = SequentialNeeds<List![Fire<PathResponsePendingChanged>, Fire<PathChallengePendingChanged>]>;
        <NotifyValidationFramePlanner as BindLoan<$q, Link, Needs>>::bind(
            $loan.root.reborrow(), &$at, $loan.context, |notices| {
                $crate::__v1_bind_path_validation_frames!(@notify notices; $point);
            },
        );
    }};
    (@notify $notices:ident; response) => { $notices.next(|mut firing| firing.fire(())) };
    (@notify $notices:ident; challenge) => { $notices.skip().next(|mut firing| firing.fire(())) };
    (@bind_planner $q:ty, $choices:ty, $parts:ty; [$($needs:tt)*]) => {
        struct NotifyValidationFramePlanner;
        const _: () = {
            use ::nitori_driver::{need::{Fire, SequentialNeeds}, nitori_hetero::List};
            use $crate::{
                clock::LinkIdOf,
                share::PathKey,
                v1::{
                    component_events::{PathChallengePendingChanged, PathResponsePendingChanged},
                    operations::{WakeLinkPlanner, __nitori_Reaction_WakeLinkPlanner},
                    send_planning::DriverLinkPathPlannerOf,
                },
            };
            type Q = $q;
            type Root = $crate::kind::Connection<$choices, $parts>;
            type Path = $crate::kind::LogicalPath<$choices, $parts>;
            type Link = $crate::kind::LinkPath<$choices, $parts>;
            type V1 = $crate::part::DriverPart<$crate::v1::Part, $choices, $parts>;
            ::nitori_driver::__migration_lend! {
                tree {
                    [NotifyValidationFramePlanner] on [Link] needs [$($needs)*];
                    layout {
                        impl for Q: Root, ::nitori_driver::call::ClockOf<Q>, $crate::kind::ConnectionPriority;
                        parts [V1];
                        views {
                            RootView for Root;
                            PathView for Path under Root key PathKey<$parts>;
                            LinkView for Link under Path key LinkIdOf<$choices>;
                        }
                    }
                    fields [V1: [Link: [planner: DriverLinkPathPlannerOf<$choices, $parts>]]];
                    reactions [V1: [Link: [
                        PathResponsePendingChanged => WakeLinkPlanner<$choices, $parts>,
                        PathChallengePendingChanged => WakeLinkPlanner<$choices, $parts>,
                    ]]];
                }
            }
        };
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
