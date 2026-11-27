//! Dispatch path validation frames to the right link path.

use frunk_core::{HList, hlist_pat};
use nitori_driver::need::{At, Cap, Mut, OneAtATime, OwnKey, Plus, PlusView, Pos, Under};
use sakuya_wire_v1::frame::PATH_DATA_LEN;

use crate::{
    clock::{InstantOf, LinkIdOf},
    dispatch::DispatchFacts,
    role::LinkPathRole,
    share::{LinkPathIdentifierOf, LogicalPathKeys, PathKey},
    v1::{
        Choices,
        amplification::driver::{ValidateLink, validate_link},
        component_events::{
            PathChallengePendingChanged, PathResponsePendingChanged, PathValidationConcluded,
        },
        path_response::PendingPathResponse,
        path_validation::{PathValidationOf, driver::ValidationTimingChanged},
        spaces::driver::PacketNumbers,
    },
};

type Challenge<T> = HList![OwnKey<LinkIdOf<T>>, Mut<PendingPathResponse>];
type Role<T> = LinkPathRole<InstantOf<T>>;
type Challenges<T> = Under<
    PacketNumbers,
    OneAtATime<At<Role<T>, Plus<HList![Challenge<T>, Cap<PathResponsePendingChanged>]>>>,
>;
type ChallengeSteps<T, P> = HList![OwnKey<PathKey<P>>, Challenges<T>];

/// The logical path and the pending response on each of its link paths.
pub type ReceivePathChallenge<T, P> = Plus<ChallengeSteps<T, P>>;

/// Schedule an echo only on the link that carried this challenge.
pub fn receive_path_challenge<T, P, I: Pos>(
    mut needs: PlusView<'_, ChallengeSteps<T, P>, I>,
    data: [u8; PATH_DATA_LEN],
    packet: &DispatchFacts<InstantOf<T>, LinkPathIdentifierOf<T, P>>,
) where
    T: Choices,
    P: LogicalPathKeys + 'static,
{
    let path = needs.take::<OwnKey<PathKey<P>>, _>();
    needs
        .take::<Challenges<T>, _>()
        .for_each_mut(|_, mut needs| {
            let hlist_pat![link, pending] = needs.take::<Challenge<T>, _>();
            if P::link_path_identifier(&path, &link) == *packet.link_path() {
                let _ = pending.challenged(data);
                needs.take::<Cap<PathResponsePendingChanged>, _>().fire(());
            }
        });
}

type Response<T> = HList![OwnKey<LinkIdOf<T>>, Mut<PathValidationOf<T>>];
type Responses<T> = Under<
    PacketNumbers,
    OneAtATime<
        At<
            Role<T>,
            Plus<
                HList![
                    Response<T>,
                    Cap<ValidationTimingChanged>,
                    Cap<PathValidationConcluded>,
                    Cap<PathChallengePendingChanged>
                ],
            >,
        >,
    >,
>;
type PathResponses<T, P> = HList![OwnKey<PathKey<P>>, Responses<T>];
type ResponseSteps<T, P> = HList![PathResponses<T, P>, ValidateLink<T>];

/// Outstanding challenges and address validation of their logical links.
pub type ReceivePathResponse<T, P> = Plus<ResponseSteps<T, P>>;

/// Find the path whose outstanding challenge is echoed and validate that
/// link. Only a response on the challenge's own link can sample RTT.
pub fn receive_path_response<T, P, I: Pos>(
    mut needs: PlusView<'_, ResponseSteps<T, P>, I>,
    data: [u8; PATH_DATA_LEN],
    packet: &DispatchFacts<InstantOf<T>, LinkPathIdentifierOf<T, P>>,
) where
    T: Choices,
    P: LogicalPathKeys + 'static,
{
    let mut answered = None;
    {
        let hlist_pat![path, mut paths] = needs.take::<PathResponses<T, P>, _>();
        paths.for_each_mut(|_, mut needs| {
            if answered.is_some() {
                return;
            }
            let hlist_pat![link, validation] = needs.take::<Response<T>, _>();
            let here = P::link_path_identifier(&path, &link) == *packet.link_path();
            if validation.responded(data, here, packet.at()).is_some() {
                answered = Some((link, validation.is_due()));
                needs.take::<Cap<ValidationTimingChanged>, _>().fire(None);
            }
        });
    }
    let Some((over, due)) = answered else {
        return;
    };
    validate_link::<T, <<I::Inner as Pos>::Tail as Pos>::Head>(
        needs.take::<ValidateLink<T>, _>(),
        &over,
    );

    let hlist_pat![_, mut paths] = needs.take::<PathResponses<T, P>, _>();
    paths.for_each_mut(|_, mut needs| {
        if needs.take::<Response<T>, _>().head == over {
            needs.take::<Cap<PathValidationConcluded>, _>().fire(());
            if due {
                needs.take::<Cap<PathChallengePendingChanged>, _>().fire(());
            }
        }
    });
}
