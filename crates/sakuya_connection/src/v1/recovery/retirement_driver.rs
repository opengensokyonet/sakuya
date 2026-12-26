//! Remove a discarded packet space from a link's recovery.

use crate::kind::PathEntryKey;
use core::marker::PhantomData;

use nitori_driver::{
    id::Numbered,
    need::{At, Clock, Defer, LentClock, Members, Mut, OwnKey, Pos, Ref, Under, View},
    react::{Reaction, ReactionPoint},
};
use sakuya_link::Link;
use sakuya_recovery_v1::{
    congestion::{CongestionContext, CongestionController},
    factory::LendCongestion,
    packet_number_space::PacketNumberSpaceKind,
    pmtu::PmtuPolicy,
    rtt::RttEstimator,
};

use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    share::{LogicalPathKeys, PathKey},
    start::PartStarts,
    v1::send::PendingProbePings,
    v1::{
        Choices,
        close_request::DatagramAcceptance,
        component_events::CongestionChanged,
        ecn::LinkPathEcnState,
        link::LinkClone,
        loss_detection::{driver::RecoveryLossDetection, timer::LossTimeChanged},
        pto::{ProbeTimeout, driver::ProbeTimeoutInputsChanged},
        spaces::retirement_driver::RetiringSpace,
    },
};

use super::{
    CongestionPartOf, LinkPathCongestionState, OthersOf, PmtuOf, RecoveryFactoryOf, RttOf,
    congestion_driver::{SelectedCongestion, select_congestion},
    driver::{ConnectionRecoveryFactory, RecoveryCongestion, RecoveryRtt},
    max_datagram_size_in_use,
    pacing_driver::CongestionDeadlineChanged,
    pmtu_driver::RecoveryPmtu,
    timeout_driver::RecoveryPeerLimits,
};

/// Retire an Initial or Handshake packet number space from this recovery.
#[derive(Numbered)]
pub struct RetireRecoverySpace;

impl ReactionPoint for RetireRecoverySpace {
    type Payload<'a> = (RetiringSpace, RecoveryPeerLimits);
}

/// Remove rejected 0-RTT packets from this recovery's application data space.
#[derive(Numbered)]
pub struct RemoveRejectedEarlyData;

impl ReactionPoint for RemoveRejectedEarlyData {
    type Payload<'a> = RecoveryPeerLimits;
}

type RetirementTypes<T, P, Lk> = fn() -> (T, P, Lk);

/// Retire a packet number space and release its outstanding bytes in flight.
pub struct RemoveRetiredRecoverySpace<T, P, S, Ls, Lk> {
    choices: PhantomData<RetirementTypes<T, P, Lk>>,
    packet_states: PhantomData<fn() -> (S, Ls)>,
}

/// Remove rejected 0-RTT packets and recompute the probe timer.
pub struct RemoveRejectedRecoveryPackets<T, P, S, Ls, Lk> {
    choices: PhantomData<RetirementTypes<T, P, Lk>>,
    packet_states: PhantomData<fn() -> (S, Ls)>,
}

struct Remove<'a, T: Choices, P: LogicalPathKeys>
where
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
{
    losses: &'a mut RecoveryLossDetection<T, P>,
    state: &'a mut LinkPathCongestionState<InstantOf<T>>,
    pto: &'a mut ProbeTimeout<InstantOf<T>>,
    ecn: &'a mut LinkPathEcnState<InstantOf<T>>,
    rtt: &'a RecoveryRtt<RttOf<T, P>>,
    pmtu: &'a RecoveryPmtu<PmtuOf<T, P>, InstantOf<T>>,
    congestion: SelectedCongestion<'a, T, P>,
    clock: &'a LentClock<T::Clock>,
    link: &'a LinkClone<T::Link>,
}

enum Removal {
    Retired(RetiringSpace),
    RejectedEarlyData,
}

// Expand the shared fields directly into the impls and the helper's view type.
// `export_needs` reads the literal needs list before Rust resolves type aliases.
macro_rules! recovery_removal {
    ([$($fields:tt)+]) => {
        type RemoveFields<T, P, Lk> = nitori_driver::nitori_hetero::List![$($fields)+];

        #[nitori_driver::export_needs(export)]
        impl<T, P, S, Ls, Lk> Reaction<RetireRecoverySpace>
            for RemoveRetiredRecoverySpace<T, P, S, Ls, Lk>
        where
            T: Choices<Clock: 'static, Link = Lk>,
            P: LogicalPathKeys + PartStarts<T, P> + 'static,
            Lk: Link<Instant = InstantOf<T>> + 'static,
            S: 'static,
            Ls: 'static,
            RecoveryFactoryOf<T, P>: for<'a> LendCongestion<
                    InstantOf<T>,
                    OthersOf<'a, T, P>,
                    Part = CongestionPartOf<T, P>,
                    SentState = S,
                    LossState = Ls,
                >,
        {
            type Needs = nitori_driver::nitori_hetero::List![
                nitori_driver::nitori_hetero::List![$($fields)+],
                Defer<LossTimeChanged>,
                Defer<CongestionDeadlineChanged>,
                Defer<CongestionChanged>,
            ];

            fn run<I: Pos>(
                nitori_driver::nitori_hetero::list_pat![
                    fields,
                    loss_time,
                    congestion_deadline,
                    congestion
                ]: View<'_, Self::Needs, I>,
                (space, peer): (RetiringSpace, RecoveryPeerLimits),
            ) {
                let changed = remove_from_recovery::<T, P, S, Ls, Lk, I::Head>(
                    fields,
                    Removal::Retired(space),
                    peer,
                );
                let Some(changed) = changed else {
                    return;
                };
                loss_time.defer();
                if changed {
                    congestion_deadline.defer();
                    congestion.defer();
                }
            }
        }

        #[nitori_driver::export_needs(export)]
        impl<T, P, S, Ls, Lk> Reaction<RemoveRejectedEarlyData>
            for RemoveRejectedRecoveryPackets<T, P, S, Ls, Lk>
        where
            T: Choices<Clock: 'static, Link = Lk>,
            P: LogicalPathKeys + PartStarts<T, P> + 'static,
            Lk: Link<Instant = InstantOf<T>> + 'static,
            S: 'static,
            Ls: 'static,
            RecoveryFactoryOf<T, P>: for<'a> LendCongestion<
                    InstantOf<T>,
                    OthersOf<'a, T, P>,
                    Part = CongestionPartOf<T, P>,
                    SentState = S,
                    LossState = Ls,
                >,
        {
            type Needs = nitori_driver::nitori_hetero::List![
                nitori_driver::nitori_hetero::List![$($fields)+],
                Defer<LossTimeChanged>,
                Defer<CongestionDeadlineChanged>,
                Defer<CongestionChanged>,
                Defer<ProbeTimeoutInputsChanged>,
            ];

            fn run<I: Pos>(
                nitori_driver::nitori_hetero::list_pat![
                    fields,
                    loss_time,
                    congestion_deadline,
                    congestion,
                    probe_timeout_inputs
                ]: View<'_, Self::Needs, I>,
                peer: RecoveryPeerLimits,
            ) {
                let changed = remove_from_recovery::<T, P, S, Ls, Lk, I::Head>(
                    fields,
                    Removal::RejectedEarlyData,
                    peer,
                );
                if let Some(changed) = changed {
                    loss_time.defer();
                    if changed {
                        congestion_deadline.defer();
                        congestion.defer();
                    }
                }
                probe_timeout_inputs.defer();
            }
        }
    };
}

recovery_removal! { [
    Under<DatagramAcceptance, Mut<ConnectionRecoveryFactory<RecoveryFactoryOf<T, P>>>>,
    At<PathEntryKey<P>, OwnKey<PathKey<P>>>,
    At<PendingProbePings, OwnKey<LinkIdOf<T>>>,
    Under<DatagramAcceptance, nitori_driver::nitori_hetero::List![
        At<PathEntryKey<P>, OwnKey<PathKey<P>>>,
        At<PendingProbePings, OwnKey<LinkIdOf<T>>>,
        Mut<RecoveryCongestion<CongestionPartOf<T, P>>>,
        Ref<RecoveryRtt<RttOf<T, P>>>,
        Mut<LinkPathCongestionState<InstantOf<T>>>,
        Mut<RecoveryLossDetection<T, P>>,
        Mut<ProbeTimeout<InstantOf<T>>>,
        Mut<LinkPathEcnState<InstantOf<T>>>,
        Ref<RecoveryPmtu<PmtuOf<T, P>, InstantOf<T>>>,
    ]>,
    At<LinkClone<Lk>, Ref<LinkClone<Lk>>>,
    Clock<<T as ConnectionChoices>::Clock>,
] }

fn remove_from_recovery<T, P, S, Ls, Lk, I>(
    fields: View<'_, RemoveFields<T, P, Lk>, I>,
    cause: Removal,
    peer: RecoveryPeerLimits,
) -> Option<bool>
where
    T: Choices<Clock: 'static, Link = Lk>,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    Lk: Link<Instant = InstantOf<T>> + 'static,
    S: 'static,
    Ls: 'static,
    RecoveryFactoryOf<T, P>: for<'a> LendCongestion<
            InstantOf<T>,
            OthersOf<'a, T, P>,
            Part = CongestionPartOf<T, P>,
            SentState = S,
            LossState = Ls,
        >,
    I: Pos,
{
    use nitori_driver::nitori_hetero::list_pat;
    let list_pat![mut factories, own_path, own_link, mut members, link, clock] = fields;
    let (_, factory) = factories.iter_mut().next()?;
    let (congestion, (rtt, state, losses, pto, ecn, pmtu)) = select_congestion::<T, P, _, _, _>(
        factory,
        &own_path,
        &own_link,
        members.iter_mut(),
        |list_pat![path, link, _, _, _, _, _, _, _]| (path, link),
        |list_pat![_, _, part, rtt, state, losses, pto, ecn, pmtu]| {
            (
                &mut **part,
                (
                    &**rtt,
                    &mut **state,
                    &mut **losses,
                    &mut **pto,
                    &mut **ecn,
                    &**pmtu,
                ),
            )
        },
        |list_pat![_, _, part, rtt, _, _, _, _, _]| (&**part, &**rtt),
    )
    .expect("the live recovery is a member");
    let fields = Remove {
        congestion,
        losses,
        state,
        pto,
        ecn,
        rtt,
        pmtu,
        clock,
        link,
    };
    remove::<T, P, S, Ls>(fields, cause, peer)
}

fn remove<T, P, S, Ls>(
    fields: Remove<'_, T, P>,
    cause: Removal,
    peer: RecoveryPeerLimits,
) -> Option<bool>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    S: 'static,
    Ls: 'static,
    RecoveryFactoryOf<T, P>: for<'a> LendCongestion<
            InstantOf<T>,
            OthersOf<'a, T, P>,
            Part = CongestionPartOf<T, P>,
            SentState = S,
            LossState = Ls,
        >,
{
    let Remove {
        losses,
        state,
        pto,
        ecn,
        rtt,
        pmtu,
        mut congestion,
        clock,
        link,
    } = fields;
    let mut retired;
    let (detection, space) = match cause {
        Removal::Retired(space) => {
            let detection = space.take(&mut losses.0)?;
            pto.reset_backoff();
            ecn.on_space_retired(space.kind());
            retired = detection;
            (&mut retired, space.kind())
        }
        Removal::RejectedEarlyData => {
            ecn.on_zero_rtt_rejected();
            // Client completion installs 1-RTT keys and fires rejection
            // in the same driver loan. No sender can seal a 1-RTT packet
            // between them, so even held application data is all 0-RTT.
            (
                &mut losses.0.application_data,
                PacketNumberSpaceKind::ApplicationData,
            )
        }
    };
    let removed: Vec<_> = detection
        .take_all()
        .filter_map(|packet| packet.in_flight)
        .chain(losses.1.take_space(space))
        .map(|charge| {
            state.remove_charge(&charge);
            crate::v1::sending::removed_packet(charge)
        })
        .collect();
    if removed.is_empty() {
        Some(false)
    } else {
        let context = CongestionContext {
            now: clock.now(),
            bytes_in_flight: state.bytes_in_flight(),
            rtt: rtt.0.estimate(),
            rtt_sampled: false,
            max_datagram_size: max_datagram_size_in_use(
                pmtu.policy.conclusion(),
                peer.max_udp_payload,
                link.0.max_datagram_size().ok(),
            ),
        };
        congestion.lend(|mut access| {
            access.on_removed(removed.into_iter(), &context);
        });
        Some(true)
    }
}
