//! Update the credit for a logical link and refresh its recovery timers.

use core::marker::PhantomData;

use frunk_core::{HList, hlist_pat};
use nitori_driver::{
    id::Numbered,
    need::{At, Cap, OneAtATime, OwnKey, Pos, Ref, Under, View},
    react::{Reaction, ReactionPoint},
};

use crate::{
    clock::{InstantOf, LinkIdOf},
    role::LinkPathRole,
    share::LogicalPathKeys,
    v1::{
        Choices,
        component_events::AmplificationCreditChanged,
        confirmation::HandshakeConfirmation,
        pto::driver::ProbeTimeoutInputsChanged,
        recovery::{RttOf, driver::RecoveryRtt, timeout_driver::RecoveryPeerLimits},
    },
};

#[cfg(feature = "test-util")]
use nitori_driver::need::{Mut, Plus, PlusView};
#[cfg(feature = "test-util")]
use sakuya_wire_v1::role::Role;

#[cfg(feature = "test-util")]
use crate::v1::{
    common_choices::CommonSide, keys::InitialKeys, link::LinkFacts,
    state_choices::StateMakerChoices,
};

#[cfg(feature = "test-util")]
use super::{AddressValidation, AntiAmplification};

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct AmplificationCreditChanged;
}

impl Numbered for AmplificationCreditChanged {
    type Number = <number::AmplificationCreditChanged as Numbered>::Number;
}

impl ReactionPoint for AmplificationCreditChanged {
    type Payload<'a> = ();
}

/// Refresh every recovery whose link's credit changed.
pub struct RefreshCreditPto<T, P>(PhantomData<fn() -> (T, P)>);

type Over<T> = OwnKey<LinkIdOf<T>>;
type Recoveries<T, P> = Under<
    HandshakeConfirmation,
    OneAtATime<
        At<
            RecoveryRtt<RttOf<T, P>>,
            HList![
                At<LinkPathRole<InstantOf<T>>, Over<T>>,
                Cap<ProbeTimeoutInputsChanged>
            ],
        >,
    >,
>;

impl<T: Choices, P: LogicalPathKeys + 'static> Reaction<AmplificationCreditChanged>
    for RefreshCreditPto<T, P>
{
    type Needs = HList![Over<T>, Ref<RecoveryPeerLimits>, Recoveries<T, P>];

    fn run<I: Pos>(hlist_pat![changed, peer, mut recoveries]: View<'_, Self::Needs, I>, _: ()) {
        recoveries.for_each_mut(|_, hlist_pat![link, mut refresh]| {
            if link == changed {
                refresh.fire(*peer);
            }
        });
    }
}

#[cfg(feature = "test-util")]
type Entry<T> = HList![Over<T>, Mut<AntiAmplification>, Mut<LinkFacts>];
#[cfg(feature = "test-util")]
type Entries<T> = Under<
    HandshakeConfirmation,
    OneAtATime<At<LinkFacts, Plus<HList![Entry<T>, Cap<AmplificationCreditChanged>]>>>,
>;

/// The entries that may count a datagram from the path's logical links.
#[cfg(feature = "test-util")]
pub type CountReceivedDatagram<T> = HList![Entries<T>];

/// Count the entire datagram against its entry, even if its packets do not
/// open. Returns false when the link does not have an entry yet.
#[cfg(feature = "test-util")]
pub fn count_received_datagram<T: Choices, I: Pos>(
    hlist_pat![mut entries]: View<'_, CountReceivedDatagram<T>, I>,
    over: &LinkIdOf<T>,
    size: usize,
) -> bool {
    let mut counted = false;
    entries.for_each_mut(|_, mut needs| {
        let hlist_pat![entry, credit, facts] = needs.take::<Entry<T>, _>();
        if &entry == over {
            counted = true;
            credit.received(size);
            if facts.validation == AddressValidation::NotValidated {
                needs.take::<Cap<AmplificationCreditChanged>, _>().fire(());
            }
        }
    });
    counted
}

#[cfg(feature = "test-util")]
type InitialRead<T> = Ref<InitialKeys<<T as StateMakerChoices>::Crypto>>;

/// The entries accessible when a link proves its address is valid.
#[cfg(feature = "test-util")]
pub type ValidateLink<T> = HList![Entries<T>];

#[cfg(feature = "test-util")]
type HandshakeValidation<T> = HList![InitialRead<T>, ValidateLink<T>];

/// The Initial keys and entries needed to lift a server's address limit.
#[cfg(feature = "test-util")]
pub type ValidateAfterHandshake<T> = Plus<HandshakeValidation<T>>;

/// A server that processed a Handshake packet no longer limits this link.
#[cfg(feature = "test-util")]
pub fn validate_after_handshake<T: Choices, I: Pos>(
    mut needs: PlusView<'_, HandshakeValidation<T>, I>,
    over: &LinkIdOf<T>,
) {
    if <T::Side as CommonSide>::ROLE == Role::Server
        && matches!(needs.take::<InitialRead<T>, _>(), InitialKeys::Discarded)
    {
        validate_link::<T, <<I::Inner as Pos>::Tail as Pos>::Head>(
            needs.take::<ValidateLink<T>, _>(),
            over,
        );
    }
}

#[cfg(feature = "test-util")]
pub(in crate::v1) fn validate_link<T: Choices, I: Pos>(
    hlist_pat![mut entries]: View<'_, ValidateLink<T>, I>,
    over: &LinkIdOf<T>,
) {
    entries.for_each_mut(|_, mut needs| {
        let hlist_pat![entry, credit, facts] = needs.take::<Entry<T>, _>();
        if &entry == over && facts.validation == AddressValidation::NotValidated {
            facts.validation = AddressValidation::Validated;
            credit.validated();
            needs.take::<Cap<AmplificationCreditChanged>, _>().fire(());
        }
    });
}
