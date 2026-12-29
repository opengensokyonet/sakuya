//! The OBSERVED_ADDRESS frames that arrive.

use core::marker::PhantomData;

use nitori_driver::{
    capability::{Contribute, DispatchRun},
    need::{Mut, Pos, View},
};
use sakuya_connection::{
    clock::InstantOf,
    dispatch::{DispatchFacts, FrameReceivers},
    error::{ConnectionErrorOf, ConnectionErrorPosition, ConnectionErrorsOf},
    share::{LinkPathIdentifierOf, LogicalPathKeys},
    v1::{
        Choices,
        packet_service::{Application, frame::ReceiveWith},
    },
};
use sakuya_wire::parts::{Alternative, PartsError};
use sakuya_wire_address_discovery::ObservedAddressFrame;

use crate::{ConnectionError, Part, driver_state::AddressDiscoveryStateOf};

type Facts<T, P> = DispatchFacts<InstantOf<T>, LinkPathIdentifierOf<T, P>>;

/// Keep the address the peer reports for the link its packet came on.
pub struct ReceiveObservedAddress<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Contribute<FrameReceivers> for ReceiveObservedAddress<T, P>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
{
    type Needs = Mut<AddressDiscoveryStateOf<T, P>>;
}

impl<'f, T, P, A, D>
    ReceiveWith<
        Application<A, D>,
        ObservedAddressFrame,
        (&'f Facts<T, P>, bool),
        Result<(), ConnectionErrorOf<P>>,
    > for ReceiveObservedAddress<T, P>
where
    T: Choices,
    P: LogicalPathKeys + ConnectionErrorsOf,
    Self: DispatchRun<
            FrameReceivers,
            ObservedAddressFrame,
            (&'f Facts<T, P>, bool),
            Result<(), ConnectionErrorOf<P>>,
        >,
{
    fn receive_with<I: Pos>(
        view: View<'_, Self::Needs, I>,
        _: &mut Application<A, D>,
        frame: ObservedAddressFrame,
        facts: (&'f Facts<T, P>, bool),
    ) -> Result<(), ConnectionErrorOf<P>> {
        Self::dispatch_run::<I>(view, frame, facts)
    }
}

impl<T, P>
    DispatchRun<
        FrameReceivers,
        ObservedAddressFrame,
        (&Facts<T, P>, bool),
        Result<(), ConnectionErrorOf<P>>,
    > for ReceiveObservedAddress<T, P>
where
    T: Choices,
    P: LogicalPathKeys + ConnectionErrorsOf + ConnectionErrorPosition<Part> + 'static,
    P::ConnectionErrors: Alternative<ConnectionError, <P as ConnectionErrorPosition<Part>>::Index>,
{
    fn dispatch_run<I: Pos>(
        state: View<'_, Self::Needs, I>,
        frame: ObservedAddressFrame,
        (packet, closing): (&Facts<T, P>, bool),
    ) -> Result<(), ConnectionErrorOf<P>> {
        if closing {
            return Ok(());
        }
        if !state.receives() {
            let error = ConnectionError::NotRequested {
                frame_type: frame.type_value(),
            };
            return Err(PartsError(P::ConnectionErrors::inject(error)));
        }
        // A packet of an abandoned path may come on a link that has no link
        // path of it left. What it reports is of no more use.
        let link = state.link_paths.link_for(packet.link_path());
        if let Some(link) = link {
            state
                .observations
                .observed(link, frame.sequence_number().get(), frame.address());
        }
        Ok(())
    }
}
