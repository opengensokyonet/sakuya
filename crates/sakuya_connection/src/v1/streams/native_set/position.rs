//! Locate v1's flow-control parameters and stream intent in a protocol list.

use nitori_hetero::position::{In, Next};
use sakuya_wire::parts::List;

use crate::{
    part::position::{ParameterPosition, PartPosition},
    v1::Part,
};

/// The positions of v1's peer flow-control parameters and stream intent.
pub trait StreamSetPositions {
    /// The six flow-control slots in the combined transport parameters.
    type Peer: 'static;
    /// The stream intent's index in the combined send intents.
    type Intent: 'static;
}

pub(in crate::v1) type InitialMaxDataOffset = List![(), (), (), ()];
pub(in crate::v1) type InitialMaxStreamDataBidiLocalOffset =
    <InitialMaxDataOffset as List>::Prepended<()>;
pub(in crate::v1) type InitialMaxStreamDataBidiRemoteOffset =
    <InitialMaxStreamDataBidiLocalOffset as List>::Prepended<()>;
pub(in crate::v1) type InitialMaxStreamDataUniOffset =
    <InitialMaxStreamDataBidiRemoteOffset as List>::Prepended<()>;
pub(in crate::v1) type InitialMaxStreamsBidiOffset =
    <InitialMaxStreamDataUniOffset as List>::Prepended<()>;
pub(in crate::v1) type InitialMaxStreamsUniOffset =
    <InitialMaxStreamsBidiOffset as List>::Prepended<()>;
pub(in crate::v1) type AckDelayExponentOffset = <InitialMaxStreamsUniOffset as List>::Prepended<()>;

type ParameterSlot<P, Offset> = <P as ParameterPosition<Part, Offset>>::Index;

impl<P> StreamSetPositions for P
where
    P: PartPosition<Part, Index: 'static>
        + ParameterPosition<Part, InitialMaxDataOffset>
        + ParameterPosition<Part, InitialMaxStreamDataBidiLocalOffset>
        + ParameterPosition<Part, InitialMaxStreamDataBidiRemoteOffset>
        + ParameterPosition<Part, InitialMaxStreamDataUniOffset>
        + ParameterPosition<Part, InitialMaxStreamsBidiOffset>
        + ParameterPosition<Part, InitialMaxStreamsUniOffset>,
{
    type Peer = (
        ParameterSlot<P, InitialMaxDataOffset>,
        ParameterSlot<P, InitialMaxStreamDataBidiLocalOffset>,
        ParameterSlot<P, InitialMaxStreamDataBidiRemoteOffset>,
        ParameterSlot<P, InitialMaxStreamDataUniOffset>,
        ParameterSlot<P, InitialMaxStreamsBidiOffset>,
        ParameterSlot<P, InitialMaxStreamsUniOffset>,
    );
    type Intent = (<P as PartPosition<Part>>::Index, Next<In<1>>);
}
