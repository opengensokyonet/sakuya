//! Locate v1's flow-control parameters and stream intent in a protocol list.

use frunk_core::indices::{Here, There};

use crate::{
    part::{FirstParameterPosition, position::PartPosition},
    send_strategy::{InHead, InTail},
    v1::Part,
};

/// The positions of v1's peer flow-control parameters and stream intent.
pub trait StreamSetPositions {
    /// The six flow-control slots in the combined transport parameters.
    type Peer: 'static;
    /// The stream intent's index in the combined send intents.
    type Intent: 'static;
}

type Next2<I> = There<There<I>>;
type Next4<I> = Next2<Next2<I>>;
type InitialMaxData<I> = Next4<I>;
type InitialMaxStreamDataBidiLocal<I> = There<InitialMaxData<I>>;
type InitialMaxStreamDataBidiRemote<I> = There<InitialMaxStreamDataBidiLocal<I>>;
type InitialMaxStreamDataUni<I> = There<InitialMaxStreamDataBidiRemote<I>>;
type InitialMaxStreamsBidi<I> = There<InitialMaxStreamDataUni<I>>;
type InitialMaxStreamsUni<I> = There<InitialMaxStreamsBidi<I>>;
pub(in crate::v1) type AckDelayExponentSlot<P> =
    There<InitialMaxStreamsUni<<P as FirstParameterPosition<Part>>::Index>>;

impl<P> StreamSetPositions for P
where
    P: FirstParameterPosition<Part> + PartPosition<Part>,
    <P as FirstParameterPosition<Part>>::Index: 'static,
    <P as PartPosition<Part>>::Index: StreamIntentAt,
{
    type Peer = (
        InitialMaxData<<P as FirstParameterPosition<Part>>::Index>,
        InitialMaxStreamDataBidiLocal<<P as FirstParameterPosition<Part>>::Index>,
        InitialMaxStreamDataBidiRemote<<P as FirstParameterPosition<Part>>::Index>,
        InitialMaxStreamDataUni<<P as FirstParameterPosition<Part>>::Index>,
        InitialMaxStreamsBidi<<P as FirstParameterPosition<Part>>::Index>,
        InitialMaxStreamsUni<<P as FirstParameterPosition<Part>>::Index>,
    );
    type Intent = <<P as PartPosition<Part>>::Index as StreamIntentAt>::Index;
}

/// Turn the outer part index into the index in the sum of the parts' sums.
pub trait StreamIntentAt {
    type Index: 'static;
}

impl StreamIntentAt for Here {
    type Index = InHead<There<Next4<Here>>>;
}

impl<I: StreamIntentAt> StreamIntentAt for There<I> {
    type Index = InTail<I::Index>;
}
