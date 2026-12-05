//! Process the parts of a connection and the slots of its transport parameters.

use nitori_hetero::list::FullList;
use sakuya_wire::parts::{
    FullSum, List0, List1, List2, List3, List4, List5, List6, List7, Sum0, Sum1, Sum2, Sum3, Sum4,
    Sum5, Sum6, Sum7,
};

use crate::error::ConnectionErrorsIn;

use super::{AcceptedZeroRttParametersIn, AcceptedZeroRttParametersPart, OverlaySlots};

impl<Full, S> AcceptedZeroRttParametersIn<Full, S, List0> for List0 {
    fn check_accepted(_: &S, _: &S) -> Result<(), Sum0> {
        Ok(())
    }
}

macro_rules! parameter_parts {
    ($list:ident, $sum:ident, $tail_slot:tt; ($head:ident $index:ident $head_variant:ident) $(($part:ident $pos:ident $variant:ident $slot:tt))*) => {
        impl<$head: Clone, $($part: Clone,)* R: FullList + OverlaySlots> OverlaySlots
            for $list<Option<$head>, $(Option<$part>,)* R>
        {
            fn overlay(&mut self, over: &Self) {
                overlay_slot(&mut self.0, &over.0);
                $(overlay_slot(&mut self.$slot, &over.$slot);)*
                self.$tail_slot.overlay(&over.$tail_slot);
            }
        }

        impl<Full, S, $head, $index, $($part, $pos,)* R: FullList, W: FullList>
            AcceptedZeroRttParametersIn<Full, S, $list<$index, $($pos,)* W>> for $list<$head, $($part,)* R>
        where
            $head: AcceptedZeroRttParametersPart<Full, S, $index>,
            $($part: AcceptedZeroRttParametersPart<Full, S, $pos>,)*
            R: AcceptedZeroRttParametersIn<Full, S, W> + ConnectionErrorsIn<Full, ConnectionErrors: FullSum>,
            Self: ConnectionErrorsIn<Full, ConnectionErrors = $sum<$head::ConnectionError, $($part::ConnectionError,)* R::ConnectionErrors>>,
        {
            fn check_accepted(remembered: &S, received: &S) -> Result<(), Self::ConnectionErrors> {
                $head::check_accepted(remembered, received).map_err($sum::$head_variant)?;
                $($part::check_accepted(remembered, received).map_err($sum::$variant)?;)*
                R::check_accepted(remembered, received).map_err($sum::Next)
            }
        }
    };
}

parameter_parts!(List1, Sum1, 1; (P0 I0 V0));
parameter_parts!(List2, Sum2, 2; (P0 I0 V0) (P1 I1 V1 1));
parameter_parts!(List3, Sum3, 3; (P0 I0 V0) (P1 I1 V1 1) (P2 I2 V2 2));
parameter_parts!(List4, Sum4, 4; (P0 I0 V0) (P1 I1 V1 1) (P2 I2 V2 2) (P3 I3 V3 3));
parameter_parts!(List5, Sum5, 5; (P0 I0 V0) (P1 I1 V1 1) (P2 I2 V2 2) (P3 I3 V3 3) (P4 I4 V4 4));
parameter_parts!(List6, Sum6, 6; (P0 I0 V0) (P1 I1 V1 1) (P2 I2 V2 2) (P3 I3 V3 3) (P4 I4 V4 4) (P5 I5 V5 5));
parameter_parts!(List7, Sum7, 7; (P0 I0 V0) (P1 I1 V1 1) (P2 I2 V2 2) (P3 I3 V3 3) (P4 I4 V4 4) (P5 I5 V5 5) (P6 I6 V6 6));

impl OverlaySlots for List0 {
    fn overlay(&mut self, _: &Self) {}
}

fn overlay_slot<T: Clone>(slot: &mut Option<T>, over: &Option<T>) {
    if let Some(parameter) = over {
        *slot = Some(parameter.clone());
    }
}
