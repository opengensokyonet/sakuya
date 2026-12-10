//! Process the parts of a connection and the slots of its transport parameters.

use nitori_hetero::list::FullList;
use sakuya_wire::parts::{FullSum, for_list_sum_shapes};

use crate::error::ConnectionErrorsIn;

use super::{AcceptedZeroRttParametersIn, AcceptedZeroRttParametersPart, OverlaySlots};

macro_rules! parameter_parts {
    (empty $empty_list:path, $empty_sum:path) => {
        impl<Full, Space> AcceptedZeroRttParametersIn<Full, Space, $empty_list> for $empty_list {
            fn check_accepted(_: &Space, _: &Space) -> Result<(), $empty_sum> {
                Ok(())
            }
        }

        impl OverlaySlots for $empty_list {
            fn overlay(&mut self, _: &Self) {}
        }
    };
    (segment $klist:ident::list::$list:ident, $ksum:ident::sum::$sum:ident;
        $r:ident $tail:ident, $s:ident $next:ident;
        $(($part:ident $pos:ident $slot:ident $variant:ident $idx:tt))+
    ) => {
        impl<$($part: Clone,)+ $r: FullList + OverlaySlots> OverlaySlots
            for $klist::list::$list<$(Option<$part>,)+ $r>
        {
            fn overlay(&mut self, over: &Self) {
                let $klist::list::$list($($slot,)+ $tail) = self;
                $(overlay_slot($slot, &over.$idx);)+
                let $klist::list::$list(.., over_tail) = over;
                $tail.overlay(over_tail);
            }
        }

        impl<Full, Space, $($part, $pos,)+ $r: FullList, $s: FullList>
            AcceptedZeroRttParametersIn<Full, Space, $klist::list::$list<$($pos,)+ $s>>
            for $klist::list::$list<$($part,)+ $r>
        where
            $($part: AcceptedZeroRttParametersPart<Full, Space, $pos>,)+
            $r: AcceptedZeroRttParametersIn<Full, Space, $s>
                + ConnectionErrorsIn<Full, ConnectionErrors: FullSum>,
            Self: ConnectionErrorsIn<
                    Full,
                    ConnectionErrors = $ksum::sum::$sum<
                        $($part::ConnectionError,)+
                        $r::ConnectionErrors,
                    >,
                >,
        {
            fn check_accepted(
                remembered: &Space,
                received: &Space,
            ) -> Result<(), Self::ConnectionErrors> {
                $($part::check_accepted(remembered, received).map_err($ksum::sum::$sum::$variant)?;)+
                $r::check_accepted(remembered, received).map_err($ksum::sum::$sum::$next)
            }
        }
    };
}

for_list_sum_shapes!(parameter_parts);

fn overlay_slot<T: Clone>(slot: &mut Option<T>, over: &Option<T>) {
    if let Some(parameter) = over {
        *slot = Some(parameter.clone());
    }
}
