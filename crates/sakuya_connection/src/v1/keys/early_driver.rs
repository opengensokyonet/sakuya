//! Construct the sending or receiving side's 0-RTT keys.

use frunk_core::hlist::HNil;
use nitori_driver::{
    component::{ArgsOf, Build, Component, PartList},
    id::Numbered,
    need::{Pos, View},
};
use sakuya_packet_protection_v1::backend::CryptoBackend;

use crate::{
    clock::InstantOf,
    kind,
    part::DriverPart,
    share::LogicalPathKeys,
    start::{ConnectionStartOf, PartStarts},
    v1::{Choices, DriverConnectionArgs, Part},
};

use super::{ZeroRttReceiving, ZeroRttSending};

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct ZeroRttReceiving;
    #[derive(nitori_driver::id::Numbered)]
    pub struct ZeroRttSending;
}

impl<B: CryptoBackend, I> Numbered for ZeroRttReceiving<B, I> {
    type Number = <number::ZeroRttReceiving as Numbered>::Number;
}

impl<B: CryptoBackend> Numbered for ZeroRttSending<B> {
    type Number = <number::ZeroRttSending as Numbered>::Number;
}

macro_rules! early_keys {
    ($keys:ty, $start:ident) => {
        impl<T, P, L> Build<DriverPart<Part, T, P>, L, kind::Connection<T, P>> for $keys
        where
            T: Choices,
            P: LogicalPathKeys + PartStarts<T, P> + 'static,
            L: PartList<L>,
            DriverPart<Part, T, P>:
                nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
        {
            fn build<I: Pos>(
                _: &mut ConnectionStartOf<T, P>,
                _: &DriverConnectionArgs<T, P>,
                _: &ArgsOf<L>,
                _: View<'_, HNil, I>,
            ) -> Self {
                Self::$start
            }
        }

        impl<T, P, L> Component<DriverPart<Part, T, P>, L, kind::Connection<T, P>> for $keys
        where
            T: Choices,
            P: LogicalPathKeys + PartStarts<T, P> + 'static,
            L: PartList<L>,
            DriverPart<Part, T, P>:
                nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
        {
        }
    };
}

early_keys!(ZeroRttSending<T::Crypto>, None);
early_keys!(ZeroRttReceiving<T::Crypto, InstantOf<T>>, NotYet);
