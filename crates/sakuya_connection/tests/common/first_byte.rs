//! First-byte dispatchers that forward a transport's exact identity.
use sakuya_link::{Link, LinkId, OutgoingDatagram, ReceivedDatagram};

macro_rules! wrapper {
    ($name:ident, $($query:tt)*) => {
        #[derive(Clone)]
        pub struct $name<L>(pub L);
        impl<L: Link + 'static> Link for $name<L> {
            $($query)*
            type Local = L::Local;
            type Peer = L::Peer;
            type Instant = <L as Link>::Instant;
            type LentPayload<'a> = <L as Link>::LentPayload<'a>;
            type RecvError = <L as Link>::RecvError;
            type Recv<'a> = core::future::Pending<Result<ReceivedDatagram<Self::LentPayload<'a>, Self>, Self::RecvError>>;
            type Ended = <L as Link>::Ended;
            type MaxDatagramSizeError = <L as Link>::MaxDatagramSizeError;
            type SendError = <L as Link>::SendError;
            type Send<'a> = <L as Link>::Send<'a>;
            type MaxDatagramSizeChanged = <L as Link>::MaxDatagramSizeChanged;
            fn id(&self) -> &LinkId<L::Local, L::Peer> { self.0.id() }
            fn may_mark_ecn(&self) -> bool { self.0.may_mark_ecn() }
            fn max_datagram_size(&self) -> Result<usize, Self::MaxDatagramSizeError> { self.0.max_datagram_size() }
            fn recv(&self) -> Self::Recv<'_> { core::future::pending() }
            fn ended(&self) -> Self::Ended { self.0.ended() }
            fn send<'a>(&self, batch: &'a [OutgoingDatagram<'a>]) -> Self::Send<'a> { self.0.send(batch) }
            fn max_datagram_size_changed(&self) -> Self::MaxDatagramSizeChanged { self.0.max_datagram_size_changed() }
        }
    }
}
wrapper!(Multiplexed,);
wrapper!(
    Explicit,
    fn allows_any_first_byte(&self) -> bool {
        false
    }
);
