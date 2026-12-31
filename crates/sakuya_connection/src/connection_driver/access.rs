//! Connection loans use the same authority checks at every entry point.
use super::*;

impl<C: ConnectionComposition> ConnectionEntry<'_, '_, '_, C> {
    fn with_driver<R>(&mut self, op: impl FnOnce(&mut Self) -> R) -> R {
        op(self)
    }
    /// Run the composition's named operations.
    pub(crate) fn operate_named<R>(
        &mut self,
        f: impl FnOnce(<C::Driver as OperationSet>::Operations<'_>) -> R,
    ) -> Result<R, OperateError>
    where
        C::Driver: OperationSet,
    {
        match &mut self.tx {
            Entry::Loan(tx) => tx.with_named_operations(f),
            Entry::Claim(tx) => tx.with_named_operations(f),
        }
    }
}
macro_rules! access {
    () => {
        /// Lend publicly accessible needs. Internal mutations, requests and
        /// immediate reactions require separate authority.
        pub fn lend<K: NodeKind, N: PublicNeed, R>(
            &mut self,
            at: &KeyAddress<RootOf<C::Driver>, K>,
            f: impl for<'a> FnOnce(Lent<'a, C::Driver, K, N>) -> R,
        ) -> Result<Option<R>, OperateError>
        where
            C::Driver: Lend<K, N>,
        {
            self.lend_checked(at, AuthorizedProof::<N>::public(), f)
        }

        /// Lend the requested needs with their owner's proof.
        pub fn lend_authorized<K: NodeKind, N: AuthorizedNeed, R>(
            &mut self,
            at: &KeyAddress<RootOf<C::Driver>, K>,
            proof: N::Proof,
            f: impl for<'a> FnOnce(Lent<'a, C::Driver, K, N>) -> R,
        ) -> Result<Option<R>, OperateError>
        where
            C::Driver: Lend<K, N>,
        {
            self.lend_checked(at, AuthorizedProof::<N>::new(proof), f)
        }

        /// Consume authority checked before entering the enclosing borrow.
        pub fn lend_checked<K: NodeKind, N: AuthorizedNeed, R>(
            &mut self,
            at: &KeyAddress<RootOf<C::Driver>, K>,
            checked: AuthorizedProof<N>,
            f: impl for<'a> FnOnce(Lent<'a, C::Driver, K, N>) -> R,
        ) -> Result<Option<R>, OperateError>
        where
            C::Driver: Lend<K, N>,
        {
            let mut f = Some(f);
            self.with_driver(|entry| match &mut entry.tx {
                Entry::Loan(tx) => {
                    tx.lend_checked(at, checked, |loan| f.take().expect("one loan")(loan))
                }
                Entry::Claim(tx) => {
                    tx.lend_checked(at, checked, |loan| f.take().expect("one loan")(loan))
                }
            })
        }
        /// Inspect a complete operation view in a test composition.
        #[cfg(feature = "test-util")]
        pub fn operate<K: NodeKind, R>(
            &mut self,
            at: &KeyAddress<RootOf<C::Driver>, K>,
            f: impl for<'a> FnOnce(<C::Driver as OperationView<K>>::View<'a>) -> R,
        ) -> Result<Option<R>, OperateError>
        where
            C::Driver: OperationView<K>,
        {
            self.with_driver(|entry| match &mut entry.tx {
                Entry::Loan(tx) => tx.operate(at, f),
                Entry::Claim(tx) => tx.operate(at, f),
            })
        }

        /// Submit a request or a final close and request together in a test composition.
        #[cfg(feature = "test-util")]
        pub fn test_lend<K: NodeKind, N, R>(
            &mut self,
            at: &KeyAddress<RootOf<C::Driver>, K>,
            f: impl for<'a> FnOnce(Lent<'a, C::Driver, K, N>) -> R,
        ) -> Result<Option<R>, OperateError>
        where
            C::Driver: Lend<K, N>,
            N: fixture::RequestLoan,
        {
            self.lend_authorized::<K, N, R>(at, N::fixture_proof(), f)
        }
    };
    (outer) => {
        access!();
        /// The outstanding application choice, if any.
        pub fn selection(&mut self) -> Option<v1::continuation::Selection> {
            self.with_driver(|entry| entry.selection())
        }
        /// Exercise the composition's named operations in a test.
        #[cfg(feature = "test-util")]
        pub fn operate_named<R>(
            &mut self,
            f: impl FnOnce(<C::Driver as OperationSet>::Operations<'_>) -> R,
        ) -> Result<R, OperateError>
        where
            C::Driver: OperationSet,
        {
            self.with_driver(|entry| entry.operate_named(f))
        }
    };
}
impl<C: ConnectionComposition> ConnectionEntry<'_, '_, '_, C> {
    access!();
}
impl<C: ConnectionComposition> Connection<C> {
    access!(outer);
}
impl<S: ConnectionState<Composition = C>, C: ConnectionComposition> ConnectionDriver<S> {
    access!(outer);
}

#[cfg(feature = "test-util")]
mod fixture {
    use crate::{SAKUYA_AUTH, SakuyaAuth, v1::close::CloseReasonRecord};
    use nitori_driver::{
        driver::AuthorizedNeed,
        need::{Mut, Requests},
        request::NodeRequest,
        structure::NodeKind,
    };
    use nitori_hetero::{List, list};

    // Only these fixture operations can inject a structural request. Do not
    // make arbitrary Mut, Fire or Wakes available through the test feature.
    pub trait RequestLoan: AuthorizedNeed {
        fn fixture_proof() -> Self::Proof;
    }
    impl<R: NodeKind, K: NodeKind> RequestLoan for Requests<NodeRequest<R, K>>
    where
        Self: AuthorizedNeed<Proof = SakuyaAuth>,
    {
        fn fixture_proof() -> Self::Proof {
            SAKUYA_AUTH
        }
    }
    impl<R: NodeKind, K: NodeKind, J: NodeKind> RequestLoan
        for List![Requests<NodeRequest<R, K>>, Requests<NodeRequest<R, J>>]
    where
        Self: AuthorizedNeed<Proof = List![SakuyaAuth, SakuyaAuth]>,
    {
        fn fixture_proof() -> Self::Proof {
            list![SAKUYA_AUTH, SAKUYA_AUTH]
        }
    }
    impl<R: NodeKind, C: 'static> RequestLoan
        for List![Mut<CloseReasonRecord<C>>, Requests<NodeRequest<R, R>>]
    where
        Self: AuthorizedNeed<Proof = List![SakuyaAuth, SakuyaAuth]>,
    {
        fn fixture_proof() -> Self::Proof {
            list![SAKUYA_AUTH, SAKUYA_AUTH]
        }
    }
}
#[cfg(feature = "test-util")]
impl<C: ConnectionComposition> ConnectionEntry<'_, '_, '_, C> {
    /// Read the base part's terminal records in a test fixture.
    pub fn test_ended<R>(
        &self,
        read: impl FnOnce(
            v1::application_handles::entry::ConnectionEnded<
                CloseCauseOf<C::Choices, C::Protocol>,
                &ConnectionHandleRemainsOf<C::Choices, C::Protocol>,
            >,
        ) -> R,
    ) -> Option<R> {
        if !self.is_stopped() {
            return None;
        }
        let reason = self.reason();
        self.records().base().lend_filled(|kept| {
            Some(read(v1::application_handles::entry::ConnectionEnded {
                reason,
                kept,
            }))
        })
    }
}
