//! A server can lend its QUIC state to a different caller while signing.
use super::*;
use alloc::rc::Rc;
use core::{
    cell::Cell,
    future::{Future, poll_fn},
};
use kasen_handshake::{
    cipher_suite::CipherSuite,
    server::{choice::GroupPreference, engine::ServerHandshakeSettings},
};
use nitori_crypto::{NamedGroup, Signature, SignatureScheme, SigningKey};

#[derive(Default)]
struct Permission {
    granted: Cell<bool>,
    waiter: RefCell<Option<Waker>>,
}

impl Permission {
    fn grant(&self) {
        self.granted.set(true);
        let waker = self.waiter.take().expect("the signer was waiting");
        waker.wake();
    }
}

/// Only the wait belongs to this wrapper. The certificate's own key
/// chooses the supported schemes and signs the original message.
struct PausedKey<K> {
    key: K,
    side: Rc<RefCell<Side>>,
    permission: Rc<Permission>,
}

impl<K> PausedKey<K> {
    fn check_access(&self) {
        let side = self
            .side
            .try_borrow_mut()
            .expect("the engine holds no loan");
        assert_eq!(side.events.last(), Some(&Event::HandshakeKeys));
    }
}

impl<K: SigningKey> SigningKey for PausedKey<K> {
    type Error = K::Error;
    type Signing<'a>
        = impl Future<Output = Result<Signature, Self::Error>> + 'a
    where
        Self: 'a;

    fn schemes(&self) -> &[SignatureScheme] {
        self.key.schemes()
    }

    fn sign<'a>(&'a self, scheme: SignatureScheme, message: &'a [u8]) -> Self::Signing<'a> {
        self.check_access();
        async move {
            poll_fn(|cx| {
                self.check_access();
                if self.permission.granted.get() {
                    Poll::Ready(())
                } else {
                    let _ = self.permission.waiter.replace(Some(cx.waker().clone()));
                    Poll::Pending
                }
            })
            .await;
            self.key.sign(scheme, message).await
        }
    }
}

#[test]
fn the_server_returns_the_connection_before_and_during_certificate_signing() {
    let clock = tls::tls_clock();
    let limits = MessageLimits::default();
    let mut client =
        Side::new(CryptoReceiveCapacities::client(limits, 20_000, 70_000, 20_000).unwrap());
    let shared = Rc::new(RefCell::new(Side::new(
        CryptoReceiveCapacities::server(limits, false, 20_000, 4096).unwrap(),
    )));
    let permission = Rc::new(Permission::default());
    let key = PausedKey {
        key: tls::pki::key(2),
        side: Rc::clone(&shared),
        permission: Rc::clone(&permission),
    };
    let mut targets = SniTargets::new();
    targets.insert("example.com", "web", vec![tls::h3()]);
    let engine = ServerHandshake::new(
        <ServerEngine as ServerHandshakeSteps>::Crypto::default(),
        PreferenceTable::new(
            vec![CipherSuite::TLS_AES_128_GCM_SHA256],
            vec![NamedGroup::X25519],
            GroupPreference::KeyShareFirst,
        ),
        tls::server_tickets(&clock),
        PassThroughLayers,
        targets,
        CertifiedKey::new(vec![Bytes::from(tls::pki::leaf())], key).unwrap(),
        NoCertificateRequest,
        clock.clone(),
        (),
        ServerHandshakeSettings::default(),
    );

    let mut client_work = pin!(LentCall::<Side, _>::new(client::Handshake::new(
        client_engine(tls::client_configuration(&clock, 1)),
    )));
    assert!(poll!(client_work, client).is_pending());
    client.deliver(&mut shared.borrow_mut());

    let mut server_work = pin!(LentCall::<Side, _>::new(server::Handshake::new(
        engine, None, limits,
    )));
    let wakes = Arc::new(Wakes::default());
    let waker = Waker::from(Arc::clone(&wakes));
    let mut cx = Context::from_waker(&waker);
    let mut poll_server = || {
        let view = pin!(SideView::Shared(&shared));
        server_work.as_mut().poll_return_with_views(view, &mut cx)
    };
    assert!(poll_server().is_pending());
    assert!(permission.waiter.borrow().is_some());

    // The caller can drain the flight up to Certificate before signing
    // completes. The client still needs CertificateVerify and Finished.
    {
        let mut side = shared
            .try_borrow_mut()
            .expect("the caller has the side back");
        assert_eq!(
            side.events,
            [Event::Negotiated { resumed: false }, Event::HandshakeKeys]
        );
        side.deliver(&mut client);
    }
    assert!(poll!(client_work, client).is_pending());
    let before = wakes.0.load(Ordering::Relaxed);
    permission.grant();
    assert!(wakes.0.load(Ordering::Relaxed) > before);
    assert!(poll_server().is_pending());
    {
        let mut side = shared.borrow_mut();
        assert_eq!(side.events.last(), Some(&Event::ServerCanSend));
        side.deliver(&mut client);
    }

    assert!(matches!(poll!(client_work, client), Poll::Ready(Ok(_))));
    assert_eq!(
        client.events.last(),
        Some(&Event::ClientComplete {
            early: EarlyDataOutcome::NotOffered,
            resumed: false,
        })
    );
    let before = wakes.0.load(Ordering::Relaxed);
    client.deliver(&mut shared.borrow_mut());
    assert!(wakes.0.load(Ordering::Relaxed) > before);
    assert!(matches!(poll_server(), Poll::Ready(Ok(_))));
    assert_eq!(
        shared.borrow().events.last(),
        Some(&Event::ServerComplete { resumed: false })
    );
}
