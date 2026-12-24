//! A PATH_CHALLENGE whose data the random source fails to give.

use std::{cell::Cell, time::Duration};

use nitori_crypto::{
    Aead, AeadAlgorithm, AeadKeyLengthMismatchError, ExpandLength, Hash, HashAlgorithm,
    HeaderProtection, Hkdf, Issuer, Random, RandomError, Secret, Supported,
};
use nitori_crypto_aws_lc::AwsLcBackend;
use sakuya_connection::{share::SoleLogicalPath, v1::path_validation::PathValidationOf};
use sakuya_wire_v1::frame::Frame;

use super::{
    connection::{ObservedLinkPathRole, Parts},
    probe::{
        WaitClientChoices, WaitPair, client_link_role, decrypt_server_1rtt_frames,
        setup_wait_client_and_server, switch_to,
    },
};
use crate::{
    common::{self, TestLinkId, advance_to},
    fixtures::link,
};

thread_local! {
    static FAILS: Cell<bool> = const { Cell::new(false) };
    static ASKED: Cell<usize> = const { Cell::new(0) };
}

/// The aws-lc backend, whose random source fails while a test says so.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct FailingRandom;

pub(super) struct Token(());

impl FailingRandom {
    fn issue<A>(algorithm: A) -> Supported<Self, A> {
        Supported::new(Token(()), algorithm)
    }

    fn hash(algorithm: Supported<Self, HashAlgorithm>) -> Supported<AwsLcBackend, HashAlgorithm> {
        AwsLcBackend
            .hash_algorithm(algorithm.algorithm())
            .expect("only what aws-lc supports is issued")
    }

    fn aead(algorithm: Supported<Self, AeadAlgorithm>) -> Supported<AwsLcBackend, AeadAlgorithm> {
        AwsLcBackend
            .aead_algorithm(algorithm.algorithm())
            .expect("only what aws-lc supports is issued")
    }
}

impl Issuer for FailingRandom {
    type Token = Token;
}

impl Random for FailingRandom {
    fn random<const N: usize>(&self) -> Result<[u8; N], RandomError> {
        ASKED.set(ASKED.get() + 1);
        if FAILS.get() {
            return Err(RandomError);
        }
        AwsLcBackend.random()
    }
}

impl Hash for FailingRandom {
    type Running = <AwsLcBackend as Hash>::Running;

    fn hash_algorithm(&self, algorithm: HashAlgorithm) -> Option<Supported<Self, HashAlgorithm>> {
        AwsLcBackend
            .hash_algorithm(algorithm)
            .map(|supported| Self::issue(supported.algorithm()))
    }

    fn start(&self, algorithm: Supported<Self, HashAlgorithm>) -> Self::Running {
        AwsLcBackend.start(Self::hash(algorithm))
    }
}

impl Hkdf for FailingRandom {
    fn extract(
        &self,
        algorithm: Supported<Self, HashAlgorithm>,
        salt: &[u8],
        ikm: &[u8],
    ) -> Secret {
        AwsLcBackend.extract(Self::hash(algorithm), salt, ikm)
    }

    fn expand(
        &self,
        algorithm: Supported<Self, HashAlgorithm>,
        prk: &Secret,
        info: &[&[u8]],
        len: ExpandLength,
    ) -> Secret {
        AwsLcBackend.expand(Self::hash(algorithm), prk, info, len)
    }
}

impl Aead for FailingRandom {
    type Key = <AwsLcBackend as Aead>::Key;

    fn aead_algorithm(&self, algorithm: AeadAlgorithm) -> Option<Supported<Self, AeadAlgorithm>> {
        AwsLcBackend
            .aead_algorithm(algorithm)
            .map(|supported| Self::issue(supported.algorithm()))
    }

    fn aead_key(
        &self,
        algorithm: Supported<Self, AeadAlgorithm>,
        key: &[u8],
    ) -> Result<Self::Key, AeadKeyLengthMismatchError> {
        AwsLcBackend.aead_key(Self::aead(algorithm), key)
    }
}

impl HeaderProtection for FailingRandom {
    type Cipher = <AwsLcBackend as HeaderProtection>::Cipher;

    fn header_protection_cipher(
        &self,
        algorithm: Supported<Self, AeadAlgorithm>,
        key: &[u8],
    ) -> Result<Self::Cipher, AeadKeyLengthMismatchError> {
        AwsLcBackend.header_protection_cipher(Self::aead(algorithm), key)
    }
}

/// Lets the random source work again when dropped.
struct Failing;

impl Failing {
    fn start() -> Self {
        FAILS.set(true);
        ASKED.set(0);
        Self
    }
}

impl Drop for Failing {
    fn drop(&mut self) {
        FAILS.set(false);
    }
}

/// A confirmed pair whose client was told to move to the link given, while
/// its random source fails.
fn moving_without_random() -> (WaitPair, TestLinkId, Failing) {
    let pair = setup_wait_client_and_server(false);
    pair.drive_until_confirmed_with_spares();
    let target = link();
    assert_eq!(switch_to(&pair, &target), Ok(()));
    (pair, target, Failing::start())
}

/// Poll the client, and count the PATH_CHALLENGE frames it sent over
/// `target`.
fn challenges(pair: &WaitPair, target: &TestLinkId) -> usize {
    assert!(
        pair.client_outer
            .poll(&mut *pair.client_driver.borrow_mut())
            .is_pending()
    );
    let markings = common::take_sent_markings();
    common::take_sent()
        .into_iter()
        .zip(markings)
        .filter(|(_, (over, _))| over == target)
        .flat_map(|((_, datagram), _)| {
            decrypt_server_1rtt_frames(&mut pair.server.borrow_mut(), &datagram, &mut None)
        })
        .filter(|frame| matches!(frame, Frame::PathChallenge(_)))
        .count()
}

/// When the validation of `target` has its next challenge due, and when it
/// gives up.
fn validation_times(pair: &WaitPair, target: &TestLinkId) -> Option<(Duration, Duration)> {
    use nitori_driver::{driver::ViewField, structure::KeyAddress};
    use sakuya_connection::kind::{LinkPath, LogicalPath, PathValidation};

    type Node = LinkPath<WaitClientChoices, Parts>;
    let at = LogicalPath::<WaitClientChoices, Parts>::below(
        SoleLogicalPath,
        KeyAddress::below::<Node, _, _>(
            target.clone(),
            KeyAddress::<Node, Node>::child::<PathValidation<WaitClientChoices, Parts>, _>(()),
        ),
    );
    pair.client
        .borrow_mut()
        .operate(&at, |view| {
            let validation = ViewField::<PathValidationOf<WaitClientChoices>>::field(&view);
            Some((validation.resend_at()?, validation.abandon_at()?))
        })
        .unwrap()
        .flatten()
}

#[test]
fn a_challenge_without_random_data_is_tried_again_when_the_next_is_due() {
    let (pair, target, failing) = moving_without_random();
    assert_eq!(challenges(&pair, &target), 0);
    assert_eq!(ASKED.get(), 1);

    let (resend, _) = validation_times(&pair, &target).expect("the next challenge has its time");
    drop(failing);
    advance_to(resend);
    assert_eq!(challenges(&pair, &target), 1);
}

#[test]
fn a_validation_that_never_gets_random_data_gives_up() {
    let (pair, target, _failing) = moving_without_random();
    assert_eq!(challenges(&pair, &target), 0);
    let (resend, abandon) = validation_times(&pair, &target).expect("the next has its time");
    assert!(resend < abandon);
    advance_to(resend);
    assert_eq!(challenges(&pair, &target), 0);
    assert_eq!(ASKED.get(), 2, "it asks once each time");
    let (later, still) = validation_times(&pair, &target).expect("the next has its time");
    assert!(later > resend);
    assert_eq!(still, abandon);
    assert_eq!(
        client_link_role(&mut pair.client.borrow_mut(), &target),
        Some(ObservedLinkPathRole::Candidate)
    );
    advance_to(abandon);
    assert_eq!(challenges(&pair, &target), 0);
    assert_eq!(
        client_link_role(&mut pair.client.borrow_mut(), &target),
        None
    );
}
