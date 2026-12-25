//! The host waits for a path's validation through its connection handle:
//! the address and the ability to carry 1200 bytes both validated, or the
//! one that gave up first.
//!
//! The test links cannot deliver packets on an additional path, so no
//! PATH_RESPONSE validates path one here: `conclude` fires the point a
//! validation's conclusion is told at, at path one's link path, as the
//! receiving of a response does. A validation that gives up runs as it
//! does in the connection, by its deadline.

use super::*;
use crate::client::{PathLossAnswer, answer_path_loss, take_path_loss_asked};
use core::{pin::pin, task::Poll};
use sakuya_connection::{
    kind::{ConnectionRequest, LinkPath, LinkPathStart, PathValidation},
    role::LinkPathInitialRole,
    send_strategy::LinkPathRoleKind,
    v1::path_availability::PathLossReason,
    v1::path_validation::{PathValidationOf, PathValidationOutcome},
};
use sakuya_connection_multipath::application::{
    AbandonPaths, OpenPaths, PathHandle, PathValidated, PathValidationError,
};
use sakuya_wire_multipath::error::{APPLICATION_ABANDON_PATH, PATH_UNSTABLE_OR_POOR};

type Handle = ConnectionHandle<Rc<RefCell<ConnectionDriver<client::ClientDriver>>>>;

// Path one, opened over the extra link, and its link path built.
fn opened(links: &TwoLinks) -> PathHandle<Handle> {
    let handle = ConnectionHandle::new(Rc::clone(&links.client));
    let opened = handle
        .try_open_path(TestLink(links.extra.clone()))
        .expect("path one is prepared");
    links.poll();
    opened
}

fn link_path(links: &TwoLinks) -> KeyAddress<Root, LinkPath<ClientChoices, Parts>> {
    Path::below(
        ADDITIONAL_PATH,
        KeyAddress::child::<LinkPath<ClientChoices, Parts>, _>(links.extra.clone()),
    )
}

fn validation_node(links: &TwoLinks) -> KeyAddress<Root, PathValidation<ClientChoices, Parts>> {
    Path::below(
        ADDITIONAL_PATH,
        KeyAddress::below::<LinkPath<ClientChoices, Parts>, _, _>(
            links.extra.clone(),
            KeyAddress::child::<PathValidation<ClientChoices, Parts>, _>(()),
        ),
    )
}

// A validation of path one's link path concluded with `outcome`.
fn conclude(links: &TwoLinks, outcome: PathValidationOutcome) {
    links
        .client
        .borrow_mut()
        .operate_named(|mut operations| {
            operations.conclude_validation(&link_path(links), |mut firing| firing.fire(outcome))
        })
        .unwrap()
        .unwrap()
        .expect("path one has its link path");
}

#[test]
fn a_path_is_validated_once_its_address_and_its_minimum_are() {
    let links = TwoLinks::prepared();
    let path = opened(&links);
    let task = Task::new();
    let mut validated = pin!(path.validated());
    assert!(task.poll(validated.as_mut()).is_pending());

    // The address alone leaves the wait pending.
    conclude(&links, PathValidationOutcome::AddressValidated);
    assert_eq!(task.woken(), 0);
    assert!(task.poll(validated.as_mut()).is_pending());

    conclude(&links, PathValidationOutcome::Validated);
    assert!(task.woken() > 0);
    assert!(matches!(task.poll(validated.as_mut()), Poll::Ready(Ok(()))));

    // A later validation that gives up, as a migration's, changes nothing.
    conclude(&links, PathValidationOutcome::AddressFailed);
    let again = pin!(path.validated());
    assert!(matches!(task.poll(again), Poll::Ready(Ok(()))));
}

#[test]
fn a_path_whose_minimum_is_unsupported_is_not_validated() {
    let links = TwoLinks::prepared();
    let path = opened(&links);
    let task = Task::new();
    let mut validated = pin!(path.validated());
    assert!(task.poll(validated.as_mut()).is_pending());
    conclude(&links, PathValidationOutcome::AddressValidated);
    conclude(&links, PathValidationOutcome::MinimumUnsupported);
    assert!(task.woken() > 0);
    assert!(matches!(
        task.poll(validated.as_mut()),
        Poll::Ready(Err(PathValidationError::MinimumUnsupported))
    ));
}

#[test]
fn a_failed_active_link_does_not_override_a_candidates_success() {
    let links = TwoLinks::prepared();
    let path = opened(&links);
    let candidate = link();
    request!(
        links.client.borrow_mut(),
        ConnectionRequest::AddLinkPath {
            path: ADDITIONAL_PATH,
            link: candidate.clone(),
            start: LinkPathStart {
                link: TestLink(candidate.clone()),
                role: LinkPathInitialRole::Candidate {
                    activate_on_validation: false,
                },
                peer_switched_local_id: false,
                amplification_prepayment: 0,
                validation: None,
                peer_address_may_change: false,
            },
        }
    );
    let task = Task::new();
    let mut validated = pin!(path.validated());
    assert!(task.poll(validated.as_mut()).is_pending());
    conclude(&links, PathValidationOutcome::AddressFailed);
    assert_eq!(task.woken(), 0);
    assert!(task.poll(validated.as_mut()).is_pending());
    let at = Path::below(
        ADDITIONAL_PATH,
        KeyAddress::child::<LinkPath<ClientChoices, Parts>, _>(candidate),
    );
    links
        .client
        .borrow_mut()
        .operate_named(|mut operations| {
            operations.conclude_validation(&at, |mut firing| {
                firing.fire(PathValidationOutcome::Validated);
            })
        })
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(task.woken() > 0);
    assert!(matches!(task.poll(validated), Poll::Ready(Ok(()))));
}

// Path one only has a candidate link path, whose validation gives up by
// its deadline: the path's address is not validated, and the connection
// stays open.
#[test]
fn a_candidate_that_gives_up_leaves_its_path_unvalidated() {
    let links = TwoLinks::prepared();
    request!(
        links.client.borrow_mut(),
        ConnectionRequest::AddLinkPath {
            path: ADDITIONAL_PATH,
            link: links.extra.clone(),
            start: LinkPathStart {
                link: TestLink(links.extra.clone()),
                role: LinkPathInitialRole::Candidate {
                    activate_on_validation: false,
                },
                peer_switched_local_id: false,
                amplification_prepayment: 0,
                validation: None,
                peer_address_may_change: false,
            },
        }
    );
    links.poll();
    let abandon_at = links
        .client
        .borrow_mut()
        .operate(&validation_node(&links), |view| {
            ViewField::<PathValidationOf<ClientChoices>>::field(&view).abandon_at()
        })
        .unwrap()
        .flatten()
        .expect("the candidate's first challenge was sent");

    let handle: Handle = ConnectionHandle::new(Rc::clone(&links.client));
    let task = Task::new();
    let mut validated = pin!(handle.path_validated(ADDITIONAL_PATH));
    assert!(task.poll(validated.as_mut()).is_pending());
    let from = sent_count();
    advance_to(abandon_at);
    links.poll();
    assert!(task.woken() > 0);
    assert!(matches!(
        task.poll(validated.as_mut()),
        Poll::Ready(Err(PathValidationError::AddressNotValidated))
    ));
    // The path was not the host's to abandon: a candidate's failure only
    // ends its link path.
    assert!(
        sent_from(from)
            .iter()
            .all(|packet| packet.abandons.is_none())
    );
    let open = links
        .client
        .borrow_mut()
        .operate(&KeyAddress::<Root, _>::here(), |view| {
            ViewField::<CloseReasonRecord<v1::CloseCauseOf<ClientChoices, Parts>>>::field(&view)
                .reason()
                .is_none()
        })
        .unwrap()
        .unwrap();
    assert!(open);
}

// The handshake validated the initial path.
#[test]
fn the_initial_path_is_validated() {
    let links = TwoLinks::prepared();
    let handle: Handle = ConnectionHandle::new(Rc::clone(&links.client));
    let task = Task::new();
    assert!(matches!(
        task.poll(pin!(handle.path_validated(PathId::ZERO))),
        Poll::Ready(Ok(()))
    ));
}

// How long the validation of a path's link path waits for a response, once
// its challenge was sent: `None` without a challenge sent.
pub(super) fn gives_up_at(links: &TwoLinks, path: PathId, link: &TestLinkId) -> Option<Duration> {
    links
        .client
        .borrow_mut()
        .operate(
            &Path::below(
                path,
                KeyAddress::below::<LinkPath<ClientChoices, Parts>, _, _>(
                    link.clone(),
                    KeyAddress::child::<PathValidation<ClientChoices, Parts>, _>(()),
                ),
            ),
            |view| ViewField::<PathValidationOf<ClientChoices>>::field(&view).abandon_at(),
        )
        .unwrap()
        .flatten()
}

fn has_link_path(links: &TwoLinks) -> bool {
    let link = Path::below(
        ADDITIONAL_PATH,
        KeyAddress::child::<LinkPath<ClientChoices, Parts>, _>(links.extra.clone()),
    );
    links
        .client
        .borrow_mut()
        .operate(&link, |_| ())
        .unwrap()
        .is_some()
}

pub(super) fn closed(links: &TwoLinks) -> bool {
    !links
        .client
        .borrow_mut()
        .operate(&KeyAddress::<Root, _>::here(), |view| {
            ViewField::<CloseReasonRecord<v1::CloseCauseOf<ClientChoices, Parts>>>::field(&view)
                .reason()
                .is_none()
        })
        .unwrap()
        .unwrap()
}

// A link path an endpoint opens over a link on a path other than the
// initial one has to validate the peer's address (RFC 10069 §3.1) as a
// candidate does, though it starts active; the initial path's, which the
// handshake validated, sends no challenge. A client's link address needs
// no validation, so the challenge's datagram is expanded to 1200 bytes,
// and one response would validate both the address and the minimum.
#[test]
fn an_opened_path_challenges_its_address_but_the_initial_path_does_not() {
    let links = TwoLinks::prepared();
    common::take_sent();
    common::take_sent_markings();
    let _path = opened(&links);

    let sent = common::take_sent();
    let markings = common::take_sent_markings();
    assert_eq!(sent.len(), markings.len());
    let on_extra = sent
        .iter()
        .zip(&markings)
        .filter(|(_, (link, _))| *link == links.extra)
        .map(|((_, datagram), _)| datagram.len())
        .collect::<Vec<_>>();
    assert!(
        on_extra.iter().any(|&len| len >= 1200),
        "the challenge was sent expanded over the extra link: {on_extra:?}"
    );
    assert!(gives_up_at(&links, ADDITIONAL_PATH, &links.extra).is_some());
    assert!(gives_up_at(&links, PathId::ZERO, &links.path_zero).is_none());
}

// The path opened over a link that cannot be validated fails its address
// validation when the deadline passes: the connection stays open, the
// path's link path ends, the path is abandoned for its poor performance,
// and the host waiting on its validation learns that the address was not.
#[test]
fn an_opened_path_that_fails_validation_is_abandoned_and_the_connection_stays() {
    let links = TwoLinks::prepared();
    let path = opened(&links);
    let task = Task::new();
    let mut validated = pin!(path.validated());
    assert!(task.poll(validated.as_mut()).is_pending());
    let deadline =
        gives_up_at(&links, ADDITIONAL_PATH, &links.extra).expect("the path's challenge was sent");

    let from = sent_count();
    advance_to(deadline);
    links.poll();
    assert!(task.woken() > 0);
    assert!(matches!(
        task.poll(validated.as_mut()),
        Poll::Ready(Err(PathValidationError::AddressNotValidated))
    ));
    assert!(!closed(&links), "the connection stays open");
    assert!(!has_link_path(&links), "the failed link path ended");

    let sent = sent_from(from);
    assert!(
        sent.iter()
            .any(|packet| packet.abandons == Some(PATH_UNSTABLE_OR_POOR)),
        "{sent:?}"
    );
    assert!(!links.has_send_side(), "the path stopped sending");
    let stopped = pin!(path.sending_stopped());
    assert!(task.poll(stopped).is_ready());

    // The initial path goes on.
    let handle: Handle = ConnectionHandle::new(Rc::clone(&links.client));
    assert!(matches!(
        task.poll(pin!(handle.path_validated(PathId::ZERO))),
        Poll::Ready(Ok(()))
    ));
    assert!(
        task.poll(pin!(handle.path_sending_stopped(PathId::ZERO)))
            .is_pending()
    );
}

// With no other path to carry anything, the connection's policy for losing
// its last usable path decides, as for any path lost: the default closes.
// The policy learns that this endpoint abandons the path, as it does for a
// failed address, not that the path cannot carry 1200 bytes.
#[test]
fn an_opened_path_that_fails_validation_with_no_other_path_asks_the_policy() {
    last_path_fails(PathLossAnswer::Close);
}

#[test]
fn an_address_failure_can_end_the_last_path_silently() {
    last_path_fails(PathLossAnswer::CloseSilently);
}

fn last_path_fails(answer: PathLossAnswer) {
    use sakuya_connection::v1::{
        application_handles::capabilities::CloseConnection, events::EventInitiator,
    };

    let links = TwoLinks::prepared();
    answer_path_loss(answer);
    let _path = opened(&links);
    let deadline =
        gives_up_at(&links, ADDITIONAL_PATH, &links.extra).expect("the path's challenge was sent");
    // Path zero is abandoned, and its PATH_ABANDON written, over path one.
    request!(
        links.client.borrow_mut(),
        ConnectionRequest::AbandonPath {
            path: PathId::ZERO,
            error: APPLICATION_ABANDON_PATH,
        }
    );
    links.poll();
    assert!(!closed(&links));

    assert!(take_path_loss_asked().is_empty());

    advance_to(deadline);
    let from = sent_count();
    let poll = links.outer.poll(&mut *links.client_driver.borrow_mut());
    assert_eq!(poll.is_ready(), answer == PathLossAnswer::CloseSilently);
    assert_eq!(sent_count(), from, "a failed address carries no close");
    let handle: Handle = ConnectionHandle::new(Rc::clone(&links.client));
    let reason = ready(handle.closed());
    assert!(
        matches!(reason, CloseReason::Local(ref cause) if matches!(**cause,
            LocalCloseCause::LastPathAbandoned {
                initiator: EventInitiator::Local,
                error_code: PATH_UNSTABLE_OR_POOR,
            }
        )),
        "{reason:?}"
    );
    if answer == PathLossAnswer::Close {
        let mut client = links.client.borrow_mut();
        assert_eq!(
            link_role!(client, ClientChoices, ADDITIONAL_PATH, &links.extra),
            Some(LinkPathRoleKind::Draining)
        );
    }
    let asked = take_path_loss_asked();
    assert_eq!(
        asked
            .iter()
            .map(|asked| (asked.reason, asked.has_link))
            .collect::<Vec<_>>(),
        [(PathLossReason::LocalAbandonment, true)],
        "{asked:?}"
    );
}
