//! Reconciling 1-RTT keys and waking link planners when a path's `SendSide`
//! ends while closing (`Open` ended, `BeforeDraining` alive, unsealed close packet).

use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Wake, Waker},
    time::Duration,
};

use nitori_crypto_aws_lc::AwsLcBackend;
use sakuya_connection::{
    kind::{BeforeDraining, ConnectionRequest, LinkPath, Open},
    protocol::{OneRttKeyOf, VersionOf},
    send_strategy::LinkPathRoleKind,
    v1::{
        application_handles::connection::ConnectionHandle, close_packet::ClosePacket,
        keys::OneRttKeys, send_planning::DriverLinkPathPlannerOf,
    },
};
use sakuya_wire_v1::encryption_level::EncryptionLevel;

use super::*;

type ClientKeys =
    OneRttKeys<AwsLcBackend, Duration, VersionOf<Parts>, OneRttKeyOf<AwsLcBackend, Parts>>;

struct WakeCounter(AtomicUsize);

impl Wake for WakeCounter {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

fn one_rtt_discarded() -> Vec<Role> {
    common::events::recorded(Role::Client)
        .into_iter()
        .filter_map(|event| match event {
            common::events::Recorded::KeyDiscarded(key) if key.level == EncryptionLevel::OneRtt => {
                Some(key.sender)
            }
            _ => None,
        })
        .collect()
}

#[test]
fn ending_send_side_during_closing_discards_send_keys_and_wakes_draining_planner() {
    let (links, _stream) = TwoLinks::path_zero_full();
    let extra = links.extra.clone();
    let path_zero = links.path_zero.clone();

    // Hold ADDITIONAL_PATH's stream batch inside handover_batch so its send_path task
    // stays parked across closing and does not seal its ClosePacket yet.
    common::plan_sends([common::SendOutcome::Hold(0)]);
    links.poll();

    // Close the connection and poll once: Open ends, BeforeDraining stays alive,
    // PathId::ZERO seals its ClosePacket, while ADDITIONAL_PATH remains unsealed.
    ConnectionHandle::new(links.client.clone())
        .unwrap()
        .close(common::AppClose(7));
    links.poll();

    let extra_at = Path::below(
        ADDITIONAL_PATH,
        KeyAddress::child::<LinkPath<ClientChoices, Parts>, _>(extra),
    );
    {
        let mut client = links.client.borrow_mut();
        assert_eq!(
            client
                .operate(&Open::<ClientChoices, Parts>::at(), |_| ())
                .unwrap(),
            None,
            "Open must have ended"
        );
        assert_eq!(
            client
                .operate(
                    &KeyAddress::<Root, _>::child::<BeforeDraining<ClientChoices, Parts>, _>(()),
                    |_| (),
                )
                .unwrap(),
            Some(()),
            "BeforeDraining must remain alive"
        );

        let zero_sealed = client
            .operate(
                &Path::below(
                    PathId::ZERO,
                    KeyAddress::child::<LinkPath<ClientChoices, Parts>, _>(path_zero),
                ),
                |view| ViewField::<ClosePacket>::field(&view).sealed().is_some(),
            )
            .unwrap()
            .unwrap();
        assert!(zero_sealed, "PathId::ZERO ClosePacket must be sealed");

        let (extra_sealed, extra_planner_role) = client
            .operate(&extra_at, |view| {
                (
                    ViewField::<ClosePacket>::field(&view).sealed().is_some(),
                    ViewField::<DriverLinkPathPlannerOf<ClientChoices, Parts>>::field(&view).role(),
                )
            })
            .unwrap()
            .unwrap();
        assert!(
            !extra_sealed,
            "ADDITIONAL_PATH ClosePacket must remain unsealed"
        );
        assert_eq!(extra_planner_role, Some(LinkPathRoleKind::Closing));

        let (has_send, has_recv) = client
            .operate(&KeyAddress::<Root, _>::here(), |view| {
                let keys = ViewField::<ClientKeys>::field(&view);
                (keys.send().is_some(), keys.receive().is_some())
            })
            .unwrap()
            .unwrap();
        assert!(has_send && has_recv);
    }
    assert_eq!(one_rtt_discarded(), []);

    // Install a tracking waker on ADDITIONAL_PATH's planner, then end its SendSide.
    let planner_wakes = Arc::new(WakeCounter(AtomicUsize::new(0)));
    let planner_waker = Waker::from(Arc::clone(&planner_wakes));
    links
        .client
        .borrow_mut()
        .operate(&extra_at, |view| {
            ViewField::<DriverLinkPathPlannerOf<ClientChoices, Parts>>::into_field(view)
                .keep_send_waker(&planner_waker);
        })
        .unwrap()
        .unwrap();

    request!(
        links.client.borrow_mut(),
        ConnectionRequest::EndSendSide(ADDITIONAL_PATH)
    );

    // OneRttKeys immediately transitions to ReceiveOnly, and the link planner
    // becomes Draining and is woken.
    assert_eq!(one_rtt_discarded(), [Role::Client]);
    {
        let mut client = links.client.borrow_mut();
        let (has_send, has_recv) = client
            .operate(&KeyAddress::<Root, _>::here(), |view| {
                let keys = ViewField::<ClientKeys>::field(&view);
                (keys.send().is_some(), keys.receive().is_some())
            })
            .unwrap()
            .unwrap();
        assert!(!has_send, "1-RTT send keys must be discarded immediately");
        assert!(
            has_recv,
            "1-RTT receive keys must be kept while PathId::ZERO closes"
        );

        let extra_planner_role = client
            .operate(&extra_at, |view| {
                ViewField::<DriverLinkPathPlannerOf<ClientChoices, Parts>>::field(&view).role()
            })
            .unwrap()
            .unwrap();
        assert_eq!(extra_planner_role, Some(LinkPathRoleKind::Draining));
    }
    assert!(
        planner_wakes.0.load(Ordering::SeqCst) > 0,
        "UpdatePlannersOnSendSideEnd must wake the draining link planner"
    );

    common::release_held_send();
    links.poll();
}
