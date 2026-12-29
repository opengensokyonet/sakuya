use super::*;

/// The intake of the ranked strategy: intents published through it wait in
/// the zone it shares with the core until a planner of the core plans, and
/// end with the connection's close reason once the connection closed.
pub struct RankedSendIntake<I: SendStrategyTypes> {
    pub(super) published: Arc<Mutex<Vec<Published<I::SendIntents>>>>,
    pub(super) zone: Arc<SyncZone<I::CloseCause>>,
}

impl<I: SendStrategyTypes> Clone for RankedSendIntake<I> {
    fn clone(&self) -> Self {
        Self {
            published: Arc::clone(&self.published),
            zone: Arc::clone(&self.zone),
        }
    }
}

impl<I: SendStrategyTypes> fmt::Debug for RankedSendIntake<I> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RankedSendIntake").finish_non_exhaustive()
    }
}

/// Every intent published through the intake gives back its ticket: the
/// application's content is read and withdrawn by its holder.
impl<I: SendStrategyTypes, J: SendIntent> PublishOutcome<J, AnyActiveLinkPath>
    for RankedSendIntake<I>
{
    type Outcome = CellIntentTicket<I::CloseCause>;
}

impl<I, J, Idx> SharedPublishTo<J, AnyActiveLinkPath, Idx> for RankedSendIntake<I>
where
    I: SendStrategyTypes,
    J: SendIntent,
    I::SendIntents: InjectSendIntent<J, Idx> + RankedIntent,
{
    fn publish_to(&self, intent: J, _: AnyActiveLinkPath) -> CellIntentTicket<I::CloseCause> {
        let intent = <I::SendIntents as InjectSendIntent<J, Idx>>::inject(intent);
        let min = I::min_lengths(&intent);
        let class = I::flight_class(&intent);
        let cell = IntentCell::new(min, intent.ready_len(), class);
        // Whether the connection closed is read under the lock the close
        // takes the published intents under: none is left waiting.
        let taken = {
            let mut published = lock(&self.published);
            if self.zone.closed.get().is_some() {
                cell.leave_waiting(ENDED);
                false
            } else {
                published.push(Published {
                    intent,
                    cell: Arc::clone(&cell),
                });
                true
            }
        };
        if taken {
            self.zone.content_changed(ContentChange::Needs {
                class,
                need: min.as_last,
            });
        }
        CellIntentTicket {
            cell: Some(cell),
            zone: Arc::clone(&self.zone),
        }
    }
}

impl<I: SendStrategyTypes> HoldWakes for RankedSendIntake<I> {
    type Hold = RankedWakeHold<I::CloseCause>;

    fn hold_wakes(&self) -> Self::Hold {
        RankedWakeHold::new(&self.zone)
    }
}

impl<I: SendStrategyTypes> SendIntentIntake<AnyActiveLinkPath> for RankedSendIntake<I> {
    type Handle<J: SendIntent, Idx>
        = IntakeSendIntentHandle<Self, J, Idx>
    where
        Self: SharedPublishTo<J, AnyActiveLinkPath, Idx>;

    fn handle<J: SendIntent, Idx>(&self) -> Self::Handle<J, Idx>
    where
        Self: SharedPublishTo<J, AnyActiveLinkPath, Idx>,
    {
        IntakeSendIntentHandle::new(self.clone())
    }
}
