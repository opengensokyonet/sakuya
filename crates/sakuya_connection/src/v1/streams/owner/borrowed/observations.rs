//! Observation waits live across short borrows and belong to the held half.
use super::*;
use crate::v1::application_handles::stream::ObservationPoll;

impl<T, P, F> SelectedReader<'_, T, P, F>
where
    T: Choices,
    P: ConnectionErrorsOf + StreamSetPositions,
    SendTypes<T, P>: HostSendStrategyTypes,
    F: StreamSetFamily<SendParameters = SendParametersOf<T>>
        + ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
    SelectedSetOf<T, P, F>: HeldEnds<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            StreamResetsOfParts<P>,
            SendParameters = SendParametersOf<T>,
        >,
{
    fn poll_peer_target(
        &mut self,
        cx: &mut Context<'_>,
        target: PeerReceiveTarget,
    ) -> ObservationPoll<PeerReceiveResult<<Self as PeerReceive>::Reset>, CloseCauseOf<T, P>> {
        let task = self.tasks.end.prepare(cx.waker(), self.queue);
        let cx = &mut Context::from_waker(&task);
        self.streams.poll_peer(self.id, cx, target)
    }
}

impl<T, P, F> PeerReceive for SelectedReader<'_, T, P, F>
where
    T: Choices,
    P: ConnectionErrorsOf + StreamSetPositions,
    SendTypes<T, P>: HostSendStrategyTypes,
    F: StreamSetFamily<SendParameters = SendParametersOf<T>>
        + ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
    SelectedSetOf<T, P, F>: HeldEnds<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            StreamResetsOfParts<P>,
            SendParameters = SendParametersOf<T>,
        >,
{
    type Reset = <StreamResetsOfParts<P> as StreamResets>::Remote;
    crate::v1::application_handles::stream::peer_polls!();
    fn withdraw_peer_wait(&mut self) {
        self.streams.withdraw_peer_wait(self.id)
    }
    fn accounted_end(&self) -> Result<VarInt, LayerEndedError<CloseCauseOf<T, P>>> {
        self.streams.accounted_end(self.id)
    }
}

impl<T, P, F> ReadProgress for SelectedReader<'_, T, P, F>
where
    T: Choices,
    P: ConnectionErrorsOf + StreamSetPositions,
    SendTypes<T, P>: HostSendStrategyTypes,
    F: StreamSetFamily<SendParameters = SendParametersOf<T>>
        + ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
    SelectedSetOf<T, P, F>: HeldEnds<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            StreamResetsOfParts<P>,
            SendParameters = SendParametersOf<T>,
        >,
{
    fn delivered_end(&self) -> Result<VarInt, LayerEndedError<CloseCauseOf<T, P>>> {
        self.streams.delivered_end(self.id)
    }
    fn reading_ended(&self) -> Result<bool, LayerEndedError<CloseCauseOf<T, P>>> {
        self.streams.reading_ended(self.id)
    }
}

impl<T, P, F> SelectedWriter<'_, T, P, F>
where
    T: Choices,
    P: ConnectionErrorsOf + StreamSetPositions,
    SendTypes<T, P>: HostSendStrategyTypes,
    F: StreamSetFamily<SendParameters = SendParametersOf<T>>
        + ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
    SelectedSetOf<T, P, F>: HeldEnds<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            StreamResetsOfParts<P>,
            SendParameters = SendParametersOf<T>,
        >,
{
    fn poll_send_target(
        &mut self,
        cx: &mut Context<'_>,
        target: SendTarget,
    ) -> ObservationPoll<SendProgress<<Self as LocalSend>::Reset>, CloseCauseOf<T, P>> {
        let task = self.tasks.end.prepare(cx.waker(), self.queue);
        let cx = &mut Context::from_waker(&task);
        self.streams.poll_send(self.id, cx, target)
    }
}

impl<T, P, F> LocalSend for SelectedWriter<'_, T, P, F>
where
    T: Choices,
    P: ConnectionErrorsOf + StreamSetPositions,
    SendTypes<T, P>: HostSendStrategyTypes,
    F: StreamSetFamily<SendParameters = SendParametersOf<T>>
        + ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
    SelectedSetOf<T, P, F>: HeldEnds<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            StreamResetsOfParts<P>,
            SendParameters = SendParametersOf<T>,
        >,
{
    type Reset = <<StreamResetsOfParts<P> as StreamResets>::Local as LocalResetTarget>::Confirmed;
    crate::v1::application_handles::stream::send_polls!();
    fn poll_stopped(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<ApplicationErrorCode>, LayerEndedError<CloseCauseOf<T, P>>>> {
        let task = self.tasks.stop.prepare(cx.waker(), self.queue);
        let cx = &mut Context::from_waker(&task);
        self.streams.poll_stopped(self.id, cx)
    }
    fn withdraw_send_wait(&mut self) {
        self.streams.withdraw_send_wait(self.id)
    }
    fn withdraw_stop_wait(&mut self) {
        self.streams.withdraw_stop_wait(self.id)
    }
}
