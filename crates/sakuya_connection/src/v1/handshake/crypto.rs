//! Map CRYPTO input and output failures to the connection's protocol parts.

use super::*;
use crate::{
    part::BasePartIndex,
    v1::{
        advancing::version_resumption_scope,
        crypto::{
            CryptoWindowError, CryptoWindowState, HandshakeWindow, InitialWindow, OneRttWindow,
        },
        error::{ConnectionError, V1ConnectionErrorOf},
        receive::v1_error,
    },
};
use kasen_handshake::resumption::ResumptionScope;
use sakuya_wire::parts::Alternative;
use sakuya_wire_v1::header::LongHeaderVersion as _;

impl<C, T, P, Q> HandshakeConnection for C
where
    C: ConnectionComposition<Choices = T, Protocol = P, Driver = Q>,
    T: Choices,
    P: ProtocolList
        + LogicalPathKeys
        + PartStarts<T, P>
        + ConnectionErrorsOf<ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, BasePartIndex>>
        + ParametersOf<TransportParameterSpace>,
    VersionOf<P>: VersionProtection<T::Crypto>,
    Q: HandshakeAccess<T, P>,
    for<'a> Loan<'a, T, P, Q>: HandshakeInputs<T, P>,
{
    type Interaction<'a, 'v> = Interaction<'a, 'v, T, P, Q>;
    fn interact<R>(
        handshake: &mut Handshake<Self>,
        driver: &mut dyn HandshakeDriver<Self>,
        op: impl for<'a, 'v> FnOnce(&mut Self::Interaction<'a, 'v>) -> R,
    ) -> Result<R, HandshakeAccessError> {
        handshake.interact(driver, op)
    }
}

impl<T, P, Q> transport::Transport for Interaction<'_, '_, T, P, Q>
where
    T: Choices,
    P: ProtocolList
        + LogicalPathKeys
        + PartStarts<T, P>
        + ConnectionErrorsOf<ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, BasePartIndex>>
        + ParametersOf<TransportParameterSpace>,
    VersionOf<P>: VersionProtection<T::Crypto>,
    Q: HandshakeAccess<T, P>,
    for<'a> Loan<'a, T, P, Q>: HandshakeInputs<T, P>,
{
    type Error = ConnectionErrorOf<P>;
    type Alert = <T::Side as CommonSide>::AlertError;
    fn poll_read<B: BufMut + ?Sized>(
        &mut self,
        cx: &mut Context<'_>,
        output: &mut B,
    ) -> Poll<usize> {
        self.fields
            .with_crypto_input(|receiver| receiver.poll_read(cx, output))
    }
    fn move_input_to(&mut self, level: CryptoLevel) -> Result<(), Self::Error> {
        self.fields
            .with_crypto_input(|receiver| receiver.move_input_to(level))
            .map_err(|source| {
                v1_error::<P, BasePartIndex>(ConnectionError::CryptoLevelMove { source })
            })
    }
    fn write<B: Buf + ?Sized>(&mut self, input: &mut B) -> Result<usize, Self::Error> {
        let (count, _) = self
            .fields
            .with_crypto_output(|sender| sender.write_from(input))
            .map_err(|source| {
                v1_error::<P, BasePartIndex>(ConnectionError::CryptoDataEnd { source })
            })?;
        self.fields.notify_crypto_output();
        Ok(count)
    }
    fn move_output_to(&mut self, level: CryptoLevel) {
        self.fields
            .with_crypto_output(|sender| sender.move_output_to(level))
    }
    fn resumption_scope(&mut self) -> ResumptionScope {
        self.fields
            .with_initial_keys(|keys| version_resumption_scope(keys.original_version().version()))
    }
    fn window_state(&mut self, level: CryptoLevel) -> CryptoWindowState {
        self.fields
            .with_crypto_input(|receiver| receiver.window_state(level))
    }
    fn check_handshake_window(&mut self, window: HandshakeWindow) -> Result<(), CryptoWindowError> {
        self.fields
            .with_crypto_input(|receiver| receiver.check_handshake_window(window))
    }
    fn check_one_rtt_window(&mut self, window: OneRttWindow) -> Result<(), CryptoWindowError> {
        self.fields
            .with_crypto_input(|receiver| receiver.check_one_rtt_window(window))
    }
    fn ensure_receive_queue_byte_capacity(
        &mut self,
        bytes: usize,
    ) -> Result<bool, super::transport::ReceiveQueueGrowthError> {
        if matches!(self.progress, Progress::Complete | Progress::Failed) {
            return Err(super::transport::ReceiveQueueGrowthError::HandshakeEnded);
        }
        self.fields.ensure_receive_queue_byte_capacity(bytes)
    }
    fn ensure_handshake_window(
        &mut self,
        window: HandshakeWindow,
    ) -> Result<bool, CryptoWindowError> {
        self.fields
            .with_crypto_input(|receiver| receiver.raise_handshake_window(window))
    }
    fn ensure_one_rtt_window(&mut self, window: OneRttWindow) -> Result<bool, CryptoWindowError> {
        self.fields
            .with_crypto_input(|receiver| receiver.raise_one_rtt_window(window))
    }
    fn ensure_initial_window(&mut self, window: InitialWindow) -> Result<bool, CryptoWindowError> {
        self.fields
            .with_crypto_input(|receiver| receiver.ensure_initial_window(window))
    }
    fn fail(&mut self, error: HandshakeError<Self::Alert, Self::Error>) {
        // The result stays published. The close reason alone ends the access.
        if self.progress != Progress::Complete {
            self.progress = Progress::Failed;
        }
        self.fields
            .close(CloseReason::Local(Arc::new(LocalCloseCause::Handshake(
                error,
            ))));
    }
}
