//! RFC 9287 transport parameter in qlog.
use sakuya_qlog_v1::{
    QlogParameter, QlogPart,
    json::{ArrayWriter, ObjectWriter},
};
use sakuya_wire::parts::Sum0;
use sakuya_wire_grease_quic_bit::GreaseQuicBit;
/// qlog adapter for the corresponding connection part.
pub struct Part<T>(core::marker::PhantomData<fn() -> T>);
impl<T> QlogPart for Part<T> {
    type Connection = crate::Part<T>;
    fn write_run(run: &Sum0, _: &mut ArrayWriter<'_>) {
        match *run {}
    }
    fn shared_event_name(event: &!) -> &'static str {
        match *event {}
    }
    fn write_shared_event(event: &!, _: &mut ObjectWriter<'_>) {
        match *event {}
    }
}
impl<T> QlogParameter<GreaseQuicBit> for Part<T> {
    fn write(_: &GreaseQuicBit, data: &mut ObjectWriter<'_>) {
        data.bool("grease_quic_bit", true);
    }
}

#[cfg(test)]
#[test]
fn records_parameter_presence() {
    let mut out = Vec::new();
    sakuya_qlog_v1::json::object(&mut out, |writer| Part::<()>::write(&GreaseQuicBit, writer));
    assert_eq!(out, br#"{"grease_quic_bit":true}"#);
}
