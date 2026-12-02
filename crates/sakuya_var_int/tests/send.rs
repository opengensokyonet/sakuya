//! Decoding a variable-length integer from a borrowed source, and encoding
//! one into a borrowed sink, are `Send` when the source or sink is.
#![feature(impl_trait_in_assoc_type)]

use nitori_call::{ReceiverAccess, call};
use nitori_codec::prelude::*;
use nitori_io::{Read, Write};
use sakuya_var_int::{VarInt, VarIntField};

/// Checks that `future` is `Send`, then runs it.
fn send<T: Future + Send>(future: T) -> T::Output {
    nitori_call::__private::run_sync(future)
}

async fn through<I: ReceiverAccess<Family: Read<Metadata = ()>>>(io: &mut I) -> Option<u64> {
    let field = io.decode::<VarIntField<VarInt>>().await.ok()?;
    Some(field.get().get())
}

async fn into<I: ReceiverAccess<Family: Write<(), Report = ()>>>(
    io: &mut I,
    value: VarInt,
) -> bool {
    io.encode(value).await.is_ok()
}

#[call]
async fn decode_integers<F: Read<Metadata = (), Error = !>>(
    io: &mut impl ReceiverAccess<Family = F>,
) {
    assert_eq!(io.decode::<VarInt>().await.unwrap().get(), 37);
    assert_eq!(through(io).await, Some(15_293));
    assert_eq!(through(&mut &mut *io).await, Some(0));
}

#[test]
fn decoding_from_a_borrowed_source_is_send() {
    let mut io = &[0x25, 0x7b, 0xbd, 0x00][..];
    send(io.decode_integers_unpin());
}

#[call]
async fn encode_integers<F: Write<(), Report = (), Error = !>>(
    io: &mut impl ReceiverAccess<Family = F>,
) {
    let value = VarInt::from_u32(37);
    io.encode(value).await.unwrap();
    assert!(into(io, value).await);
    assert!(into(&mut &mut *io, value).await);
}

#[test]
fn encoding_into_a_borrowed_sink_is_send() {
    let mut io = Vec::new();
    send(io.encode_integers_unpin());
    assert_eq!(io, [0x25; 3]);
}
