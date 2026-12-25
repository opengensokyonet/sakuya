//! The handles of a connection of version 1 in the application's hands:
//! the connection handle ([`connection`]), the handle of an established
//! layer ([`established_layer`]), the stream writers and readers
//! ([`stream`]), what a stream set gives the application of its streams
//! ([`stream_layer`]), the calls that run on a layer ([`layer_call`]) and
//! what they borrow of it ([`shared_stream`]); the two entries through
//! which they borrow the connection ([`entry`]).
//!
//! The connection handle and the handles of the established layers hold
//! the connection in the wrapper the host chose
//! ([`SharedConnection`](crate::shared::SharedConnection)), and each of
//! their operations borrows it once: the connection handle is lent the
//! connection node, whose state ([`connection::ConnectionHandleState`])
//! follows the record of why the connection closed and learns from the
//! handshake and the stream set what happened; an established
//! layer's handle is lent its layer while it is there, and opens and
//! accepts the streams of that one layer. The stream set says what a stream
//! writer or reader is: one that keeps the entry to the layer and is lent it
//! for each operation, or one that stands alone, with the part of the stream
//! itself; it ends with the layer, and the stream set hears once the last
//! holder let go ([`stream::holder`]).
//!
//! What each handle can do is a trait ([`capabilities::CloseConnection`],
//! [`capabilities::HandshakeCompleted`], [`capabilities::TakeEstablishedLayers`],
//! [`capabilities::EstablishedLayerEnded`], [`established_layer::OpenStreams`],
//! [`established_layer::AcceptStreams`],
//! [`established_layer::CloseLayerConnection`], [`stream::CloseStream`],
//! [`stream::StopStream`]), implemented on the handle; the
//! [prelude](crate::prelude) brings them in. The bytes of a stream are read
//! and written through nitori_io's `Read`, `ReadChunk` and `Write`.

pub mod atomic_caps;
pub mod capabilities;
pub mod connection;
pub mod entry;
pub mod established_layer;
pub mod layer_call;
pub mod shared_stream;
pub mod stream;
pub mod stream_layer;
