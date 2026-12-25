//! Every short header that arrives at the local end of a connection with a
//! zero-length connection ID is that connection's, so routing never checks one
//! for a stateless reset: the connection does (RFC 9000 §10.3.1).

use bytes::Bytes;

use super::connection::Peer;

#[test]
fn a_stateless_reset_reaches_a_client_with_a_zero_length_connection_id() {
    let mut peer = Peer::connected_to_a_zero_length_client_id();
    let ending_in = |token: u8| {
        let mut datagram = vec![0x5c; 25];
        datagram.extend_from_slice(&[token; 16]);
        Bytes::from(datagram)
    };
    assert!(!peer.resets_client(ending_in(0x5f)), "not a token");
    // The token of the server's handshake connection ID.
    assert!(peer.resets_client(ending_in(0x5e)));
}
