//! Client Initial packets altered on the way: the server cannot open them,
//! and the connection goes on with what the client sends again.

use super::*;
use sakuya_wire::header::codec::read_long_header;
use tokio::net::UdpSocket;

/// What becomes of the client's datagrams on the way, by how many went
/// before: the datagrams that arrive instead of each.
trait Way: FnMut(usize, Vec<u8>) -> Vec<Vec<u8>> + 'static {}
impl<F: FnMut(usize, Vec<u8>) -> Vec<Vec<u8>> + 'static> Way for F {}

/// Alters the last byte of the client's datagrams numbered in `which`, which
/// ends the protected payload of an Initial packet that fills its datagram.
fn altering(which: core::ops::Range<usize>) -> impl Way {
    move |number, mut datagram| {
        if which.contains(&number) {
            *datagram.last_mut().unwrap() ^= 1;
        }
        vec![datagram]
    }
}

/// Where the Token Length field of an Initial packet with a Retry token is;
/// the field takes one byte.
fn token_length(datagram: &[u8]) -> usize {
    let header = read_long_header(&mut &datagram[..]).unwrap();
    // the first byte, the version, and both connection IDs with their lengths
    let at = 1 + 4 + 1 + header.dcid().as_bytes().len() + 1 + header.scid().as_bytes().len();
    assert!((1..64).contains(&datagram[at]), "{}", datagram[at]);
    at
}

/// A way between a client and a server, both reached only through it.
struct Relay {
    address: SocketAddr,
    tasks: [tokio::task::JoinHandle<()>; 3],
}

impl Relay {
    /// The server sees the first `moves_after` datagrams come from one
    /// address and the rest from another.
    async fn new(
        client: SocketAddr,
        server: SocketAddr,
        moves_after: usize,
        mut way: impl Way,
    ) -> Self {
        let local = SocketAddr::from(([127, 0, 0, 1], 0));
        let front = Rc::new(UdpSocket::bind(local).await.unwrap());
        let backs = [
            Rc::new(UdpSocket::bind(local).await.unwrap()),
            Rc::new(UdpSocket::bind(local).await.unwrap()),
        ];
        front.connect(client).await.unwrap();
        for back in &backs {
            back.connect(server).await.unwrap();
        }
        let address = front.local_addr().unwrap();
        let to_server = {
            let (front, backs) = (Rc::clone(&front), backs.clone());
            async move {
                let mut bytes = vec![0; 65_535];
                let mut number = 0;
                while let Ok(size) = front.recv(&mut bytes).await {
                    let back = &backs[usize::from(number >= moves_after)];
                    for datagram in way(number, bytes[..size].to_vec()) {
                        let _ = back.send(&datagram).await;
                    }
                    number += 1;
                }
            }
        };
        let [first, second] = backs.map(|back| {
            let front = Rc::clone(&front);
            tokio::task::spawn_local(async move {
                let mut bytes = vec![0; 65_535];
                while let Ok(size) = back.recv(&mut bytes).await {
                    let _ = front.send(&bytes[..size]).await;
                }
            })
        });
        Self {
            address,
            tasks: [tokio::task::spawn_local(to_server), first, second],
        }
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

/// What a server does with the attempts that arrive.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Admission {
    /// It starts the first one.
    First,
    /// It answers the first one with a Retry, and starts the one after.
    AfterRetry,
    /// It starts the first two.
    Both,
}

/// Connects a client to a server over `way`, and checks that the handshake
/// completes on the last attempt the server started, that no more of them
/// arrive than `admission` says, and that both sides close.
fn completes(admission: Admission, way: impl Way) {
    completes_moving(admission, usize::MAX, way);
}

/// As [`completes`], with a client whose address changes after
/// `moves_after` datagrams.
fn completes_moving(admission: Admission, moves_after: usize, way: impl Way) {
    run(async {
        let server = server();
        let mut incoming = server.attempts;
        let labels = Arc::new(RecordedLabels::default());
        let client = client_endpoint(endpoint_config());
        let settings = client_config(&labels);
        let socket = bind();
        let client_address = socket.local_address();
        let (handle, driver) = client
            .add_connect_only_binding(socket, BindingDeclarations::default())
            .unwrap();
        let client_driver = tokio::task::spawn_local(driver);
        let relay = Relay::new(client_address, server.address, moves_after, way).await;
        let (client_conn, client_task) = connect!(Client, settings, handle, relay.address);

        let mut input = ready(&mut incoming).await;
        if admission == Admission::AfterRetry {
            assert!(within("the Retry is sent", input.retry()).await.is_ok());
            input = ready(&mut incoming).await;
            assert!(matches!(input.facts().token, ReturnedToken::Retry { .. }));
        }
        let (mut server_conn, mut server_task) = start_server!(input, server.connection);
        let mut left = None;
        if admission == Admission::Both {
            let input = ready(&mut incoming).await;
            let second = start_server!(input, server.connection);
            left = Some(core::mem::replace(&mut server_task, second.1));
            server_conn = second.0;
        }

        within("the client's handshake", client_conn.handshake_completed())
            .await
            .unwrap();
        within("the server's handshake", server_conn.handshake_completed())
            .await
            .unwrap();
        client_conn.close(AppClose(7));
        within("the client's close", client_conn.closed()).await;
        within("the server's close", server_conn.closed()).await;
        within("the client's connection ends", client_task)
            .await
            .unwrap();
        within("the server's connection ends", server_task)
            .await
            .unwrap();
        assert!(incoming.try_recv().is_err(), "another attempt arrived");
        if let Some(left) = left {
            left.abort();
            let _ = left.await;
        }

        drop((incoming, relay));
        server.endpoint.close();
        client.close();
        let (server_service, server_driver) = server.drivers;
        within("the endpoints stop", async {
            server_service.await.unwrap();
            server_driver.await.unwrap();
            client_driver.await.unwrap();
        })
        .await;
    });
}

#[test]
fn a_handshake_completes_after_the_first_initial_was_altered() {
    completes(Admission::First, altering(0..1));
}

#[test]
fn a_handshake_completes_after_the_first_initials_were_altered() {
    // the first one, and one of the two of the first probe timeout
    completes(Admission::First, altering(0..2));
}

#[test]
fn a_handshake_completes_after_the_initial_that_follows_a_retry_was_altered() {
    completes(Admission::AfterRetry, altering(1..2));
}

/// The connection has no link path for the new address, so the Initial packet
/// sent again is another attempt.
#[test]
fn an_initial_from_another_address_after_an_altered_one_is_another_attempt() {
    completes_moving(Admission::Both, 1, altering(0..1));
}

/// Read as no Retry token, it would start an attempt that knows of no Retry.
#[test]
fn a_handshake_completes_after_a_retry_token_was_altered_into_none() {
    completes(Admission::AfterRetry, |number, mut datagram: Vec<u8>| {
        if number == 1 {
            let kind = token_length(&datagram) + 1;
            datagram[kind] ^= 0x80;
        }
        vec![datagram]
    });
}

/// The rest of the token then reads as an Initial packet with no room for
/// any payload.
#[test]
fn a_handshake_completes_after_the_length_of_a_retry_token_was_altered_to_zero() {
    completes(Admission::AfterRetry, |number, mut datagram: Vec<u8>| {
        if number == 1 {
            let length = token_length(&datagram);
            datagram[length] = 0;
        }
        vec![datagram]
    });
}

#[test]
fn a_handshake_completes_after_early_data_and_an_altered_initial() {
    let mut alter = altering(0..1);
    completes(Admission::First, move |number, datagram| {
        let mut arriving = Vec::new();
        if number == 0 {
            let header = read_long_header(&mut &datagram[..]).unwrap();
            // a 0-RTT packet of the attempt, which nothing opens
            let early = long_packet(
                false,
                header.dcid().as_bytes(),
                header.scid().as_bytes(),
                100,
            );
            arriving.push(early.to_vec());
        }
        arriving.extend(alter(number, datagram));
        arriving
    });
}

/// The server tells attempts apart by the client's Source Connection ID, so
/// the Initial packet sent again is another attempt.
#[test]
fn an_initial_altered_in_its_source_connection_id_leaves_the_next_to_another_attempt() {
    completes(Admission::Both, |number, mut datagram: Vec<u8>| {
        if number == 0 {
            // the first byte, the version, and a Destination Connection ID
            // with its length come before the length of the Source one
            let source = 1 + 4 + 1 + usize::from(datagram[5]) + 1;
            assert_ne!(datagram[source - 1], 0);
            datagram[source] ^= 1;
        }
        vec![datagram]
    });
}

/// A server that closes before any packet opened answers the first that does.
#[test]
fn a_server_that_closes_early_tells_the_client_after_an_altered_initial() {
    run(async {
        let server = server();
        let mut incoming = server.attempts;
        let labels = Arc::new(RecordedLabels::default());
        let client = client_endpoint(endpoint_config());
        let settings = client_config(&labels);
        let socket = bind();
        let client_address = socket.local_address();
        let (handle, driver) = client
            .add_connect_only_binding(socket, BindingDeclarations::default())
            .unwrap();
        let client_driver = tokio::task::spawn_local(driver);
        let relay = Relay::new(client_address, server.address, usize::MAX, altering(0..1)).await;
        let (client_conn, client_task) = connect!(Client, settings, handle, relay.address);
        let input = ready(&mut incoming).await;
        let (server_conn, server_task) = start_server!(input, server.connection);
        server_conn.close(AppClose(7));

        let reason = within("the client's close", client_conn.closed()).await;
        assert!(matches!(reason, CloseReason::Peer(_)), "{reason:?}");
        within("the server's close", server_conn.closed()).await;
        client_task.abort();
        server_task.abort();
        let _ = client_task.await;
        let _ = server_task.await;

        drop((incoming, relay));
        server.endpoint.close();
        client.close();
        let (server_service, server_driver) = server.drivers;
        within("the endpoints stop", async {
            server_service.await.unwrap();
            server_driver.await.unwrap();
            client_driver.await.unwrap();
        })
        .await;
    });
}
