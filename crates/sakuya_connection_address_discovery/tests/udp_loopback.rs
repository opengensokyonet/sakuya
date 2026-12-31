//! Address discovery on UDP sockets of the loopback interface, through a
//! relay that gives the client another address, as a NAT does.
#![recursion_limit = "1024"]
#![cfg(target_os = "linux")]

#[path = "../../sakuya_test_support/tests/host/admission.rs"]
mod admission;
#[path = "udp_loopback/host.rs"]
mod host;

use core::{
    future::Future,
    net::{Ipv4Addr, SocketAddr},
    time::Duration,
};
use std::{
    cell::{Cell, RefCell},
    rc::Rc,
};

use kasen_handshake::client::ServerTarget;
use sakuya_connection::{prelude::*, v1::application_handles::connection::ConnectionHandle};
use sakuya_connection_address_discovery::{
    ReadObservedAddresses as _, WatchObservedAddresses as _,
};
use sakuya_endpoint_v1::{
    config::BindingDeclarations,
    endpoint::Endpoint,
    quota::ServerQuotas,
    unmatched::{RoutingConfig, queue::queued},
};
use sakuya_test_support::driving::{self, ClientHandshakeConfig as _, ServerHandshakeConfig as _};
use tokio::{net::UdpSocket, task::spawn_local};

use host::{AppClose, Client, Server, Udp, bind, client_config, endpoint_config, server_config};

type TestEndpoint = Udp;

async fn within<T>(what: &str, future: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(5), future)
        .await
        .unwrap_or_else(|_| panic!("{what} takes too long"))
}

/// Pass datagrams between one client, which sends to `inside`, and the
/// server `outside` is connected to.
async fn relay(inside: UdpSocket, outside: UdpSocket) {
    let client = Cell::new(None);
    let up = async {
        let mut buffer = [0; 65_536];
        loop {
            if let Ok((len, from)) = inside.recv_from(&mut buffer).await {
                client.set(Some(from));
                let _ = outside.send(&buffer[..len]).await;
            }
        }
    };
    let down = async {
        let mut buffer = [0; 65_536];
        loop {
            if let Ok(len) = outside.recv(&mut buffer).await
                && let Some(client) = client.get()
            {
                let _ = inside.send_to(&buffer[..len], client).await;
            }
        }
    };
    futures_util::future::join::<_, _>(up, down).await;
}

async fn socket() -> UdpSocket {
    UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("a loopback socket binds")
}

#[test]
fn a_client_behind_a_relay_learns_the_address_the_server_sees() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime builds");
    tokio::task::LocalSet::new().block_on(&runtime, async {
        let admission::Listening {
            endpoint: server,
            mut incoming,
            driver,
        } = admission::listen(endpoint_config());
        spawn_local(driver);
        let server_socket = bind();
        let server_address = server_socket.local_address();
        let (_server_binding, driver) = server
            .add_accepting_binding(server_socket, BindingDeclarations::default())
            .unwrap();
        spawn_local(driver);

        let (inside, outside) = (socket().await, socket().await);
        outside.connect(server_address).await.unwrap();
        let relay_address = inside.local_addr().unwrap();
        let seen_by_server = outside.local_addr().unwrap();
        spawn_local(relay(inside, outside));

        let receiver =
            queued::<Udp>(ServerQuotas::default().version_negotiation_queue_capacity).receiver;
        let client = Endpoint::new(endpoint_config(), RoutingConfig::default(), receiver).unwrap();
        let client_socket = bind();
        let client_address: SocketAddr = client_socket.local_address();
        let (client_binding, driver) = client
            .add_connect_only_binding(client_socket, BindingDeclarations::default())
            .unwrap();
        spawn_local(driver);

        let target = ServerTarget::from_host_name("example.com").unwrap();
        let config = client_config();
        let configuration = config.handshake().start(&target);
        let outgoing = within(
            "a link to the relay",
            client_binding.connect_link(relay_address),
        )
        .await
        .unwrap()
        .configure::<Client>(config.config, target);
        let started = driving::share(outgoing.start().unwrap(), configuration, |driver| {
            Rc::new(RefCell::new(driver))
        });
        let connection = ConnectionHandle::new(started.connection).unwrap();
        let client_task = spawn_local(started.driver);
        let mut watch = connection.watch_observed_addresses();

        let input = within("an incoming connection", incoming.next())
            .await
            .expect("the server admits an attempt");
        let input = within("the first Initial", input.initial_arrived())
            .await
            .unwrap();
        let config = server_config();
        let configuration = config.handshake().start();
        let started = driving::share(
            input.start::<Server>(config.config).unwrap(),
            configuration,
            |driver| Rc::new(RefCell::new(driver)),
        );
        let server_task = spawn_local(started.driver);

        within("the server's report", watch.changed())
            .await
            .unwrap();
        let mut observed = Vec::new();
        watch
            .read(|address| observed.push(address.address))
            .unwrap();
        assert_eq!(observed, [seen_by_server]);
        assert_ne!(client_address, seen_by_server);

        connection.close(AppClose(0));
        assert!(
            within("the end of the watch", watch.changed())
                .await
                .is_err()
        );
        within("the client's connection ends", client_task)
            .await
            .unwrap();
        within("the server's connection ends", server_task)
            .await
            .unwrap();
        drop(incoming);
        server.close();
        client.close();
    });
}
