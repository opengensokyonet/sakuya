use super::*;

#[test]
fn the_driver_builds_version_1_from_its_part_arguments() {
    use frunk_core::{hlist, hlist_pat};
    use nitori_driver::{driver::Driver, need::Ref, structure::KeyAddress};
    use sakuya_connection::{
        kind::{Connection, ConnectionPriority},
        part::DriverPartsOf,
        v1::{confirmation::HandshakeConfirmation, parameters::LocalTransportParameters},
    };

    type ProtocolParts = HList![v1::Part];
    type Root = Connection<ServerChoices, ProtocolParts>;
    type DriverParts = DriverPartsOf<ServerChoices, ProtocolParts, DriverChoices>;
    struct DriverChoices;
    nitori_driver::composition!(impl for DriverChoices: Root, DriverParts, TestClock, ConnectionPriority);

    let mut args = server_driver_args!(ProtocolParts);
    let factor = AntiAmplificationFactor::new(1).unwrap();
    args.common.anti_amplification = factor;
    let parameters = args.common.transport_parameters;
    let (start, args) = args.into_driver_inputs();
    let mut driver = Driver::<DriverChoices>::new(
        TestClock,
        hlist![start],
        hlist![args, ()],
        ConnectionPriority::Normal,
    );
    type Needs = HList![
        Ref<HandshakeConfirmation>,
        Ref<AntiAmplificationFactor>,
        Ref<LocalTransportParameters<v1::Part>>,
    ];
    driver
        .operate::<Root, Needs, _, _, _>(
            &KeyAddress::here(),
            |hlist_pat![confirmation, amplification, local]| {
                assert_eq!(*confirmation, HandshakeConfirmation::NotConfirmed);
                assert_eq!(*amplification, factor);
                assert_eq!(local.configured(), Some(&parameters));
            },
        )
        .unwrap()
        .unwrap();
}
