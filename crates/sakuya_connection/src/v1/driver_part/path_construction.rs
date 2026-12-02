//! The v1 logical path's named construction plan.

#[doc(hidden)]
#[macro_export]
macro_rules! __v1_logical_path_construction {
    (
        operations [$($callback:tt)+] ($($state:tt)*)
        ($composition:ty, $choices:ty, $parts:ty, $row:ty, $storage:ident)
    ) => {
        $($callback)+! {
            $($state)* => [
                build child [BuildLogicalPath] on [$crate::kind::LogicalPath<$choices, $parts>] {
                    |root, at, start, args, context| {
                        use ::nitori_driver::{
                            call::PartsOf,
                            component::Build,
                            driver::{OperationView, child_key_step},
                            nitori_hetero::list::List0,
                            need::EmptyPos,
                            structure::KeyAddress,
                        };
                        use $crate::v1::LogicalPathSlots;

                        type Root = $crate::kind::Connection<$choices, $parts>;
                        type Path = $crate::kind::LogicalPath<$choices, $parts>;
                        type Owner = $crate::part::DriverPart<$crate::v1::Part, $choices, $parts>;
                        type DriverParts = PartsOf<$composition>;

                        let _key = child_key_step::<Root, Path, _>(at.route())?.key;
                        let own = ::nitori_driver::component::part_args::<Owner, DriverParts>(args)
                            .expect("the composition declares the v1 part");
                        let parent = <$composition as OperationView<Root>>::view(
                            root, &KeyAddress::here(), context,
                        )?;

                        let input = <<$row as LogicalPathSlots>::path_input as
                            Build<Owner, DriverParts, Path>>::build::<EmptyPos>(
                                start, own, args,
                                ::nitori_driver::nitori_hetero::list![
                                    &mut *parent.initial_path_receiver,
                                    &*parent.logical_path_receiving_limits,
                                    &mut *parent.first_flight,
                                ],
                            );
                        let connection_ids = <<$row as LogicalPathSlots>::connection_ids as
                            Build<Owner, DriverParts, Path>>::build::<EmptyPos>(
                                start, own, args,
                                ::nitori_driver::nitori_hetero::list![
                                    &*parent.destination_connection_id_config,
                                    &*parent.local_transport_parameters,
                                    &*parent.first_local_connection_id,
                                    &*parent.initial_destination_connection_ids,
                                    &mut *parent.local_connection_id_issuer,
                                    &mut *parent.first_flight,
                                    &mut *parent.peer_handshake_connection_id,
                                ],
                            );
                        let key_phase_numbers = <<$row as LogicalPathSlots>::key_phase_numbers as
                            Build<Owner, DriverParts, Path>>::build::<EmptyPos>(
                                start, own, args, List0,
                            );
                        let packet_numbers = <<$row as LogicalPathSlots>::packet_numbers as
                            Build<Owner, DriverParts, Path>>::build::<EmptyPos>(
                                start, own, args,
                                ::nitori_driver::nitori_hetero::list![&*parent.initial_keys, &*parent.handshake_keys],
                            );
                        let receive_journals = <<$row as LogicalPathSlots>::receive_journals as
                            Build<Owner, DriverParts, Path>>::build::<EmptyPos>(
                                start, own, args,
                                ::nitori_driver::nitori_hetero::list![
                                    &*parent.initial_keys,
                                    &*parent.handshake_keys,
                                    &mut *parent.first_flight,
                                ],
                            );
                        let ack_obligations = <<$row as LogicalPathSlots>::ack_obligations as
                            Build<Owner, DriverParts, Path>>::build::<EmptyPos>(
                                start, own, args,
                                ::nitori_driver::nitori_hetero::list![
                                    &*parent.initial_keys,
                                    &*parent.handshake_keys,
                                    &mut *parent.first_flight,
                                    &*parent.local_transport_parameters,
                                    &*parent.recovery_thresholds,
                                ],
                            );
                        let connection_id_timer = <<$row as LogicalPathSlots>::connection_id_timer as
                            Build<Owner, DriverParts, Path>>::build::<EmptyPos>(
                                start, own, args, List0,
                            );
                        let migration = <<$row as LogicalPathSlots>::migration as
                            Build<Owner, DriverParts, Path>>::build::<EmptyPos>(
                                start, own, args, List0,
                            );
                        let send_journals = <<$row as LogicalPathSlots>::send_journals as
                            Build<Owner, DriverParts, Path>>::build::<EmptyPos>(
                                start, own, args,
                                ::nitori_driver::nitori_hetero::list![&*parent.initial_keys, &*parent.handshake_keys],
                            );
                        let reset_signal = <<$row as LogicalPathSlots>::reset_signal as
                            Build<Owner, DriverParts, Path>>::build::<EmptyPos>(
                                start, own, args, List0,
                            );
                        let packet_number_space_retirement = <<
                            $row as LogicalPathSlots
                        >::packet_number_space_retirement as Build<Owner, DriverParts, Path>>::build::<
                            EmptyPos,
                        >(start, own, args, List0);
                        let zero_rtt_rejection = <<$row as LogicalPathSlots>::zero_rtt_rejection as
                            Build<Owner, DriverParts, Path>>::build::<EmptyPos>(
                                start, own, args, List0,
                            );
                        let preferred_address_migration = <<
                            $row as LogicalPathSlots
                        >::preferred_address_migration as Build<Owner, DriverParts, Path>>::build::<
                            EmptyPos,
                        >(start, own, args, List0);

                        Some($storage::from_fields(
                            input,
                            connection_ids,
                            key_phase_numbers,
                            packet_numbers,
                            receive_journals,
                            ack_obligations,
                            connection_id_timer,
                            migration,
                            send_journals,
                            reset_signal,
                            packet_number_space_retirement,
                            zero_rtt_rejection,
                            preferred_address_migration,
                        ))
                    }
                }
            ]
        }
    };
}
