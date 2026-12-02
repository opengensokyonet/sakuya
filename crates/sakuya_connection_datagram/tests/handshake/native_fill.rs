//! Borrow and write v1 and DATAGRAM frames while holding the same packet plan.

macro_rules! bind_datagram_writers {
    ($driver:ty, $choices:ty, $parts:ty, $v1_row:ident) => {
        type NativeFrameWriter<O> = ::nitori_driver::capability::ContributionOf<
            O,
            ::sakuya_connection::frame_source::driver::FrameWriters,
            $driver,
        >;

        type FillRootRow = V1Row<Root>;
        type FillPathRow = V1Row<Path>;
        type FillLinkRow = V1Row<NativeLinkPath>;
        type FillClock = <$driver as ::nitori_driver::call::Composition>::Clock;
        type FillAckLoan<'a> = ::nitori_driver::nitori_hetero::List![
            &'a mut <FillPathRow as v1::LogicalPathSlots>::receive_journals,
            &'a mut <FillPathRow as v1::LogicalPathSlots>::ack_obligations,
            &'a mut <FillPathRow as v1::LogicalPathSlots>::key_phase_numbers,
            ::nitori_driver::nitori_hetero::List![
                &'a mut ::nitori_driver_timer::TimerTable<
                    FillClock,
                    ::sakuya_connection::kind::ConnectionPriority,
                >,
                ::nitori_driver::need::ComponentWaker,
            ],
            &'a ::nitori_driver::need::LentClock<FillClock>,
        ];

        // The planner holds its own fields while the production fill routine
        // uses these writer columns. Only one branch at a time borrows the publisher.
        pub(super) struct MixedFrameWriterLoan<'a> {
            streams: Option<&'a mut <V1Row<Layer> as v1::EstablishedSlots>::stream_set>,
            queues: Option<
                &'a mut datagram::driver::DriverDatagramQueues<
                    datagram::DatagramQueuesOf<$choices, $parts>,
                >,
            >,
            publisher: &'a mut <FillRootRow as v1::ConnectionRootSlots>::send_strategy_publisher,
            ack: FillAckLoan<'a>,
            crypto: &'a mut <FillRootRow as v1::ConnectionRootSlots>::crypto_sender,
            role: &'a <FillLinkRow as v1::LinkPathSlots>::role,
            response: &'a mut <FillLinkRow as v1::LinkPathSlots>::pending_path_response,
            probe_pings: &'a mut <FillLinkRow as v1::LinkPathSlots>::pending_probe_pings,
            pmtu_probe: &'a mut <FillLinkRow as v1::LinkPathSlots>::pending_pmtu_probe,
            protection: &'a <FillRootRow as v1::ConnectionRootSlots>::packet_protection,
            validation: &'a mut <FillLinkRow as v1::LinkPathSlots>::path_validation,
            ids: &'a mut <FillPathRow as v1::LogicalPathSlots>::connection_ids,
            own: &'a mut <FillRootRow as v1::ConnectionRootSlots>::side_state,
            tokens: &'a mut <FillRootRow as v1::ConnectionRootSlots>::new_tokens,
        }

        impl MixedFrameWriterLoan<'_> {
            fn borrow_v1(&mut self) -> v1::send::V1FrameWriterLoan<'_, $choices, $parts> {
                use ::nitori_driver::nitori_hetero::{list, list_pat};
                let list_pat![
                    journals,
                    obligations,
                    generation,
                    list_pat![timers, waker],
                    clock
                ] = &mut self.ack;
                v1::send::V1FrameWriterLoan {
                    streams: self.streams.as_deref_mut(),
                    publisher: self.publisher,
                    ack: list![
                        &mut **journals,
                        &mut **obligations,
                        &mut **generation,
                        list![&mut **timers, *waker],
                        *clock,
                    ],
                    crypto: self.crypto,
                    role: self.role,
                    response: self.response,
                    probe_pings: self.probe_pings,
                    pmtu_probe: self.pmtu_probe,
                    protection: self.protection,
                    validation: self.validation,
                    ids: self.ids,
                    own: self.own,
                    tokens: self.tokens,
                }
            }
        }

        pub(super) struct V1WriteBranch;
        impl ::nitori_driver::capability::BranchOwner for V1WriteBranch {
            type Part = v1::Part;
        }

        pub(super) struct DatagramWriteBranch;
        impl ::nitori_driver::capability::BranchOwner for DatagramWriteBranch {
            type Part = datagram::Part;
        }

        const _: fn() = v1::send::check_writer_contributions::<
            $driver,
            protocol_branch_order!($v1_row;
                v1::send::WriteV1Frames<$choices, $parts>,
                datagram::driver::WriteDatagram<$choices, $parts, DatagramSendPosition, DatagramSendPosition>,
                ()
            ),
        >;

        impl ::sakuya_connection::frame_source::driver::FrameWritePlans<$parts> for $driver {
            type Loan<'a> = MixedFrameWriterLoan<'a>;
            type Branches = protocol_branch_order!($v1_row; V1WriteBranch, DatagramWriteBranch);
        }

        impl<'item, 'packet, W, Position>
            ::nitori_driver::capability::DispatchBranch<
                MixedFrameWriterLoan<'_>,
                ::sakuya_connection::frame_source::FrameSourceItemsOf<'item, v1::Part>,
                ::sakuya_connection::frame_source::driver::PacketForFrameSource<
                    'packet,
                    W,
                    Position,
                >,
                ::sakuya_connection::write::Supplied<
                    W,
                    ::sakuya_connection::write::ClassOfSource,
                    Position,
                >,
            > for V1WriteBranch
        where
            W: ::sakuya_connection::write::PacketWriting,
            Position: ::sakuya_connection::write::PacketPosition,
            for<'loan> NativeFrameWriter<V1Owner>: ::nitori_driver::capability::DispatchBranch<
                    v1::send::V1FrameWriterLoan<'loan, $choices, $parts>,
                    ::sakuya_connection::frame_source::FrameSourceItemsOf<'item, v1::Part>,
                    ::sakuya_connection::frame_source::driver::PacketForFrameSource<
                        'packet,
                        W,
                        Position,
                    >,
                    ::sakuya_connection::write::Supplied<
                        W,
                        ::sakuya_connection::write::ClassOfSource,
                        Position,
                    >,
                >,
        {
            fn run(
                loan: &mut MixedFrameWriterLoan<'_>,
                item: ::sakuya_connection::frame_source::FrameSourceItemsOf<'item, v1::Part>,
                packet: ::sakuya_connection::frame_source::driver::PacketForFrameSource<
                    'packet,
                    W,
                    Position,
                >,
            ) -> ::sakuya_connection::write::Supplied<
                W,
                ::sakuya_connection::write::ClassOfSource,
                Position,
            > {
                NativeFrameWriter::<V1Owner>::run(&mut loan.borrow_v1(), item, packet)
            }
        }

        impl<'item, 'packet, W, Position>
            ::nitori_driver::capability::DispatchBranch<
                MixedFrameWriterLoan<'_>,
                ::sakuya_connection::frame_source::FrameSourceItemsOf<'item, datagram::Part>,
                ::sakuya_connection::frame_source::driver::PacketForFrameSource<
                    'packet,
                    W,
                    Position,
                >,
                ::sakuya_connection::write::Supplied<
                    W,
                    ::sakuya_connection::write::ClassOfSource,
                    Position,
                >,
            > for DatagramWriteBranch
        where
            W: ::sakuya_connection::write::PacketWriting,
            Position: ::sakuya_connection::write::PacketPosition,
            NativeFrameWriter<DatagramOwner>: ::nitori_driver::capability::DispatchRun<
                    ::sakuya_connection::frame_source::driver::FrameWriters,
                    ::sakuya_connection::frame_source::FrameSourceItemsOf<'item, datagram::Part>,
                    ::sakuya_connection::frame_source::driver::PacketForFrameSource<
                        'packet,
                        W,
                        Position,
                    >,
                    ::sakuya_connection::write::Supplied<
                        W,
                        ::sakuya_connection::write::ClassOfSource,
                        Position,
                    >,
                >,
        {
            fn run(
                loan: &mut MixedFrameWriterLoan<'_>,
                item: ::sakuya_connection::frame_source::FrameSourceItemsOf<'item, datagram::Part>,
                packet: ::sakuya_connection::frame_source::driver::PacketForFrameSource<
                    'packet,
                    W,
                    Position,
                >,
            ) -> ::sakuya_connection::write::Supplied<
                W,
                ::sakuya_connection::write::ClassOfSource,
                Position,
            > {
                use ::nitori_driver::{
                    capability::DispatchRun,
                    need::{EmptyPos, Optional, TreePosition},
                    nitori_hetero::{List, list},
                };
                type QueuePosition = List![TreePosition<Optional, EmptyPos>];
                NativeFrameWriter::<DatagramOwner>::dispatch_run::<QueuePosition>(
                    list![loan.queues.as_deref_mut(), loan.publisher],
                    item,
                    packet,
                )
            }
        }
    };
}

macro_rules! bind_datagram_send {
    ($driver:ty, $choices:ty, $parts:ty, $v1_row:ident) => {
        bind_datagram_writers!($driver, $choices, $parts, $v1_row);
        ::sakuya_connection::__v1_bind_send_work!(
            $driver,
            $choices,
            $parts,
            v1::recovery::SentStateOf<$choices, $parts>,
            v1::recovery::LossStateOf<$choices, $parts>,
            (protocol_branch_order!($v1_row), ::sakuya_wire::parts::In<0>)
        );
    };
}
