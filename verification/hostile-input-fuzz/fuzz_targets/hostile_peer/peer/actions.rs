//! Fuzz action enum and deterministic byte-stream decoder.

use hostile_input_fuzz::Input;

/// Decoded action emitted by the fuzz byte stream.
#[derive(Clone, Debug)]
pub enum Action {
    // ---- Group 1: Streams & RESET_STREAM_AT ----
    SendStream {
        path_idx: u8,
        stream_sel: u8,
        dir_mode: u8,
        offset_mode: u8,
        len: u8,
        fin: bool,
        with_len: bool,
    },
    SendResetStream {
        path_idx: u8,
        stream_sel: u8,
        dir_mode: u8,
        err_code: u16,
        final_mode: u8,
    },
    SendResetStreamAt {
        path_idx: u8,
        stream_sel: u8,
        dir_mode: u8,
        err_code: u16,
        final_mode: u8,
        reliable_mode: u8,
    },
    SendStopSending {
        path_idx: u8,
        stream_sel: u8,
        dir_mode: u8,
        err_code: u16,
    },

    // ---- Group 2: Flow control ----
    SendFlowControl {
        path_idx: u8,
        kind: u8,
        stream_sel: u8,
        value_mode: u8,
    },

    // ---- Group 3: Connection IDs & path validation / migration ----
    SendNewCid {
        path_idx: u8,
        use_mp: bool,
        target_path: u8,
        variant: u8,
    },
    SendRetireCid {
        path_idx: u8,
        use_mp: bool,
        target_path: u8,
        variant: u8,
    },
    SendPathChallenge {
        path_idx: u8,
        link_sel: u8,
        token: u8,
    },
    SendPathResponse {
        path_idx: u8,
        link_sel: u8,
        forge: bool,
    },
    MigrateProbe {
        path_idx: u8,
        link_sel: u8,
        non_probing: bool,
        switch_cid: bool,
    },

    // ---- Group 4: ACK & key updates ----
    SendAck {
        path_idx: u8,
        use_mp: bool,
        target_path: u8,
        mode: u8,
        ecn_mode: u8,
    },
    KeyUpdate {
        path_idx: u8,
        mode: u8,
    },

    // ---- Group 5: Multipath & DATAGRAM ----
    SendMultipathControl {
        path_idx: u8,
        kind: u8,
        target_path: u8,
        arg: u16,
    },
    SendDatagram {
        path_idx: u8,
        with_len: bool,
        size_mode: u8,
        fill: u8,
    },

    // ---- Group 6: Malformed, illegal direction, CRYPTO, raw bytes ----
    SendSpecial {
        path_idx: u8,
        kind: u8,
        arg: u8,
    },
    SendRawBytes {
        path_idx: u8,
        reserved: u8,
        corrupt_tag: bool,
        bytes: Vec<u8>,
    },

    // ---- Group 7: Network impairments & clock ----
    ImpairNetwork {
        kind: u8,
        arg: u8,
    },
    AdvanceClock {
        mode: u8,
        amount: u8,
    },

    // ---- Group 8: Local application actions ----
    AppStream {
        kind: u8,
        idx: u8,
        arg1: u8,
        arg2: u8,
    },
    AppDatagram {
        kind: u8,
        arg: u8,
    },
    AppMultipath {
        kind: u8,
        path_id: u8,
        arg: u8,
    },

    // ---- Group 9: Repeat amplification ----
    RepeatLast {
        back: u8,
        times: u8,
    },
}

pub fn decode_action(input: &mut Input<'_>) -> Option<Action> {
    if input.is_empty() {
        return None;
    }
    let tag = input.byte();
    Some(match tag % 22 {
        0 => {
            let b1 = input.byte();
            let b2 = input.byte();
            let len = input.byte();
            // Not used, and read so that inputs keep their meaning.
            input.byte();
            Action::SendStream {
                path_idx: b1 & 0x03,
                stream_sel: (b1 >> 2) & 0x07,
                dir_mode: b1 >> 5,
                offset_mode: b2 & 0x0f,
                fin: b2 & 0x10 != 0,
                with_len: b2 & 0x20 != 0,
                len,
            }
        }
        1 => {
            let b1 = input.byte();
            let b2 = input.byte();
            let err_code = input.short() as u16;
            Action::SendResetStream {
                path_idx: b1 & 0x03,
                stream_sel: (b1 >> 2) & 0x07,
                dir_mode: b1 >> 5,
                err_code,
                final_mode: b2,
            }
        }
        2 => {
            let b1 = input.byte();
            let b2 = input.byte();
            let b3 = input.byte();
            let err_code = input.short() as u16;
            Action::SendResetStreamAt {
                path_idx: b1 & 0x03,
                stream_sel: (b1 >> 2) & 0x07,
                dir_mode: b1 >> 5,
                err_code,
                final_mode: b2,
                reliable_mode: b3,
            }
        }
        3 => {
            let b1 = input.byte();
            let err_code = input.short() as u16;
            Action::SendStopSending {
                path_idx: b1 & 0x03,
                stream_sel: (b1 >> 2) & 0x07,
                dir_mode: b1 >> 5,
                err_code,
            }
        }
        4 => {
            let b1 = input.byte();
            let b2 = input.byte();
            Action::SendFlowControl {
                path_idx: b1 & 0x03,
                kind: (b1 >> 2) & 0x07,
                stream_sel: b1 >> 5,
                value_mode: b2,
            }
        }
        5 => {
            let b1 = input.byte();
            let b2 = input.byte();
            // Not used, and read so that inputs keep their meaning.
            input.byte();
            Action::SendNewCid {
                path_idx: b1 & 0x03,
                use_mp: b1 & 0x04 != 0,
                target_path: (b1 >> 3) & 0x03,
                variant: b2,
            }
        }
        6 => {
            let b1 = input.byte();
            let b2 = input.byte();
            Action::SendRetireCid {
                path_idx: b1 & 0x03,
                use_mp: b1 & 0x04 != 0,
                target_path: (b1 >> 3) & 0x03,
                variant: b2,
            }
        }
        7 => {
            let b1 = input.byte();
            let token = input.byte();
            Action::SendPathChallenge {
                path_idx: b1 & 0x03,
                link_sel: (b1 >> 2) & 0x03,
                token,
            }
        }
        8 => {
            let b1 = input.byte();
            Action::SendPathResponse {
                path_idx: b1 & 0x03,
                link_sel: (b1 >> 2) & 0x03,
                forge: b1 & 0x10 != 0,
            }
        }
        9 => {
            let b1 = input.byte();
            Action::MigrateProbe {
                path_idx: b1 & 0x03,
                link_sel: (b1 >> 2) & 0x03,
                non_probing: b1 & 0x10 != 0,
                switch_cid: b1 & 0x20 != 0,
            }
        }
        10 => {
            let b1 = input.byte();
            let b2 = input.byte();
            Action::SendAck {
                path_idx: b1 & 0x03,
                use_mp: b1 & 0x04 != 0,
                target_path: (b1 >> 3) & 0x03,
                mode: b2 & 0x0f,
                ecn_mode: b2 >> 4,
            }
        }
        11 => {
            let b1 = input.byte();
            Action::KeyUpdate {
                path_idx: b1 & 0x03,
                mode: b1 >> 2,
            }
        }
        12 => {
            let b1 = input.byte();
            let b2 = input.byte();
            let arg = input.short() as u16;
            Action::SendMultipathControl {
                path_idx: b1 & 0x03,
                kind: (b1 >> 2) & 0x0f,
                target_path: b2 & 0x07,
                arg,
            }
        }
        13 => {
            let b1 = input.byte();
            let fill = input.byte();
            Action::SendDatagram {
                path_idx: b1 & 0x03,
                with_len: b1 & 0x04 != 0,
                size_mode: b1 >> 3,
                fill,
            }
        }
        14 => {
            let b1 = input.byte();
            let arg = input.byte();
            Action::SendSpecial {
                path_idx: b1 & 0x03,
                kind: b1 >> 2,
                arg,
            }
        }
        15 => {
            let b1 = input.byte();
            let len = usize::from(input.byte() % 48);
            let bytes = input.bytes(len).to_vec();
            Action::SendRawBytes {
                path_idx: b1 & 0x03,
                reserved: (b1 >> 2) & 0x03,
                corrupt_tag: b1 & 0x10 != 0,
                bytes,
            }
        }
        16 => {
            let kind = input.byte();
            let arg = input.byte();
            Action::ImpairNetwork { kind, arg }
        }
        17 => {
            let mode = input.byte();
            let amount = input.byte();
            Action::AdvanceClock { mode, amount }
        }
        18 => Action::AppStream {
            kind: input.byte(),
            idx: input.byte(),
            arg1: input.byte(),
            arg2: input.byte(),
        },
        19 => Action::AppDatagram {
            kind: input.byte(),
            arg: input.byte(),
        },
        20 => Action::AppMultipath {
            kind: input.byte(),
            path_id: input.byte(),
            arg: input.byte(),
        },
        _ => Action::RepeatLast {
            back: 1 + (input.byte() % 4),
            times: 1 + (input.byte() % 128),
        },
    })
}
