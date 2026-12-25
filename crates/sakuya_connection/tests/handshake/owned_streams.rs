//! What exchanges cost over the owned stream set.
use std::{num::NonZeroUsize, task::Poll};

use bytes::Bytes;
use nitori_io::{ReadChunkHostExt as _, calls::WriteAllHostExt as _};
use sakuya_connection::prelude::*;

use super::{
    fixtures::{poll_now, ready},
    loopback::{Options, handshake},
    stream_io::{exchange_measurement, read_now},
};

exchange_measurement!(measure_exchanges_on_the_owned_stream_set);
