//! Checked byte grants for individual CRYPTO levels and their installation.

use core::num::NonZeroUsize;
use snafu::Snafu;

use super::{CryptoLevel, CryptoReceiveBuffer, CryptoReceiver, LevelInput};

const MIN_CAPACITY: usize = 4096;

/// A level whose capacity is below what the level needs.
///
/// The window must cover the 4096-byte minimum (RFC 9000 §7.5) and
/// the reader's declared requirement at this level.
///
/// ```compile_fail,E0616
/// use sakuya_connection::v1::crypto::CryptoCapacityError;
/// fn inspect(error: &CryptoCapacityError) {
///     let _ = error.level;
/// }
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(display(
    "capacity of {capacity} bytes at the {level:?} level is below the {minimum} bytes it needs"
))]
pub struct CryptoCapacityError {
    level: CryptoLevel,
    capacity: usize,
    minimum: usize,
}

impl CryptoCapacityError {
    /// The CRYPTO level whose receive window was too small.
    #[must_use]
    pub const fn level(&self) -> CryptoLevel {
        self.level
    }

    /// The supplied capacity in bytes.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    /// The minimum capacity required at this level in bytes.
    #[must_use]
    pub const fn minimum(&self) -> usize {
        self.minimum
    }
}

// The level is fixed by the type, including on the error path. Checking a
// grant does not construct the buffer or keep the reader's requirements.
macro_rules! window {
    ($name:ident, $level:ident) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        #[doc = concat!("A checked receive window, in bytes, for ", stringify!($level), " CRYPTO data.")]
        pub struct $name(pub(super) NonZeroUsize);

        impl $name {
            /// Check a host budget against the QUIC minimum and the number
            /// of bytes the reader declares it needs at this level. Include
            /// any framing the reader must buffer along with its payload.
            ///
            /// # Errors
            ///
            /// [`CryptoCapacityError`] if `capacity` is below either bound.
            pub fn check(capacity: usize, required: usize) -> Result<Self, CryptoCapacityError> {
                let minimum = MIN_CAPACITY.max(required);
                let Some(bytes) = NonZeroUsize::new(capacity).filter(|n| n.get() >= minimum) else {
                    return CryptoCapacitySnafu {
                        level: CryptoLevel::$level,
                        capacity,
                        minimum,
                    }
                    .fail();
                };
                Ok(Self(bytes))
            }

            /// The number of bytes permitted past the read position.
            pub const fn capacity(self) -> usize {
                self.0.get()
            }
        }
    };
}

window!(InitialWindow, Initial);
window!(HandshakeWindow, Handshake);
window!(OneRttWindow, OneRtt);

/// Whether input at a level has a receive budget.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CryptoWindowState {
    /// The host has yet to supply this level's receive budget.
    Pending,
    /// The window permits buffering up to this far past the read position.
    Open {
        /// The window size in bytes.
        capacity: usize,
    },
    /// The reader left this level. Only checks for retransmissions remain.
    Left,
    /// This endpoint's role never receives CRYPTO data at this level.
    Refused,
}

/// A local operation required a window that has not been enabled.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(display("CRYPTO reception is not enabled at the {level:?} level"))]
pub struct CryptoWindowNotEnabledError {
    pub(super) level: CryptoLevel,
}

impl CryptoWindowNotEnabledError {
    /// The level that needs a receive window before proceeding.
    pub fn level(&self) -> CryptoLevel {
        self.level
    }
}

/// Why an operation could not open or raise a receive window.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(module)]
pub enum CryptoWindowError {
    /// An earlier receive level needs its window first.
    #[snafu(transparent)]
    NotEnabled {
        /// The missing window.
        source: CryptoWindowNotEnabledError,
    },
    /// The level is not open yet and the grant is below the requirement
    /// declared for it.
    #[snafu(transparent)]
    Insufficient {
        /// The available capacity and required minimum.
        source: CryptoCapacityError,
    },
    /// The reader has left this level.
    #[snafu(display("the reader already left the {level:?} CRYPTO level"))]
    Left {
        /// The level that cannot be reopened.
        level: CryptoLevel,
    },
    /// Servers do not receive 1-RTT CRYPTO data.
    #[snafu(display("a server cannot enable a 1-RTT CRYPTO receive window"))]
    Refused,
}

/// The windows available when starting a [`CryptoReceiver`]. Start with
/// just Initial or give all windows required by the role at once.
///
/// Spare grants can remain with the host until the corresponding packet
/// reception is enabled. The reader's current level is independent of
/// which buffers are ready to receive frames.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct CryptoReceiveCapacities {
    pub(super) initial: InitialWindow,
    later: LaterWindows,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LaterWindows {
    ServerPending {
        handshake: usize,
    },
    ClientPending {
        handshake: usize,
        one_rtt: usize,
    },
    Ready {
        handshake: HandshakeWindow,
        one_rtt: Option<OneRttWindow>,
    },
}

impl CryptoReceiveCapacities {
    /// The Initial grant is present even when later windows are pending.
    pub const fn initial_window(&self) -> InitialWindow {
        self.initial
    }

    /// Start a server with only Initial. The server never needs a 1-RTT window.
    pub fn server_initial(initial: InitialWindow) -> Self {
        Self::server_initial_for(initial, 0)
    }

    /// Start with only Initial. Require at least `handshake_required`
    /// bytes (including framing) when enabling Handshake, in addition
    /// to satisfying the QUIC minimum. No later buffer is allocated yet.
    ///
    /// This is for a host with a handshake of its own that knows its reader's
    /// requirement when it makes the connection. The handshake functions of
    /// kasen check the windows against what they read themselves, and start from
    /// [`Self::server_initial`].
    pub fn server_initial_for(initial: InitialWindow, handshake_required: usize) -> Self {
        Self {
            initial,
            later: LaterWindows::ServerPending {
                handshake: MIN_CAPACITY.max(handshake_required),
            },
        }
    }

    /// Start a client with only Initial. Handshake and 1-RTT are pending.
    pub fn client_initial(initial: InitialWindow) -> Self {
        Self::client_initial_for(initial, 0, 0)
    }

    /// Start with only Initial. Each later grant must cover both the
    /// QUIC minimum and the corresponding reader requirement in bytes,
    /// including framing. No later buffers are allocated yet.
    ///
    /// This is for a host with a handshake of its own that knows its reader's
    /// requirements when it makes the connection. The handshake functions of
    /// kasen check the windows against what they read themselves, and start from
    /// [`Self::client_initial`].
    pub fn client_initial_for(
        initial: InitialWindow,
        handshake_required: usize,
        one_rtt_required: usize,
    ) -> Self {
        Self {
            initial,
            later: LaterWindows::ClientPending {
                handshake: MIN_CAPACITY.max(handshake_required),
                one_rtt: MIN_CAPACITY.max(one_rtt_required),
            },
        }
    }

    /// All the checked windows for a server.
    pub fn server_windows(initial: InitialWindow, handshake: HandshakeWindow) -> Self {
        Self {
            initial,
            later: LaterWindows::Ready {
                handshake,
                one_rtt: None,
            },
        }
    }

    /// All the checked windows for a client.
    pub fn client_windows(
        initial: InitialWindow,
        handshake: HandshakeWindow,
        one_rtt: OneRttWindow,
    ) -> Self {
        Self {
            initial,
            later: LaterWindows::Ready {
                handshake,
                one_rtt: Some(one_rtt),
            },
        }
    }

    /// The configured size in bytes. Pending and refused windows both
    /// return `None`. Use [`window_state`](Self::window_state) to distinguish them.
    pub fn capacity(&self, level: CryptoLevel) -> Option<usize> {
        match self.window_state(level) {
            CryptoWindowState::Open { capacity } => Some(capacity),
            _ => None,
        }
    }

    /// The state a new receiver starts in. Consult the receiver itself
    /// for changes made after startup.
    pub fn window_state(&self, level: CryptoLevel) -> CryptoWindowState {
        use CryptoWindowState::{Open, Pending, Refused};
        match level {
            CryptoLevel::Initial => Open {
                capacity: self.initial.capacity(),
            },
            CryptoLevel::Handshake => match self.later {
                LaterWindows::Ready { handshake, .. } => Open {
                    capacity: handshake.capacity(),
                },
                LaterWindows::ServerPending { .. } | LaterWindows::ClientPending { .. } => Pending,
            },
            CryptoLevel::OneRtt => match self.later {
                LaterWindows::Ready {
                    one_rtt: Some(window),
                    ..
                } => Open {
                    capacity: window.capacity(),
                },
                LaterWindows::ClientPending { .. } => Pending,
                LaterWindows::ServerPending { .. } | LaterWindows::Ready { one_rtt: None, .. } => {
                    Refused
                }
            },
        }
    }

    // Prereading is a server operation. Even if the supplied settings
    // were for a client, do not turn on ticket reception or infer a larger
    // ClientHello budget from the client's ServerHello budget. A checked
    // Handshake window still applies to the as-yet unused next level.
    pub(super) fn resume_server<B: Default>(
        &mut self,
        mut initial: LevelInput<B>,
    ) -> CryptoReceiver<B> {
        let server = self.window_state(CryptoLevel::OneRtt) == CryptoWindowState::Refused;
        self.later = match self.later {
            LaterWindows::ClientPending { handshake, .. }
            | LaterWindows::ServerPending { handshake } => {
                LaterWindows::ServerPending { handshake }
            }
            LaterWindows::Ready { handshake, .. } => LaterWindows::Ready {
                handshake,
                one_rtt: None,
            },
        };
        if let LevelInput::Open { capacity, .. } = &mut initial {
            if server {
                *capacity = (*capacity).max(self.initial.0);
            }
            self.initial = InitialWindow(*capacity);
        }
        self.with_initial(initial)
    }

    pub(super) fn with_initial<B: Default>(&self, initial: LevelInput<B>) -> CryptoReceiver<B> {
        let (handshake, one_rtt) = match self.later {
            LaterWindows::ServerPending { handshake } => (
                LevelInput::Pending { minimum: handshake },
                LevelInput::Refused,
            ),
            LaterWindows::ClientPending { handshake, one_rtt } => (
                LevelInput::Pending { minimum: handshake },
                LevelInput::Pending { minimum: one_rtt },
            ),
            LaterWindows::Ready { handshake, one_rtt } => (
                LevelInput::open(handshake.0),
                one_rtt.map_or(LevelInput::Refused, |window| LevelInput::open(window.0)),
            ),
        };
        CryptoReceiver {
            reading: CryptoLevel::Initial,
            initial,
            handshake,
            one_rtt,
            reader: None,
        }
    }
}

impl core::fmt::Debug for CryptoReceiveCapacities {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CryptoReceiveCapacities")
            .field("initial", &self.window_state(CryptoLevel::Initial))
            .field("handshake", &self.window_state(CryptoLevel::Handshake))
            .field("one_rtt", &self.window_state(CryptoLevel::OneRtt))
            .finish()
    }
}

impl<B: Default> LevelInput<B> {
    pub(super) fn open(capacity: NonZeroUsize) -> Self {
        Self::Open {
            buffer: B::default(),
            capacity,
        }
    }

    /// Open the level with `requested`, or raise its window to that, with
    /// the buffer left as it is: whether the limit increased.
    fn raise(
        &mut self,
        level: CryptoLevel,
        requested: NonZeroUsize,
    ) -> Result<bool, CryptoWindowError> {
        self.check_window(level, requested)?;
        match self {
            Self::Open { capacity, .. } if *capacity >= requested => return Ok(false),
            Self::Open { capacity, .. } => *capacity = requested,
            _ => *self = Self::open(requested),
        }
        Ok(true)
    }
}

impl<B> LevelInput<B> {
    fn check_window(
        &self,
        level: CryptoLevel,
        requested: NonZeroUsize,
    ) -> Result<(), CryptoWindowError> {
        match self {
            Self::Pending { minimum } if requested.get() < *minimum => Err(CryptoCapacityError {
                level,
                capacity: requested.get(),
                minimum: *minimum,
            }
            .into()),
            Self::Pending { .. } | Self::Open { .. } => Ok(()),
            Self::Left { .. } => Err(CryptoWindowError::Left { level }),
            Self::Refused => Err(CryptoWindowError::Refused),
        }
    }
}

impl<B: CryptoReceiveBuffer> CryptoReceiver<B> {
    /// The current receive state, including any grants installed since startup.
    pub fn window_state(&self, level: CryptoLevel) -> CryptoWindowState {
        match self.input(level) {
            LevelInput::Pending { .. } => CryptoWindowState::Pending,
            LevelInput::Open { capacity, .. } => CryptoWindowState::Open {
                capacity: capacity.get(),
            },
            LevelInput::Left { .. } => CryptoWindowState::Left,
            LevelInput::Refused => CryptoWindowState::Refused,
        }
    }

    /// Raise the live Initial window without replacing the buffer or its
    /// reader. Returns whether the limit increased. A smaller grant has no effect.
    ///
    /// # Errors
    ///
    /// [`CryptoWindowError::Left`] if the reader already left Initial.
    pub fn ensure_initial_window(
        &mut self,
        window: InitialWindow,
    ) -> Result<bool, CryptoWindowError> {
        let LevelInput::Open { capacity, .. } = &mut self.initial else {
            // Every receiver starts with Initial open. It can only be left.
            return Err(CryptoWindowError::Left {
                level: CryptoLevel::Initial,
            });
        };
        let increased = window.0 > *capacity;
        *capacity = (*capacity).max(window.0);
        Ok(increased)
    }

    /// Check a Handshake grant without enabling the level or allocating a buffer.
    ///
    /// # Errors
    ///
    /// As for [`Self::enable_handshake`].
    pub fn check_handshake_window(&self, window: HandshakeWindow) -> Result<(), CryptoWindowError> {
        self.handshake
            .check_window(CryptoLevel::Handshake, window.0)
    }

    /// Check the client's ticket budget without installing either later window.
    /// Only [`Self::enable_one_rtt`] requires Handshake to be enabled first.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoWindowError`] for a server, or for a grant below the
    /// declared requirement while the level is not open.
    pub fn check_one_rtt_window(&self, window: OneRttWindow) -> Result<(), CryptoWindowError> {
        self.one_rtt.check_window(CryptoLevel::OneRtt, window.0)
    }

    /// Open the Handshake level with `window`, or raise the window it has: a
    /// smaller grant has no effect, and the data received and the read
    /// position stay. Open it before opening Handshake packets, independently
    /// of the reader's level.
    ///
    /// # Errors
    ///
    /// [`CryptoWindowError`] if the reader left Handshake, or the level is
    /// not open and the grant falls short of the declared requirement. The
    /// original input stays intact.
    pub fn enable_handshake(&mut self, window: HandshakeWindow) -> Result<(), CryptoWindowError>
    where
        B: Default,
    {
        self.raise_handshake_window(window).map(drop)
    }

    /// Open a client's 1-RTT level with `window`, or raise the window it has,
    /// as [`Self::enable_handshake`] does. The reader can still be processing
    /// earlier levels.
    ///
    /// # Errors
    ///
    /// [`CryptoWindowError`] for a server, a missing Handshake window, or a
    /// grant below the declared requirement while the level is not open. The
    /// original input stays intact.
    pub fn enable_one_rtt(&mut self, window: OneRttWindow) -> Result<(), CryptoWindowError>
    where
        B: Default,
    {
        self.raise_one_rtt_window(window).map(drop)
    }

    /// [`Self::enable_handshake`], telling whether the limit increased.
    pub(crate) fn raise_handshake_window(
        &mut self,
        window: HandshakeWindow,
    ) -> Result<bool, CryptoWindowError>
    where
        B: Default,
    {
        self.handshake.raise(CryptoLevel::Handshake, window.0)
    }

    /// [`Self::enable_one_rtt`], telling whether the limit increased.
    pub(crate) fn raise_one_rtt_window(
        &mut self,
        window: OneRttWindow,
    ) -> Result<bool, CryptoWindowError>
    where
        B: Default,
    {
        if matches!(self.one_rtt, LevelInput::Refused) {
            return Err(CryptoWindowError::Refused);
        }
        if matches!(self.handshake, LevelInput::Pending { .. }) {
            return Err(CryptoWindowNotEnabledError {
                level: CryptoLevel::Handshake,
            }
            .into());
        }
        self.one_rtt.raise(CryptoLevel::OneRtt, window.0)
    }
}
