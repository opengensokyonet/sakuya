//! What the endpoint may and must do about each packet of the peer (R4), and
//! the checks of what it sends (R5, in [`wire`]).
//!
//! A packet is judged when it arrives, against the state of that moment, and
//! what it allows is over at the end of the step: a code that an earlier packet
//! allowed says nothing about a later one, and a rule that must end the
//! connection has to end it in the step that breaks it.

mod streams;
mod wire;

use std::collections::{BTreeMap, BTreeSet};

use sakuya_wire_multipath::path_id::PathId;
use sakuya_wire_v1::{role::Role, transport_error::TransportErrorCode as Code};

pub use streams::{OpenedStreams, StreamFrame};
pub use wire::{SentPackets, WireClose};

use super::harness::{ObservedClose, SessionConfig};
use streams::PeerStreams;

/// AES-128-GCM integrity limit (RFC 9001 §6.6).
pub const AES_GCM_INTEGRITY_LIMIT: u64 = 1u64 << 52;

const UNEXPECTED_MESSAGE: [Code; 1] = [Code::crypto_error(10)];

/// One thing in a packet of the peer that the model has to judge.
#[derive(Clone, Copy, Debug)]
pub enum Effect {
    /// Ends the connection with one of the codes, whatever its state is.
    Breaks(&'static str, &'static [Code]),
    /// The same, unless the path was abandoned.
    BreaksOnPath(PathId, &'static str, &'static [Code]),
    /// Can end the connection.
    MayBreak(&'static [Code]),
    Stream(u64, StreamFrame),
    NewConnectionId {
        path: PathId,
        seq: u64,
        retire: u64,
    },
    /// A multipath frame about a path that the limits do not allow.
    PathId(u64),
    PathAbandon(PathId),
    /// Retires a connection ID of the endpoint.
    Retire(PathId, u64),
    /// Acknowledges a packet of the endpoint, and can acknowledge others before
    /// it.
    Ack(PathId, u64),
    /// A KeyUpdate message at the start of the CRYPTO data, or elsewhere.
    KeyUpdateMessage {
        first: bool,
    },
    Close,
    /// Octets that can have any effect, or only effects that change nothing.
    Raw {
        harmless: bool,
    },
}

/// Whether a packet of the peer is processed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fate {
    Processed,
    /// Its keys, its path or its connection ID can have been dropped.
    Unsure,
    /// It opens with no key.
    Unreadable,
}

/// What the packets of one step allow and demand.
#[derive(Default, Debug)]
pub struct Step {
    may: BTreeSet<Code>,
    must: Vec<(&'static str, &'static [Code])>,
    crypto: bool,
    raw: bool,
    may_close: bool,
    must_close: bool,
    /// The frames in judgement may not have arrived.
    unsure: bool,
}

impl Step {
    fn may(&mut self, codes: &[Code]) {
        debug_assert!(!codes.contains(&Code::INTERNAL_ERROR));
        self.may.extend(codes);
    }

    fn must(&mut self, why: &'static str, codes: &'static [Code]) {
        self.may(codes);
        if !self.unsure {
            self.must.push((why, codes));
        }
    }
}

/// The connection IDs that the peer gave for a path.
#[derive(Default)]
struct PeerIds {
    active: BTreeSet<u64>,
    /// The links on which packets of the path came or went. For each but one the
    /// endpoint can have given up a connection ID before it says so.
    links: BTreeSet<usize>,
    /// All that can have arrived.
    seen: BTreeSet<u64>,
    prior_to: u64,
    unsure: bool,
}

pub struct ProtocolModel {
    cfg: SessionConfig,
    pub sent: SentPackets,
    streams: PeerStreams,
    ids: BTreeMap<PathId, PeerIds>,
    step: Step,
    /// Why the connection closes, once it does.
    closing: Option<ObservedClose>,
    /// Octets of the peer can have had any effect.
    tainted: bool,
    app_close: bool,
    /// A path was abandoned, and the last one ends the connection.
    path_abandoned: bool,
    /// The paths that the peer abandoned, and whether the endpoint knows in any
    /// case.
    abandoned: BTreeMap<PathId, bool>,
    /// The fewest and the most packets that did not open.
    unreadable: (u64, u64),
    pub opened: OpenedStreams,
    /// The peer can have left a `PATH_CHALLENGE` without a right answer.
    pub challenge_unanswered: bool,
    /// How many rules that end the connection the peer broke in any case.
    pub broken: usize,
}

impl ProtocolModel {
    pub fn new(
        cfg: SessionConfig,
        initial_sut_pn_path0: Option<u64>,
        peer_ids: impl IntoIterator<Item = (PathId, u64)>,
    ) -> Self {
        let mut ids = BTreeMap::<PathId, PeerIds>::new();
        for (path, seq) in peer_ids {
            let ids = ids.entry(path).or_default();
            ids.active.insert(seq);
            ids.seen.insert(seq);
        }
        let failed = if cfg.near_aead_limit {
            AES_GCM_INTEGRITY_LIMIT - 2
        } else {
            0
        };
        Self {
            cfg,
            sent: SentPackets::new(cfg, initial_sut_pn_path0),
            streams: PeerStreams::new(cfg.sut_role),
            ids,
            step: Step::default(),
            closing: None,
            tainted: false,
            app_close: false,
            path_abandoned: false,
            abandoned: BTreeMap::new(),
            unreadable: (failed, failed),
            opened: OpenedStreams::default(),
            challenge_unanswered: false,
            broken: 0,
        }
    }

    /// Whether the peer sent octets that can have had any effect.
    pub fn is_tainted(&self) -> bool {
        self.tainted
    }

    /// Whether the connection closes, or is closed.
    pub fn is_closing(&self) -> bool {
        self.closing.is_some()
    }

    /// Whether the connection ended so that the endpoint sends nothing: the peer
    /// closed it (RFC 9000 §10.2.2), or no path is left.
    pub fn is_draining(&self) -> bool {
        matches!(
            self.closing,
            Some(
                ObservedClose::PeerTransport { .. }
                    | ObservedClose::PeerApplication(_)
                    | ObservedClose::LastPathAbandoned
            )
        )
    }

    /// Whether the endpoint closes the connection with `code`.
    pub fn closes_with(&self, code: Code) -> bool {
        matches!(&self.closing, Some(ObservedClose::Transport { code: seen, .. }) if *seen == code)
    }

    /// Whether the connection closes because no path is left.
    pub fn lost_last_path(&self) -> bool {
        matches!(self.closing, Some(ObservedClose::LastPathAbandoned))
    }

    pub fn note_local_app_close(&mut self) {
        self.app_close = true;
    }

    pub fn note_path_abandon(&mut self) {
        self.path_abandoned |= self.cfg.multipath_negotiated();
    }

    /// The endpoint retired a connection ID of the peer.
    pub fn note_retired(&mut self, path: PathId, seq: u64) {
        let ids = self.ids.entry(path).or_default();
        ids.active.remove(&seq);
    }

    /// A packet of the path came or went on the link.
    pub fn note_link(&mut self, path: PathId, link: usize) {
        self.ids.entry(path).or_default().links.insert(link);
    }

    /// The application stopped reading the streams.
    pub fn let_go(&mut self, streams: Vec<u64>) {
        self.streams.let_go.extend(streams);
    }

    /// The application read the stream to its end, at `offset`.
    pub fn stream_ended(&self, id: u64, offset: u64) {
        assert!(
            self.tainted || self.streams.can_end_at(id, offset),
            "R5 integrity violation: stream {id} ended at {offset}, where the peer did not end it"
        );
    }

    /// A packet arrives.
    pub fn arrives(&mut self, effects: &[Effect], fate: Fate) {
        if fate != Fate::Processed {
            self.unreadable.0 += u64::from(fate == Fate::Unreadable);
            self.unreadable.1 += 1;
            if self.unreadable.1 > AES_GCM_INTEGRITY_LIMIT {
                self.step.may(&[Code::AEAD_LIMIT_REACHED]);
            }
            if self.unreadable.0 > AES_GCM_INTEGRITY_LIMIT {
                let why = "more packets that do not open than the integrity limit";
                self.step.unsure = false;
                self.step.must(why, &[Code::AEAD_LIMIT_REACHED]);
            }
            if fate == Fate::Unreadable {
                return;
            }
        }
        self.step.unsure = self.tainted || fate != Fate::Processed;
        for effect in effects {
            self.judge(*effect);
        }
    }

    /// Whether the path was abandoned, in any case or only maybe.
    fn abandoned(&self, path: PathId) -> Option<bool> {
        if self.sent.is_abandoned(path) {
            return Some(true);
        }
        self.abandoned.get(&path).copied()
    }

    fn judge(&mut self, effect: Effect) {
        let on_abandoned = match effect {
            Effect::BreaksOnPath(path, ..) | Effect::NewConnectionId { path, .. } => {
                self.abandoned(path)
            }
            _ => None,
        };
        if on_abandoned == Some(true) {
            // RFC 10069 §4: it is ignored.
            return;
        }
        let on_abandoned = on_abandoned.is_some();
        let step = &mut self.step;
        match effect {
            Effect::Breaks(why, codes) => step.must(why, codes),
            Effect::BreaksOnPath(_, _, codes) if on_abandoned => step.may(codes),
            Effect::BreaksOnPath(_, why, codes) => step.must(why, codes),
            Effect::MayBreak(codes) => step.may(codes),
            Effect::Retire(..) => step.may(&[Code::PROTOCOL_VIOLATION]),
            Effect::Stream(id, frame) => {
                let certain = !step.unsure;
                self.streams
                    .judge(id, frame, certain, self.opened, &self.sent, step);
            }
            Effect::NewConnectionId { path, seq, retire } => {
                let ids = self.ids.entry(path).or_default();
                let known = !ids.seen.insert(seq);
                ids.unsure |= step.unsure || on_abandoned;
                ids.prior_to = ids.prior_to.max(retire);
                let prior_to = ids.prior_to;
                if known {
                    // RFC 9000 §19.15: the same number for another ID.
                    step.may(&[Code::PROTOCOL_VIOLATION]);
                } else {
                    ids.active.insert(seq);
                }
                ids.active.retain(|seq| *seq >= prior_to);
                let given_up = ids.links.len().saturating_sub(1);
                let limit = self.cfg.active_cid_limit as usize + given_up;
                if ids.active.len() > limit && !ids.unsure {
                    // RFC 9000 §5.1.1.
                    let why = "more connection IDs than the limit";
                    step.must(why, &[Code::CONNECTION_ID_LIMIT_ERROR]);
                } else {
                    // The endpoint can also limit those that it retires.
                    step.may(&[Code::CONNECTION_ID_LIMIT_ERROR]);
                }
            }
            Effect::PathId(id) => {
                if id > u64::from(self.sent.limits.max_path_id) {
                    // RFC 10069 §4.
                    let why = "a path ID above the limit";
                    step.must(why, &[Code::PROTOCOL_VIOLATION]);
                }
            }
            Effect::PathAbandon(path) => {
                self.path_abandoned = true;
                *self.abandoned.entry(path).or_default() |= !step.unsure;
            }
            Effect::Ack(path, number) => {
                if !step.unsure {
                    self.sent.note_acknowledged(path, number);
                }
            }
            Effect::KeyUpdateMessage { first: true } if self.cfg.sut_role == Role::Server => {
                // RFC 9001 §6: unexpected_message. A client got tickets before.
                step.must("a TLS KeyUpdate message", &UNEXPECTED_MESSAGE);
            }
            Effect::KeyUpdateMessage { .. } => {
                step.crypto = true;
                step.may(&[
                    Code::PROTOCOL_VIOLATION,
                    Code::CRYPTO_BUFFER_EXCEEDED,
                    Code::FRAME_ENCODING_ERROR,
                ]);
            }
            Effect::Close => {
                step.may_close = true;
                step.must_close |= !step.unsure;
            }
            Effect::Raw { harmless } => {
                step.raw = true;
                if !harmless {
                    self.tainted = true;
                    self.sent.tainted = true;
                }
            }
        }
    }

    /// The endpoint did what it does about the step: the connection closes for
    /// `seen`, if it does. `idle` is whether nothing arrived for long enough.
    pub fn end_step(&mut self, seen: Option<ObservedClose>, idle: bool) {
        let step = core::mem::take(&mut self.step);
        if self.closing.is_none() {
            self.broken += step.must.len();
        }
        if let Some(closing) = &self.closing {
            if let Some(seen) = &seen {
                assert_eq!(
                    closing, seen,
                    "R4 violation: the reason of the close changed"
                );
            }
            return;
        }
        let Some(seen) = seen else {
            assert!(
                step.must.is_empty(),
                "R4 violation: SUT stayed open after {:?}",
                step.must
            );
            assert!(
                !step.must_close,
                "R4 violation: SUT stayed open after CONNECTION_CLOSE"
            );
            return;
        };
        self.check_reason(&seen, &step, idle);
        self.closing = Some(seen);
    }

    fn check_reason(&self, seen: &ObservedClose, step: &Step, idle: bool) {
        // A step has one packet, so only what it does can end the connection:
        // the rule that it breaks, or one that it can have broken before that.
        if let Some((why, codes)) = step.must.first() {
            assert!(
                matches!(seen, ObservedClose::Transport { code, .. } if step.may.contains(code)),
                "R4 violation: SUT closed with {seen:?} after {why} (expected one of {codes:?})"
            );
        }
        match seen {
            ObservedClose::Transport { code, detail, .. } => {
                assert_ne!(
                    *code,
                    Code::INTERNAL_ERROR,
                    "R4 violation: SUT closed with INTERNAL_ERROR ({detail})"
                );
                let crypto = step.crypto && code.crypto_alert().is_some();
                let raw = (step.raw || self.tainted) && is_peer_inducible_transport_error(*code);
                // There can be no address left that carries 1200 bytes (RFC 9000 §8.2.4).
                let unviable = *code == Code::NO_VIABLE_PATH && self.challenge_unanswered;
                assert!(
                    step.may.contains(code) || crypto || raw || unviable,
                    "R4 violation: unexpected SUT transport close {code} ({detail}); {step:?}"
                );
            }
            ObservedClose::Application(code) => assert!(
                self.app_close,
                "R4 violation: SUT reported local application close({code}) without app close"
            ),
            ObservedClose::PeerTransport { .. } | ObservedClose::PeerApplication(_) => assert!(
                step.may_close || step.raw || self.tainted,
                "R4 violation: SUT reported {seen:?} when the peer did not close"
            ),
            ObservedClose::IdleTimeout => assert!(
                idle,
                "R4 violation: SUT hit idle timeout without time advancing past idle threshold"
            ),
            ObservedClose::LastPathAbandoned => assert!(
                self.path_abandoned || self.tainted,
                "R4 violation: SUT closed with LastPathAbandoned without PATH_ABANDON"
            ),
            ObservedClose::StatelessReset => {
                assert!(self.tainted, "R4 violation: unexpected StatelessReset");
            }
            ObservedClose::LinkEnded => panic!("R4 violation: unexpected LinkEnded"),
            // RFC 9000 §8.2.4 and §9.3.2: no address is left that answers.
            ObservedClose::Aborted(why) if why == "PathValidationFailed" => assert!(
                self.challenge_unanswered,
                "R4 violation: SUT gave up its last address without an unanswered PATH_CHALLENGE"
            ),
            ObservedClose::Aborted(why) => panic!("R4 violation: SUT aborted unexpectedly: {why}"),
        }
    }

    /// The driver ended, for `seen`: the frames that the endpoint sent say the
    /// same.
    pub fn verify_close(&mut self, seen: &ObservedClose) {
        // Time passed until the driver ended.
        self.end_step(Some(seen.clone()), true);
        for sent in &self.sent.observed_wire_closes {
            let same = match (seen, sent) {
                (ObservedClose::Transport { code, .. }, WireClose::Transport(sent)) => code == sent,
                (ObservedClose::Application(code), WireClose::Application(sent)) => code == sent,
                _ => false,
            };
            assert!(
                same,
                "R4 violation: SUT sent {sent:?} and reported {seen:?}"
            );
        }
    }
}

/// RFC transport error codes that arbitrary raw peer frame bytes can legitimately
/// trigger (strictly excludes `INTERNAL_ERROR`).
fn is_peer_inducible_transport_error(code: Code) -> bool {
    matches!(
        code,
        Code::FLOW_CONTROL_ERROR
            | Code::STREAM_LIMIT_ERROR
            | Code::STREAM_STATE_ERROR
            | Code::FINAL_SIZE_ERROR
            | Code::FRAME_ENCODING_ERROR
            | Code::CONNECTION_ID_LIMIT_ERROR
            | Code::PROTOCOL_VIOLATION
            | Code::CRYPTO_BUFFER_EXCEEDED
            | Code::KEY_UPDATE_ERROR
            | Code::AEAD_LIMIT_REACHED
    ) || code.crypto_alert().is_some()
}
