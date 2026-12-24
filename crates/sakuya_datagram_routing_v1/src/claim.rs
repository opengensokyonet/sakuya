//! Claim delivery: how the receivers of one datagram each get a copy and say
//! whether they want it
//!
//! Routing a received datagram yields a frozen set of route entries. For each
//! entry the mechanism builds one [`DatagramClaimCandidate`] and hands it to
//! the entry's [`DatagramDeliverer`] through [`DatagramDeliverer::deliver`],
//! together with the datagram, which the link still lends. The deliverer
//! copies the bytes into its receiver's own storage, typically the receive
//! area of a [delivery queue](queue), where the copy with its arrival facts
//! and the candidate makes one record; the borrow ends when `deliver`
//! returns. A candidate keeps the [route match information](route_match) of
//! its entry, and nothing else of the datagram: it refers to no deliverer
//! and stores no judgment state.
//!
//! Claiming does not compete. The receiver judges with its own state,
//! synchronously, on its own copy: it [claims](candidate::DatagramClaimCandidate::claim)
//! the candidate when it wants the datagram, and drops it when it does not.
//! When several receivers claim one datagram, each processes its own copy.
//! The mechanism takes no judgment and runs none; there is no lock and no
//! waiting. Waiting for business conditions, such as keys, belongs to
//! whoever holds the candidate, which keeps it undecided meanwhile.
//!
//! # Finish policies
//!
//! Each datagram uses exactly one of two finish policies, chosen by the
//! routing context. They differ only in what happens when no receiver wants
//! the datagram:
//!
//! | | Last takes | On unclaimed |
//! | --- | --- | --- |
//! | Shared core | none | the undecided candidates, whether one claimed, and the reflow copy |
//! | A candidate claims | nothing more | the group will not hand off |
//! | A candidate is dropped | nothing more | nothing more |
//! | The last candidate decides | nothing to hand off | the reflow copy goes to the domain's [`UnclaimedHandoff`] when none claimed, and is released otherwise |
//! | No entry | nothing is copied | the reflow copy goes to the handoff at once |
//!
//! The reflow copy is one more copy of the datagram, made at delivery only
//! under the on-unclaimed policy, an allocation of exactly its size held by
//! the core. The last candidate to decide is the one whose decision releases
//! the last strong reference to the core; the core's destructor then has
//! exclusive access and needs no lock. A group of one entry is delivered as
//! a group of several. Receivers write the same code for both policies.
//!
//! # Thread constraints
//!
//! The base trait requires neither `Send`, `Sync` nor `'static`. Each object
//! is `Send` exactly when everything it carries is:
//!
//! | Combination | Required |
//! | --- | --- |
//! | Delivering and receiving on one thread | nothing; local `Rc` datagrams, handoffs and scoped borrows work |
//! | Sharing a deliverer across threads | `Deliverer: Send + Sync` |
//! | Moving a candidate to another thread | the candidate is `Send`: the owned datagram and the handoff of its group are |
//! | Handing unclaimed datagrams off | nothing; a local handoff makes the candidates local, a `Send` handoff keeps them `Send` |
//! | Erasing heterogeneous deliverers | checked where the concrete type is visible, see [`SendDatagramDeliverer`] |
//!
//! # Panics
//!
//! The mechanism never spawns tasks and never catches panics. A candidate
//! dropped while unwinding does not want the datagram, as any other dropped
//! candidate; under the on-unclaimed policy the last one to decide still
//! reads whether one claimed. A copy already claimed is released with the
//! storage that holds it, and is never put back.
//!
//! | Panic | What happens |
//! | --- | --- |
//! | Preparing the candidate set, under the on-unclaimed policy | nothing was delivered; the reflow copy and the prepared candidates are released, nothing is handed off |
//! | A deliverer's `deliver` | the candidates not yet delivered are dropped while unwinding |
//! | A receiver while it judges | its candidate is dropped with its storage; the others are unaffected |
//!
//! [`DatagramClaimCandidate`]: candidate::DatagramClaimCandidate
//! [`DatagramDeliverer`]: deliverer::DatagramDeliverer
//! [`DatagramDeliverer::deliver`]: deliverer::DatagramDeliverer::deliver
//! [`SendDatagramDeliverer`]: erased::SendDatagramDeliverer
//! [`UnclaimedHandoff`]: finish::UnclaimedHandoff

pub mod candidate;
pub mod deliverer;
pub mod erased;
pub mod finish;
pub(crate) mod group;
pub mod queue;
pub mod route_match;
pub(crate) mod shared;

#[cfg(test)]
mod tests;
