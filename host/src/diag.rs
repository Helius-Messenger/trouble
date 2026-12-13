//! Optional event hook for the application's flight recorder: a few rare
//! host-internal events (credit/queue state when a link goes down or an ATT
//! MTU reply is sent, a full outbound queue, a slow TX) that the application
//! cannot see from outside. One atomic load when no hook is set.

use core::sync::atomic::{AtomicUsize, Ordering::Relaxed};

/// `fn(kind, b, c)` — see [`ev`].
pub type Hook = fn(u8, u16, u32);

static HOOK: AtomicUsize = AtomicUsize::new(0);

/// Event kinds. Append-only. For the two `LINK_*` kinds `b` = connection
/// handle and `c` = `tx credits | that link's TX queue len << 8 | rx packets owed
/// to the controller << 16 | rx packets alive << 24` (each capped at 255).
pub mod ev {
    /// A link's state as its ATT MTU reply starts.
    pub const LINK_AT_MTU_REPLY: u8 = 1;
    /// A live link's state when any link disconnects.
    pub const LINK_AT_DISCONNECT: u8 = 2;
    /// Completed-packets event for a handle with no live link: `b` = handle, `c` = packets.
    pub const NOCP_UNKNOWN: u8 = 3;
    /// A sender found its link's TX queue full: `b` = handle, `c` = queue length.
    pub const OUTBOUND_FULL: u8 = 4;
    /// ...and got its PDU queued: `b` = handle.
    pub const OUTBOUND_RESUMED: u8 = 5;
    /// The ATT MTU reply was handed to the outbound queue: `b` = handle, `c` = mtu.
    pub const MTU_REPLY_QUEUED: u8 = 6;
    /// One PDU took >= 300 ms to reach the controller, or was an ATT MTU
    /// response: `b` = ATT opcode, `c` = ms.
    pub const TX_DONE: u8 = 7;
    /// What LE Read Buffer Size returned, once per host start: `b` = LE ACL
    /// data packet length, `c` = total number of LE ACL data packets. The host
    /// gives EVERY link that total as its own credits; whether the controller
    /// shares one pool across links is what this answers on hardware.
    pub const LE_BUFFER_SIZE: u8 = 8;
    /// An inbound ATT PDU found its link's GATT queue full, and still full
    /// after the RX loop waited for room: `b` = handle, `c` = ATT opcode. A
    /// request was answered "insufficient resources"; a command (write without
    /// response) was dropped and its link disconnected.
    pub const ATT_RX_DROPPED: u8 = 9;
    /// An inbound PDU was dropped for lack of a pool packet or queue room, and
    /// its link disconnected: `b` = handle.
    pub const RX_NO_MEMORY: u8 = 10;
    /// A connection event did not fit the link's event queue and was dropped: `b` = handle.
    pub const EVENT_DROPPED: u8 = 11;
    /// A security event did not fit the control task's queue.
    pub const SECURITY_EVENT_DROPPED: u8 = 12;
}

/// Install the hook. It is called from the host's tasks: keep it short and non-blocking.
pub fn set_hook(hook: Hook) {
    HOOK.store(hook as usize, Relaxed);
}

pub(crate) fn emit(kind: u8, b: u16, c: u32) {
    let p = HOOK.load(Relaxed);
    if p != 0 {
        // SAFETY: only `set_hook` writes HOOK, and only with a valid `Hook`.
        let f: Hook = unsafe { core::mem::transmute::<usize, Hook>(p) };
        f(kind, b, c);
    }
}
