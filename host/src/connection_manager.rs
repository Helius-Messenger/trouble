use core::cell::{Ref, RefCell, RefMut};
use core::future::poll_fn;
#[cfg(feature = "security")]
use core::future::Future;
use core::num::NonZeroU16;
use core::task::{Context, Poll};

#[cfg(feature = "per-connection-address")]
use bt_hci::param::AdvHandle;
use bt_hci::param::{AddrKind, BdAddr, ConnHandle, DisconnectReason, LeConnRole, Status};
use embassy_sync::blocking_mutex::raw::NoopRawMutex;
use embassy_sync::channel::Channel;
use embassy_sync::waitqueue::{MultiWakerRegistration, WakerRegistration};
#[cfg(feature = "security")]
use embassy_time::TimeoutError;

use crate::att::{self, AttServer};
#[cfg(feature = "subrating")]
use crate::connection::SubratingParams;
use crate::connection::{ConnParams, Connection, ConnectionEvent, SecurityLevel};
use crate::cursor::WriteCursor;
#[cfg(feature = "per-connection-address")]
use crate::host::AdvHandleState::{self, Advertising};
use crate::host::EventHandler;
use crate::pdu::Pdu;
use crate::prelude::sar::PacketReassembly;
#[cfg(feature = "security")]
use crate::security_manager::{SecurityEventData, SecurityManager};
use crate::types::l2cap::{L2capHeader, L2CAP_CID_ATT};
use crate::{config, Address, Error, Identity, PacketPool};

/// Resolvable private addresses used on a connection.
///
/// Holds the Resolvable Private Addresses (RPAs) for a connection that were
/// resolved by the controller.
#[cfg(feature = "security")]
#[derive(Debug, Default, Clone, Copy)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub(crate) struct ResolvablePrivateAddrs {
    /// The local resolvable private address used on this connection, if any.
    pub(crate) local: Option<BdAddr>,
    /// The peer's resolvable private address used on this connection, if any.
    pub(crate) peer: Option<BdAddr>,
}

#[cfg(feature = "security")]
impl ResolvablePrivateAddrs {
    /// Create an empty `ResolvablePrivateAddrs` with no addresses set.
    pub(crate) const fn none() -> Self {
        Self {
            local: None,
            peer: None,
        }
    }
}

#[cfg(feature = "att-queued-writes")]
pub(crate) struct PrepareWriteState {
    pub(crate) handle: u16,
    pub(crate) offset: u16,
    pub(crate) len: u16,
    pub(crate) buf: [u8; config::PREPARE_WRITE_BUFFER_SIZE],
}

#[cfg(feature = "att-queued-writes")]
impl PrepareWriteState {
    const fn new() -> Self {
        Self {
            handle: 0,
            offset: 0,
            len: 0,
            buf: [0; config::PREPARE_WRITE_BUFFER_SIZE],
        }
    }

    fn queue(&mut self, handle: u16, offset: u16, value: &[u8]) -> Result<(), crate::att::AttErrorCode> {
        if self.handle == 0 {
            // Empty: start a new queued write
            self.handle = handle;
            self.offset = offset;
            self.len = 0;
        } else if self.handle != handle || u32::from(self.offset) + u32::from(self.len) != u32::from(offset) {
            return Err(crate::att::AttErrorCode::PREPARE_QUEUE_FULL);
        }

        let buf_offset = (offset - self.offset) as usize;
        let end = buf_offset + value.len();
        if end > self.buf.len() {
            return Err(crate::att::AttErrorCode::PREPARE_QUEUE_FULL);
        }

        self.buf[buf_offset..end].copy_from_slice(value);
        self.len = end as u16;
        Ok(())
    }

    fn clear(&mut self) {
        self.handle = 0;
        self.len = 0;
    }
}

struct State {
    central_waker: WakerRegistration,
    peripheral_waker: WakerRegistration,
    disconnect_waker: WakerRegistration,
    default_link_credits: usize,
    /// The controller's ACL data packet length (0 until it has been read): a
    /// PDU longer than this goes out as several packets, one credit each.
    acl_len: usize,
    /// Controller-to-host flow control is on: every ACL packet the controller
    /// delivers is a credit the host owes back.
    #[cfg(feature = "controller-host-flow-control")]
    rx_flow: bool,
    #[cfg(feature = "controller-host-flow-control")]
    rx_credit_waker: WakerRegistration,
    /// Credits for packets that no live connection accounts for (the link was
    /// already closing when they arrived, or its slot was reused). The
    /// controller keeps counting them until they are handed back.
    #[cfg(feature = "controller-host-flow-control")]
    rx_orphan: RxOwed,
    /// Credits whose return the controller refused. They go again behind the
    /// next return, so a refusal that persists is retried at the pace of
    /// inbound traffic instead of in a loop.
    #[cfg(feature = "controller-host-flow-control")]
    rx_failed: RxOwed,
    /// The TX loop, parked until a link has both a PDU and a credit.
    tx_waker: WakerRegistration,
    /// Connection slot the TX loop serves first next time (round robin).
    tx_next: usize,
}

/// Rx credits owed to the controller for handles that have no slot (any more).
#[cfg(feature = "controller-host-flow-control")]
type RxOwed = heapless::Vec<(ConnHandle, u16), 4>;

#[cfg(feature = "controller-host-flow-control")]
impl State {
    fn orphan(&mut self, h: ConnHandle, n: u16) {
        if n > 0 {
            Self::owe(&mut self.rx_orphan, h, n);
            self.rx_credit_waker.wake();
        }
    }

    /// Each handle keeps its own count: the controller counts per connection.
    fn owe(list: &mut RxOwed, h: ConnHandle, n: u16) {
        if let Some(e) = list.iter_mut().find(|e| e.0 == h) {
            e.1 = e.1.saturating_add(n);
        } else if list.push((h, n)).is_err() {
            // ponytail: a fifth handle is counted under the last one (the total
            // stays right, as it was when there was one slot for all). Grow the
            // list if more than four dead handles can be pending at once.
            if let Some(e) = list.last_mut() {
                e.1 = e.1.saturating_add(n);
            }
        }
    }
}

/// How often a Disconnect the controller reported as failed is sent again
/// before the host closes its side of the link regardless. Each retry is a
/// full command and event round trip, so this bounds a controller that keeps
/// failing to a few connection intervals.
const DISCONNECT_RETRY_MAX: u8 = 3;

type EventChannel = Channel<NoopRawMutex, ConnectionEvent, { config::CONNECTION_EVENT_QUEUE_SIZE }>;
type GattChannel<P> = Channel<NoopRawMutex, Pdu<P>, { config::L2CAP_RX_QUEUE_SIZE }>;

pub(crate) struct ConnectionManager<'d, P: PacketPool> {
    state: RefCell<State>,
    connections: &'d RefCell<[ConnectionStorage<P::Packet>]>,
    #[cfg(feature = "per-connection-address")]
    adv_handles: &'d RefCell<[AdvHandleState]>,
    /// Senders parked on a FULL per-connection TX queue (`ConnectionStorage::tx`).
    /// A single sender waker wakes the one it evicts, so two connections' tasks
    /// both blocked in `send()` woke each other forever — a busy loop that
    /// starved the controller (HW: nRF link loss with a 2nd central). Every
    /// parked sender is kept here and woken when the TX loop takes a PDU or a
    /// link goes away.
    // ponytail: a fixed 8 tasks. A full list wakes everyone and starts over,
    // which with more parked TASKS than slots is the same storm again; the
    // app parks at most one task per connection plus a couple of notifiers.
    // Size it from the connection count if that stops being true.
    outbound_waiters: RefCell<MultiWakerRegistration<8>>,
    /// SMP's own TX lane, drained ahead of the per-connection queues. The security
    /// manager runs synchronously and can only `try_send`, while GATT
    /// notifications `send().await` into `outbound` and keep it full through a
    /// connect-time burst — so a pairing reply on the shared queue lost the race
    /// and was dropped (`[smp] Failed to send public key OutOfMemory`, then the
    /// PairingFailed fallback too: nothing on air, the central timed out after
    /// 30 s). Notifications can never occupy this lane.
    #[cfg(feature = "security")]
    smp_outbound: Channel<NoopRawMutex, (ConnHandle, Pdu<P::Packet>), SMP_TX_QUEUE_SIZE>,
    /// Head of the SMP lane while its link has no controller credit.
    // ponytail: the SMP lane is FIFO across links, so this one PDU holds back
    // other links' SMP (never their data) until its link gets a credit or
    // goes away. One pairing runs at a time, so that is one link's traffic;
    // per-connection SMP queues if concurrent pairings ever matter.
    #[cfg(feature = "security")]
    smp_held: RefCell<Option<(ConnHandle, Pdu<P::Packet>)>>,
    /// An inbound ATT PDU that found its link's GATT queue full, until the RX
    /// loop has waited for room (see `BleHost::att_backpressure`).
    #[cfg(feature = "gatt")]
    gatt_held: RefCell<Option<(ConnHandle, Pdu<P::Packet>)>>,
    #[cfg(feature = "security")]
    pub(crate) security_manager: SecurityManager<'d>,
}

impl<P: PacketPool> Drop for ConnectionManager<'_, P> {
    fn drop(&mut self) {
        // The storage is borrowed from `HostResources` and would otherwise keep its pooled packets.
        for storage in self.connections.borrow_mut().iter_mut() {
            *storage = ConnectionStorage::new();
        }
    }
}

/// One pairing has at most a couple of SMP PDUs in flight per received
/// command; 4 leaves headroom for two concurrent pairings.
#[cfg(feature = "security")]
const SMP_TX_QUEUE_SIZE: usize = 4;

impl<'d, P: PacketPool> ConnectionManager<'d, P> {
    pub(crate) fn new(
        connections: &'d RefCell<[ConnectionStorage<P::Packet>]>,
        #[cfg(feature = "per-connection-address")] adv_handles: &'d RefCell<[AdvHandleState]>,
        #[cfg(feature = "security")] bond_storage: &'d RefCell<heapless::VecView<crate::BondInformation>>,
    ) -> Self {
        Self {
            state: RefCell::new(State {
                central_waker: WakerRegistration::new(),
                peripheral_waker: WakerRegistration::new(),
                disconnect_waker: WakerRegistration::new(),
                default_link_credits: 0,
                acl_len: 0,
                #[cfg(feature = "controller-host-flow-control")]
                rx_flow: false,
                #[cfg(feature = "controller-host-flow-control")]
                rx_credit_waker: WakerRegistration::new(),
                #[cfg(feature = "controller-host-flow-control")]
                rx_orphan: RxOwed::new(),
                #[cfg(feature = "controller-host-flow-control")]
                rx_failed: RxOwed::new(),
                tx_waker: WakerRegistration::new(),
                tx_next: 0,
            }),
            connections,
            #[cfg(feature = "per-connection-address")]
            adv_handles,
            outbound_waiters: RefCell::new(MultiWakerRegistration::new()),
            #[cfg(feature = "security")]
            smp_outbound: Channel::new(),
            #[cfg(feature = "security")]
            smp_held: RefCell::new(None),
            #[cfg(feature = "gatt")]
            gatt_held: RefCell::new(None),
            #[cfg(feature = "security")]
            security_manager: SecurityManager::new(bond_storage),
        }
    }

    pub(crate) fn connection(&self, index: u8) -> Ref<'_, ConnectionStorage<P::Packet>> {
        Ref::map(self.connections.borrow(), |x| &x[index as usize])
    }

    pub(crate) fn connection_mut(&self, index: u8) -> RefMut<'_, ConnectionStorage<P::Packet>> {
        RefMut::map(self.connections.borrow_mut(), |x| &mut x[index as usize])
    }

    fn connection_by_handle(&self, handle: ConnHandle) -> Option<Ref<'_, ConnectionStorage<P::Packet>>> {
        Ref::filter_map(self.connections.borrow(), |connections| {
            for storage in connections.iter() {
                if storage.handle == handle
                    && matches!(storage.state, ConnectionState::Connected | ConnectionState::Connecting)
                {
                    return Some(storage);
                }
            }
            None
        })
        .ok()
    }

    fn connection_by_handle_mut(&self, handle: ConnHandle) -> Option<RefMut<'_, ConnectionStorage<P::Packet>>> {
        RefMut::filter_map(self.connections.borrow_mut(), |connections| {
            for storage in connections.iter_mut() {
                if storage.handle == handle
                    && matches!(storage.state, ConnectionState::Connected | ConnectionState::Connecting)
                {
                    return Some(storage);
                }
            }
            None
        })
        .ok()
    }

    pub(crate) fn role(&self, index: u8) -> LeConnRole {
        self.connection(index).role
    }

    pub(crate) fn role_by_handle(&self, handle: ConnHandle) -> Option<LeConnRole> {
        self.connection_by_handle(handle).map(|connection| connection.role)
    }

    pub(crate) fn handle(&self, index: u8) -> ConnHandle {
        self.connection(index).handle
    }

    pub(crate) fn state(&self, index: u8) -> ConnectionState {
        self.connection(index).state
    }

    pub(crate) fn is_connected(&self, index: u8) -> bool {
        self.connection(index).state == ConnectionState::Connected
    }

    pub(crate) async fn next(&self, index: u8) -> ConnectionEvent {
        poll_fn(|cx| {
            let mut storage = self.connection_mut(index);
            // An MTU request that did not fit the event queue (see
            // `post_att_mtu_request`). The queue was full then, so this task
            // has been woken for it.
            if let Some(mtu) = storage.mtu_pending.take() {
                return Poll::Ready(ConnectionEvent::RequestAttMtu(crate::connection::AttMtuRequest::new(storage.handle, mtu)));
            }
            storage.events.poll_receive(cx)
        })
        .await
    }

    /// The peer asked to exchange the ATT MTU. Neither the request nor its
    /// answer may be lost: a client that gets no MTU response stays at 23
    /// bytes, or gives up on the link after its 30 s ATT timeout. So a full
    /// event queue leaves the request in the link's own slot, and the
    /// request's buffer is kept to carry the response, which then never
    /// depends on the pool having a free packet.
    pub(crate) fn post_att_mtu_request(&self, handle: ConnHandle, mtu: u16, packet: P::Packet) -> Result<(), Error> {
        let mut storage = self.connection_by_handle_mut(handle).ok_or(Error::NotFound)?;
        storage.mtu_reply = Some(packet);
        if storage
            .events
            .try_send(ConnectionEvent::RequestAttMtu(crate::connection::AttMtuRequest::new(handle, mtu)))
            .is_err()
        {
            storage.mtu_pending = Some(mtu);
        }
        Ok(())
    }

    #[cfg(feature = "gatt")]
    pub(crate) async fn next_gatt(&self, index: u8) -> Pdu<P::Packet> {
        poll_fn(|cx| self.connection(index).gatt.poll_receive(cx)).await
    }

    pub(crate) async fn post_event(&self, index: u8, event: ConnectionEvent) {
        poll_fn(|cx| self.connection(index).events.poll_ready_to_send(cx)).await;
        self.connection(index).events.try_send(event).unwrap();
    }

    /// A subrate factor of 1 means every connection event is used, the connection is not subrated.
    #[cfg(feature = "subrating")]
    fn subrating(subrate_factor: u16, continuation_number: u16) -> Option<SubratingParams> {
        (subrate_factor > 1).then_some(SubratingParams {
            subrate_factor,
            continuation_number,
        })
    }

    pub(crate) fn post_handle_event(&self, handle: ConnHandle, event: ConnectionEvent) -> Result<(), Error> {
        for entry in self.connections.borrow_mut().iter_mut() {
            if matches!(entry.state, ConnectionState::Connecting | ConnectionState::Connected) && handle == entry.handle
            {
                match event {
                    ConnectionEvent::ConnectionParamsUpdated {
                        conn_interval,
                        peripheral_latency,
                        supervision_timeout,
                    } => {
                        // Changing the connection interval resets subrating.
                        #[cfg(feature = "subrating")]
                        if conn_interval != entry.params.conn_interval {
                            entry.subrating_params = None;
                        }
                        entry.params = ConnParams {
                            conn_interval,
                            peripheral_latency,
                            supervision_timeout,
                        }
                    }
                    // The subrate procedure leaves the connection interval alone.
                    #[cfg(feature = "subrating")]
                    ConnectionEvent::SubratingParamsUpdated {
                        subrate_factor,
                        peripheral_latency,
                        continuation_number,
                        supervision_timeout,
                    } => {
                        entry.params.peripheral_latency = peripheral_latency;
                        entry.params.supervision_timeout = supervision_timeout;
                        entry.subrating_params = Self::subrating(subrate_factor, continuation_number);
                    }
                    _ => {}
                }

                // Callers mostly ignore this error: leave a record of the loss.
                if entry.events.try_send(event).is_err() {
                    warn!("[link] event queue full on {:?}: event dropped", handle);
                    crate::diag::emit(crate::diag::ev::EVENT_DROPPED, handle.raw(), 0);
                    return Err(Error::OutOfMemory);
                }
                return Ok(());
            }
        }
        Err(Error::NotFound)
    }

    /// Queue an inbound ATT PDU for the link's GATT task. `Ok(Some(pdu))`
    /// gives it back when the queue is full, so the caller can answer it.
    #[cfg(feature = "gatt")]
    pub(crate) fn hold_gatt(&self, handle: ConnHandle, pdu: Pdu<P::Packet>) {
        *self.gatt_held.borrow_mut() = Some((handle, pdu));
    }

    #[cfg(feature = "gatt")]
    pub(crate) fn take_held_gatt(&self) -> Option<(ConnHandle, Pdu<P::Packet>)> {
        self.gatt_held.borrow_mut().take()
    }

    /// Ready when the link's GATT queue has room, or the link is gone. Only
    /// the RX loop puts PDUs on that queue, so it is the queue's one sender.
    #[cfg(feature = "gatt")]
    pub(crate) fn poll_gatt_ready(&self, handle: ConnHandle, cx: &mut Context<'_>) -> Poll<()> {
        for entry in self.connections.borrow().iter() {
            if matches!(entry.state, ConnectionState::Connecting | ConnectionState::Connected) && handle == entry.handle
            {
                return entry.gatt.poll_ready_to_send(cx);
            }
        }
        Poll::Ready(())
    }

    #[cfg(feature = "gatt")]
    pub(crate) fn post_gatt(&self, handle: ConnHandle, pdu: Pdu<P::Packet>) -> Result<Option<Pdu<P::Packet>>, Error> {
        for entry in self.connections.borrow().iter() {
            if matches!(entry.state, ConnectionState::Connecting | ConnectionState::Connected) && handle == entry.handle
            {
                return Ok(match entry.gatt.try_send(pdu) {
                    Ok(()) => None,
                    Err(embassy_sync::channel::TrySendError::Full(pdu)) => Some(pdu),
                });
            }
        }
        Err(Error::NotFound)
    }

    #[cfg(feature = "gatt")]
    pub(crate) fn post_gatt_client(&self, handle: ConnHandle, pdu: Pdu<P::Packet>) -> Result<(), Error> {
        for entry in self.connections.borrow().iter() {
            if matches!(entry.state, ConnectionState::Connecting | ConnectionState::Connected) && handle == entry.handle
            {
                entry.gatt_client.try_send(pdu).map_err(|_| Error::OutOfMemory)?;
                return Ok(());
            }
        }
        Err(Error::NotFound)
    }

    #[cfg(feature = "gatt")]
    pub(crate) async fn next_gatt_client(&self, index: u8) -> Option<Pdu<P::Packet>> {
        poll_fn(|cx| {
            let mut connections = self.connections.borrow_mut();
            let storage = &mut connections[index as usize];
            storage.gatt_client_waker.register(cx.waker());
            match storage.gatt_client.poll_receive(cx) {
                core::task::Poll::Ready(pdu) => core::task::Poll::Ready(Some(pdu)),
                core::task::Poll::Pending if storage.state == ConnectionState::Disconnected => {
                    core::task::Poll::Ready(None)
                }
                core::task::Poll::Pending => core::task::Poll::Pending,
            }
        })
        .await
    }

    #[cfg(feature = "gatt")]
    pub(crate) async fn acquire_indication_slot(&self, index: u8) -> Result<(), Error> {
        poll_fn(|cx| {
            let mut connections = self.connections.borrow_mut();
            let storage = &mut connections[index as usize];
            if storage.state == ConnectionState::Disconnected {
                return Poll::Ready(Err(Error::Disconnected));
            }
            if !storage.indication_in_flight {
                storage.indication_in_flight = true;
                storage.indication_cfm_received = false;
                return Poll::Ready(Ok(()));
            }
            storage.indication_slot_waker.register(cx.waker());
            Poll::Pending
        })
        .await
    }

    #[cfg(feature = "gatt")]
    pub(crate) fn release_indication_slot(&self, index: u8) {
        let mut connections = self.connections.borrow_mut();
        let storage = &mut connections[index as usize];
        storage.indication_in_flight = false;
        storage.indication_cfm_received = false;
        storage.indication_slot_waker.wake();
    }

    #[cfg(feature = "gatt")]
    pub(crate) async fn wait_indication_confirmation(&self, index: u8) -> Result<(), Error> {
        poll_fn(|cx| {
            let mut connections = self.connections.borrow_mut();
            let storage = &mut connections[index as usize];
            if storage.indication_cfm_received {
                storage.indication_cfm_received = false;
                return Poll::Ready(Ok(()));
            }
            if storage.state == ConnectionState::Disconnected {
                return Poll::Ready(Err(Error::Disconnected));
            }
            storage.indication_cfm_waker.register(cx.waker());
            Poll::Pending
        })
        .await
    }

    #[cfg(feature = "gatt")]
    pub(crate) fn signal_indication_confirmation(&self, h: ConnHandle) {
        if let Some(mut entry) = self.connection_by_handle_mut(h) {
            entry.indication_cfm_received = true;
            entry.indication_cfm_waker.wake();
        }
    }

    pub(crate) fn peer_address(&self, index: u8) -> Address {
        self.connection(index).peer_identity.addr
    }

    pub(crate) fn peer_identity(&self, index: u8) -> Identity {
        self.connection(index).peer_identity
    }

    /// Records that advertising set `adv`, advertising as `addr`, made the connection `handle`.
    #[cfg(feature = "per-connection-address")]
    pub(crate) fn set_adv_source(&self, handle: ConnHandle, adv: AdvHandle, addr: Option<BdAddr>) {
        if let Some(mut storage) = self.connection_by_handle_mut(handle) {
            storage.adv_handle = Some(adv);
            storage.local_address = addr;
        }
        self.state.borrow_mut().peripheral_waker.wake();
    }

    pub(crate) fn params(&self, index: u8) -> ConnParams {
        self.connection(index).params
    }

    #[cfg(feature = "subrating")]
    pub(crate) fn subrating_params(&self, index: u8) -> Option<SubratingParams> {
        self.connection(index).subrating_params
    }

    pub(crate) fn set_att_mtu(&self, index: u8, mtu: u16) {
        self.connection_mut(index).att_mtu = NonZeroU16::new(mtu);
    }

    pub(crate) fn set_l2cap_listening(&self, index: u8, listening: bool) {
        self.connection_mut(index).l2cap_listening = listening;
    }

    pub(crate) fn request_disconnect(&self, index: u8, reason: DisconnectReason) {
        let entry = &mut self.connection_mut(index);
        if entry.state == ConnectionState::Connected {
            entry.state = ConnectionState::DisconnectRequest(reason);
            self.state.borrow_mut().disconnect_waker.wake();
            self.wake_tx();
        }
    }

    /// A link stopped being live, or the TX loop made room: let the TX loop
    /// drop what that link had queued and let senders parked on a full queue
    /// look again.
    fn wake_tx(&self) {
        self.state.borrow_mut().tx_waker.wake();
        self.outbound_waiters.borrow_mut().wake();
    }

    pub(crate) fn request_handle_disconnect(&self, handle: ConnHandle, reason: DisconnectReason) {
        if let Some(mut entry) = self.connection_by_handle_mut(handle) {
            // Also a link the application has not accepted yet: it is as live
            // in the controller, and nothing else would ever close it.
            if matches!(entry.state, ConnectionState::Connecting | ConnectionState::Connected) && handle == entry.handle
            {
                entry.state = ConnectionState::DisconnectRequest(reason);
                self.state.borrow_mut().disconnect_waker.wake();
                self.wake_tx();
            }
        }
    }

    pub(crate) fn poll_disconnecting<'m>(
        &'m self,
        cx: Option<&mut Context<'_>>,
    ) -> Poll<DisconnectRequest<'m, P::Packet>> {
        let mut state = self.state.borrow_mut();
        if let Some(cx) = cx {
            state.disconnect_waker.register(cx.waker());
        }
        core::mem::drop(state);
        for (idx, storage) in self.connections.borrow().iter().enumerate() {
            if let ConnectionState::DisconnectRequest(reason) = storage.state {
                return Poll::Ready(DisconnectRequest {
                    index: idx,
                    handle: storage.handle,
                    reason,
                    connections: self.connections,
                });
            }
        }
        Poll::Pending
    }

    pub(crate) fn get_connected_handle(&'d self, h: ConnHandle) -> Option<Connection<'d, P>> {
        for (index, storage) in self.connections.borrow_mut().iter_mut().enumerate() {
            if storage.handle == h && storage.state == ConnectionState::Connected {
                storage.inc_ref();
                return Some(Connection::new(index as u8, self));
            }
        }
        None
    }

    pub(crate) fn connections(&'d self) -> ConnectedIter<'d, P> {
        ConnectedIter {
            manager: self,
            index: 0,
            len: self.connections.as_ptr().len(),
        }
    }

    pub(crate) fn get_connection_by_peer_address(&'d self, peer_address: Address) -> Option<Connection<'d, P>> {
        for (index, storage) in self.connections.borrow_mut().iter_mut().enumerate() {
            if storage.state == ConnectionState::Connected && storage.peer_identity.match_address(&peer_address) {
                storage.inc_ref();
                return Some(Connection::new(index as u8, self));
            }
        }
        None
    }

    pub(crate) fn with_connected_handle<F: FnOnce(&mut ConnectionStorage<P::Packet>) -> Result<R, Error>, R>(
        &self,
        h: ConnHandle,
        f: F,
    ) -> Result<R, Error> {
        self.connection_by_handle_mut(h)
            .map(|mut c| f(&mut *c))
            .unwrap_or(Err(Error::Disconnected))
    }

    pub(crate) fn received(&self, h: ConnHandle) -> Result<(), Error> {
        #[cfg(feature = "controller-host-flow-control")]
        let rx_flow = self.state.borrow().rx_flow;
        let res = self.with_connected_handle(h, |storage| {
            #[cfg(feature = "connection-metrics")]
            storage.metrics.received(1);
            #[cfg(feature = "controller-host-flow-control")]
            if rx_flow {
                storage.rx_owed = storage.rx_owed.saturating_add(1);
            }
            Ok(())
        });
        #[cfg(feature = "controller-host-flow-control")]
        if rx_flow {
            let mut state = self.state.borrow_mut();
            // A packet for a link that is closing is dropped by the caller, but the
            // controller delivered it and waits for its credit all the same.
            if res.is_err() {
                state.orphan(h, 1);
            }
            state.rx_credit_waker.wake();
        }
        res
    }

    /// Turn on the accounting for controller-to-host flow control.
    #[cfg(feature = "controller-host-flow-control")]
    pub(crate) fn set_rx_flow(&self, on: bool) {
        self.state.borrow_mut().rx_flow = on;
    }

    /// Credits to hand back to the controller with Host Number Of Completed
    /// Packets, as `(connection, count)`.
    ///
    /// Every inbound packet still alive in the pool keeps one delivered ACL
    /// packet un-acknowledged; everything above that is returned. The
    /// controller therefore never has more credit than the pool has room for,
    /// and holds further data (the link layer stalls the peer, nothing is
    /// lost) while the application is slow to consume.
    #[cfg(feature = "controller-host-flow-control")]
    pub(crate) fn poll_rx_credits(&self, cx: &mut Context<'_>) -> Poll<(ConnHandle, u16)> {
        let Some(alive) = P::rx_alive() else {
            return Poll::Pending;
        };
        let mut state = self.state.borrow_mut();
        let state = &mut *state;
        let mut connections = self.connections.borrow_mut();
        let connected = || ConnectionState::Connected;
        // Credits of dead links go back at once: nothing will consume their packets.
        let ready = if let Some(orphan) = state.rx_orphan.pop() {
            Some(orphan)
        } else if let Some(s) = connections
            .iter_mut()
            .find(|s| s.rx_owed > 0 && !matches!(s.state, ConnectionState::Connected | ConnectionState::Connecting))
        {
            Some((s.handle, core::mem::take(&mut s.rx_owed)))
        } else {
            let owed: usize = connections
                .iter()
                .filter(|s| s.state == connected())
                .map(|s| s.rx_owed as usize)
                .sum();
            connections
                .iter_mut()
                .find(|s| owed > alive && s.state == connected() && s.rx_owed > 0)
                .map(|s| {
                    let n = (s.rx_owed as usize).min(owed - alive) as u16;
                    s.rx_owed -= n;
                    (s.handle, n)
                })
        };
        if let Some(ready) = ready {
            while let Some((h, n)) = state.rx_failed.pop() {
                State::owe(&mut state.rx_orphan, h, n);
            }
            return Poll::Ready(ready);
        }
        state.rx_credit_waker.register(cx.waker());
        P::register_rx_waker(cx.waker());
        Poll::Pending
    }

    /// The controller refused Host Number Of Completed Packets for these
    /// credits. They are still owed: every credit the controller does not get
    /// back is one inbound packet less it will ever deliver.
    #[cfg(feature = "controller-host-flow-control")]
    pub(crate) fn rx_credits_failed(&self, h: ConnHandle, n: u16) {
        State::owe(&mut self.state.borrow_mut().rx_failed, h, n);
    }

    pub(crate) fn is_handle_connected(&self, h: ConnHandle) -> bool {
        self.with_connected_handle(h, |_storage| Ok(())).is_ok()
    }

    pub(crate) fn is_l2cap_listening(&self, h: ConnHandle) -> bool {
        self.with_connected_handle(h, |storage| Ok(storage.l2cap_listening))
            .unwrap_or(false)
    }

    pub(crate) fn reassembly<F: FnOnce(&mut PacketReassembly<P::Packet>) -> Result<R, Error>, R>(
        &self,
        h: ConnHandle,
        f: F,
    ) -> Result<R, Error> {
        self.with_connected_handle(h, |storage| f(&mut storage.reassembly))
    }

    pub(crate) fn disconnected(&self, h: ConnHandle, reason: Status) -> Result<(), Error> {
        // Every slot with this handle: once the controller reports the handle
        // gone, no link has it. Stopping at the first let a stale slot (one
        // whose own event was missed) take the event and leave the live link's
        // slot connected for ever.
        let mut found = false;
        for storage in self.connections.borrow_mut().iter_mut() {
            if h == storage.handle && storage.state != ConnectionState::Disconnected {
                storage.disconnect(reason);
                self.wake_tx();
                #[cfg(feature = "controller-host-flow-control")]
                self.state.borrow_mut().rx_credit_waker.wake();
                #[cfg(feature = "security")]
                self.security_manager.disconnect(storage);
                found = true;
            }
        }
        if found {
            return Ok(());
        }
        warn!("[link][disconnect] connection handle {:?} not found", h);
        Err(Error::NotFound)
    }

    /// Disconnection Complete came with a failure status: the disconnect did
    /// not happen and the link still exists in the controller (Core spec Vol 4
    /// Part E 7.7.5). Treating it as a disconnect freed the slot while the
    /// controller kept the link, a zombie holding one of its connections.
    ///
    /// A disconnect this host asked for is asked for again, at most
    /// [`DISCONNECT_RETRY_MAX`] times; a link this host did not ask to close
    /// stays as it is. Returns `false` when the retries are used up (or no
    /// slot has the handle): the caller then closes the slot, as before, since
    /// nothing else can end a link the controller will not disconnect.
    pub(crate) fn disconnect_failed(&self, h: ConnHandle) -> bool {
        let mut kept = false;
        for storage in self.connections.borrow_mut().iter_mut() {
            if storage.handle != h {
                continue;
            }
            match storage.state {
                ConnectionState::Disconnected => {}
                ConnectionState::Disconnecting(reason) => {
                    if storage.disconnect_retries >= DISCONNECT_RETRY_MAX {
                        return false;
                    }
                    storage.disconnect_retries += 1;
                    storage.state = ConnectionState::DisconnectRequest(reason);
                    self.state.borrow_mut().disconnect_waker.wake();
                    kept = true;
                }
                _ => kept = true,
            }
        }
        kept
    }

    /// The controller no longer knows link `h` (a forced disconnect): end its
    /// pairing as a Disconnection Complete would, or the state machine stays
    /// busy for a peer that is gone and refuses everyone else until it times out.
    pub(crate) fn pairing_link_gone(&self, h: ConnHandle) {
        #[cfg(feature = "security")]
        for storage in self.connections.borrow().iter() {
            if storage.handle == h && storage.state != ConnectionState::Disconnected {
                self.security_manager.disconnect(storage);
            }
        }
    }

    pub(crate) fn connect(
        &self,
        handle: ConnHandle,
        peer_addr: Address,
        role: LeConnRole,
        params: ConnParams,
    ) -> Result<(), Error> {
        self.connect_with_rpas(
            handle,
            peer_addr,
            role,
            params,
            #[cfg(feature = "security")]
            ResolvablePrivateAddrs::none(),
        )
    }

    pub(crate) fn connect_with_rpas(
        &self,
        handle: ConnHandle,
        peer_addr: Address,
        role: LeConnRole,
        params: ConnParams,
        #[cfg(feature = "security")] resolvable_addrs: ResolvablePrivateAddrs,
    ) -> Result<(), Error> {
        let mut state = self.state.borrow_mut();
        let default_credits = state.default_link_credits;
        let default_att_mtu = self.default_att_mtu();

        for (idx, storage) in self.connections.borrow_mut().iter_mut().enumerate() {
            if ConnectionState::Disconnected == storage.state && storage.refcount == 0 {
                storage.events.clear();
                storage.reassembly.clear();
                storage.tx.clear();
                storage.mtu_reply = None;
                storage.mtu_pending = None;
                #[cfg(feature = "gatt")]
                {
                    storage.gatt.clear();
                    storage.gatt_client.clear();
                }
                storage.state = ConnectionState::Connecting;
                storage.link_credits = default_credits;
                #[cfg(feature = "controller-host-flow-control")]
                {
                    state.orphan(storage.handle, core::mem::take(&mut storage.rx_owed));
                }
                storage.acl_send_locked = false;
                storage.att_mtu = None;
                storage.handle = handle;
                #[cfg(feature = "security")]
                let identity = self
                    .security_manager
                    .get_peer_bond_information(&peer_addr.into())
                    .map(|bond| bond.identity)
                    .unwrap_or(peer_addr.into());
                #[cfg(not(feature = "security"))]
                let identity = Identity::from(peer_addr);
                storage.peer_identity = identity;
                #[cfg(feature = "per-connection-address")]
                {
                    storage.adv_handle = None;
                    storage.local_address = None;
                }
                storage.role = role;
                storage.params = params;
                #[cfg(feature = "subrating")]
                {
                    storage.subrating_params = None;
                }
                #[cfg(feature = "security")]
                {
                    storage.bond_rejected = false;
                    storage.smp_timeout = false;
                    // FW-BLE-BONDPERSIST: a new connection is bondable by default,
                    // set at ESTABLISHMENT (Connecting) — before the app calls
                    // accept() and before the SMP can process an early
                    // PairingRequest (centrals send it while the link is still
                    // Connecting; see FW-BLE-PAIRDISPATCH). Without this the SMP
                    // reads the default `bondable=false`, answers the PairingResponse
                    // NoBonding → `want_bonding()`=false → the link encrypts but no
                    // bond is persisted. The app's post-accept `set_bondable(true)`
                    // was too late (it raced the early PairingRequest). Bonding is
                    // still peer-gated (both sides must advertise Bonding), so a
                    // NoBonding central never bonds regardless.
                    storage.bondable = true;
                }
                #[cfg(feature = "security")]
                {
                    storage.resolvable_addrs = resolvable_addrs;
                }

                match role {
                    LeConnRole::Central => {
                        state.central_waker.wake();
                    }
                    LeConnRole::Peripheral => {
                        state.peripheral_waker.wake();
                    }
                }
                return Ok(());
            }
        }
        warn!("[link][connect] no available slot found for handle {:?}", handle);
        Err(Error::NotFound)
    }

    pub(crate) fn poll_accept(
        &'d self,
        role: LeConnRole,
        peers: &[Address],
        cx: Option<&mut Context<'_>>,
    ) -> Poll<Connection<'d, P>> {
        let mut state = self.state.borrow_mut();
        if let Some(cx) = cx {
            match role {
                LeConnRole::Central => {
                    state.central_waker.register(cx.waker());
                }
                LeConnRole::Peripheral => {
                    state.peripheral_waker.register(cx.waker());
                }
            }
        }
        core::mem::drop(state);
        for (idx, storage) in self.connections.borrow_mut().iter_mut().enumerate() {
            if let ConnectionState::Connecting = storage.state {
                let handle = storage.handle;
                let r = storage.role;
                #[cfg(feature = "per-connection-address")]
                if r == LeConnRole::Peripheral && storage.adv_handle.is_none() {
                    let sets = self.adv_handles.borrow();
                    if sets.iter().any(|s| matches!(s, Advertising(_, Some(_)))) {
                        continue;
                    }
                }
                if r == role {
                    if !peers.is_empty() {
                        for peer in peers.iter() {
                            if storage.peer_identity.match_address(peer) {
                                storage.state = ConnectionState::Connected;
                                debug!("[link][poll_accept] connection accepted: state: {:?}", storage);
                                assert_eq!(storage.refcount, 0);
                                storage.inc_ref();
                                return Poll::Ready(Connection::new(idx as u8, self));
                            }
                        }
                    } else {
                        storage.state = ConnectionState::Connected;
                        assert_eq!(storage.refcount, 0);
                        debug!("[link][poll_accept] connection accepted: state: {:?}", storage);

                        assert_eq!(storage.refcount, 0);
                        storage.inc_ref();
                        return Poll::Ready(Connection::new(idx as u8, self));
                    }
                }
            }
        }
        Poll::Pending
    }

    /// Flight-recorder snapshot of every live link (see [`crate::diag`]).
    pub(crate) fn diag_links(&self, kind: u8) {
        for storage in self.connections.borrow().iter() {
            if storage.state != ConnectionState::Disconnected {
                let q = storage.tx.len().min(255) as u32;
                #[cfg(feature = "controller-host-flow-control")]
                let rx = (storage.rx_owed as u32).min(255) << 16 | (P::rx_alive().unwrap_or(255) as u32).min(255) << 24;
                #[cfg(not(feature = "controller-host-flow-control"))]
                let rx = 0;
                crate::diag::emit(kind, storage.handle.raw(), (storage.link_credits as u32).min(255) | q << 8 | rx);
            }
        }
    }

    pub(crate) fn log_status(&self, verbose: bool) {
        for (idx, storage) in self.connections.borrow().iter().enumerate() {
            if verbose || storage.state != ConnectionState::Disconnected {
                debug!("[link][idx = {}] state = {:?}", idx, storage);
            }
        }
    }

    pub(crate) fn inc_ref(&self, index: u8) {
        self.connection_mut(index).inc_ref();
    }

    pub(crate) fn dec_ref(&self, index: u8) {
        self.connection_mut(index)
            .dec_ref(&mut self.state.borrow_mut().disconnect_waker);
    }

    pub(crate) async fn accept(&'d self, role: LeConnRole, peers: &[Address]) -> Connection<'d, P> {
        poll_fn(|cx| self.poll_accept(role, peers, Some(cx))).await
    }

    pub(crate) fn set_link_credits(&self, credits: usize) {
        let mut state = self.state.borrow_mut();
        state.default_link_credits = credits;
        core::mem::drop(state);
        for storage in self.connections.borrow_mut().iter_mut() {
            storage.link_credits = credits;
        }
    }

    /// Give every link an equal share of the controller's LE ACL buffers and
    /// return it. HCI's Total_Num_LE_ACL_Data_Packets is ONE pool for all
    /// connections (the ESP controller's is shared); with the whole count per
    /// link, N links could put N times the pool in flight. A share per link
    /// (not one global pool) also keeps a link that stops completing packets
    /// from holding the other links' credits.
    // ponytail: the share is fixed even with one link up (nRF SDC buffers are
    // really per link, so a lone T-Echo link runs at half its buffers); a
    // global pool with a per-link cap if single-link throughput ever matters.
    // With fewer buffers than slots each link still gets 1 (can over-commit).
    pub(crate) fn share_link_credits(&self, total: usize) -> usize {
        let share = (total / self.connections.borrow().len().max(1)).max(1);
        self.set_link_credits(share);
        share
    }

    pub(crate) fn set_acl_len(&self, len: usize) {
        self.state.borrow_mut().acl_len = len;
    }

    pub(crate) const fn default_att_mtu(&self) -> u16 {
        (P::MTU - 4) as u16
    }

    pub(crate) fn confirm_sent(&self, handle: ConnHandle, packets: usize) -> Result<(), Error> {
        for storage in self.connections.borrow_mut().iter_mut() {
            match storage.state {
                ConnectionState::Connecting | ConnectionState::Connected if handle == storage.handle => {
                    storage.link_credits += packets;
                    storage.link_credit_waker.wake();
                    self.state.borrow_mut().tx_waker.wake();
                    return Ok(());
                }
                _ => {}
            }
        }
        crate::diag::emit(crate::diag::ev::NOCP_UNKNOWN, handle.raw(), packets as u32);
        Err(Error::NotFound)
    }

    pub(crate) fn poll_acquire_acl_send_lock(
        &self,
        handle: ConnHandle,
        cx: Option<&mut Context<'_>>,
    ) -> Poll<Result<AclSendLock<'_, P>, Error>> {
        if let Some(mut storage) = self.connection_by_handle_mut(handle) {
            if !storage.acl_send_locked {
                storage.acl_send_locked = true;
                Poll::Ready(Ok(AclSendLock::new(handle, self)))
            } else {
                if let Some(cx) = cx {
                    storage.acl_send_lock_waker.register(cx.waker());
                }
                #[cfg(feature = "connection-metrics")]
                storage.metrics.blocked_send();

                Poll::Pending
            }
        } else {
            warn!("[link][poll_acquire_acl_send_lock] connection {:?} not found", handle);
            Poll::Ready(Err(Error::NotFound))
        }
    }

    pub(crate) fn get_att_mtu(&self, index: u8) -> u16 {
        self.connection(index).att_mtu()
    }

    pub(crate) fn is_att_mtu_exchanged(&self, index: u8) -> bool {
        self.connection(index).att_mtu.is_some()
    }

    /// Queue `pdu` on its connection's own TX queue, waiting for room.
    ///
    /// Each connection has its own queue so that a link the controller stopped
    /// completing packets for (out of range, a slow central) holds back only
    /// its own senders: with one shared queue its first PDU without a credit
    /// stalled the TX loop, and every other central's responses,
    /// notifications and pairing with it, until the supervision timeout.
    pub(crate) async fn send(&self, index: u8, pdu: Pdu<P::Packet>) {
        let mut item = Some(pdu);
        let mut waited = false;
        poll_fn(|cx| {
            let mut connections = self.connections.borrow_mut();
            let storage = &mut connections[index as usize];
            let handle = storage.handle;
            match Self::queue_tx(storage, item.take().unwrap()) {
                Ok(()) => {
                    drop(connections);
                    self.state.borrow_mut().tx_waker.wake();
                    if waited {
                        crate::diag::emit(crate::diag::ev::OUTBOUND_RESUMED, handle.raw(), 0);
                    }
                    Poll::Ready(())
                }
                Err(i) => {
                    if !waited {
                        waited = true;
                        crate::diag::emit(crate::diag::ev::OUTBOUND_FULL, handle.raw(), storage.tx.len() as u32);
                    }
                    item = Some(i);
                    self.outbound_waiters.borrow_mut().register(cx.waker());
                    Poll::Pending
                }
            }
        })
        .await
    }

    /// Append to a connection's TX queue; `Err` gives the PDU back when it is
    /// full. A link that is going away takes the PDU and drops it, as the TX
    /// loop did when it found the link gone.
    fn queue_tx(storage: &mut ConnectionStorage<P::Packet>, pdu: Pdu<P::Packet>) -> Result<(), Pdu<P::Packet>> {
        if !matches!(storage.state, ConnectionState::Connecting | ConnectionState::Connected) {
            return Ok(());
        }
        storage.tx.push_back(pdu)
    }

    pub(crate) fn try_send(&self, index: u8, pdu: Pdu<P::Packet>) -> Result<(), Error> {
        Self::queue_tx(&mut self.connection_mut(index), pdu).map_err(|_| Error::OutOfMemory)?;
        self.state.borrow_mut().tx_waker.wake();
        Ok(())
    }

    pub(crate) fn try_outbound(&self, handle: ConnHandle, pdu: Pdu<P::Packet>) -> Result<(), Error> {
        // No live link with this handle: nothing to send it on.
        if let Some(mut storage) = self.connection_by_handle_mut(handle) {
            Self::queue_tx(&mut storage, pdu).map_err(|_| Error::OutOfMemory)?;
        }
        self.state.borrow_mut().tx_waker.wake();
        Ok(())
    }

    /// Queue an SMP PDU on its dedicated lane (see [`Self::smp_outbound`]).
    #[cfg(feature = "security")]
    pub(crate) fn try_outbound_smp(&self, handle: ConnHandle, pdu: Pdu<P::Packet>) -> Result<(), Error> {
        self.smp_outbound
            .try_send((handle, pdu))
            .map_err(|_| Error::OutOfMemory)?;
        self.state.borrow_mut().tx_waker.wake();
        Ok(())
    }

    /// Next PDU to transmit — SMP first, so pairing never waits behind data.
    pub(crate) async fn outbound(&self) -> (ConnHandle, Pdu<P::Packet>) {
        poll_fn(|cx| self.poll_outbound(cx)).await
    }

    /// Only a PDU whose link can take it now: one that has a controller credit
    /// for every ACL packet the PDU is sent as, and is not mid-PDU for another
    /// sender. Links are served round robin and each keeps its own order; a
    /// link without the credits is skipped, not waited for. (With one credit
    /// checked for a PDU of several packets, the TX loop took the PDU and then
    /// waited on that link for the rest, which is the stall the per-link
    /// queues are there to prevent.)
    fn poll_outbound(&self, cx: &mut Context<'_>) -> Poll<(ConnHandle, Pdu<P::Packet>)> {
        let mut state = self.state.borrow_mut();
        let mut connections = self.connections.borrow_mut();
        let (total, acl_len) = (state.default_link_credits, state.acl_len);
        // Never more than a link can have at all (0 before the controller is
        // read): a PDU of more packets than that is sent as credits come back.
        let need = |len: usize| if acl_len == 0 { 1 } else { len.div_ceil(acl_len).max(1) }.min(total);
        let live =
            |s: &ConnectionStorage<P::Packet>| matches!(s.state, ConnectionState::Connecting | ConnectionState::Connected);
        let ready = |s: &ConnectionStorage<P::Packet>, len: usize| s.link_credits >= need(len) && !s.acl_send_locked;

        #[cfg(feature = "security")]
        {
            let mut held = self.smp_held.borrow_mut();
            if held.is_none() {
                *held = self.smp_outbound.try_receive().ok();
            }
            if let Some((h, pdu)) = held.as_ref() {
                // A link that is gone gets its PDU too: the TX loop drops it.
                if connections
                    .iter()
                    .find(|s| s.handle == *h && live(s))
                    .map_or(true, |s| ready(s, pdu.len()))
                {
                    if let Some(smp) = held.take() {
                        return Poll::Ready(smp);
                    }
                }
            }
        }

        let n = connections.len();
        let mut dropped = false;
        for i in 0..n {
            let index = (state.tx_next + i) % n;
            let storage = &mut connections[index];
            if storage.tx.is_empty() {
                continue;
            }
            if !live(storage) {
                storage.tx.clear();
                dropped = true;
            } else if storage.tx.front().is_some_and(|pdu| ready(storage, pdu.len())) {
                if let Some(pdu) = storage.tx.pop_front() {
                    state.tx_next = (index + 1) % n;
                    self.outbound_waiters.borrow_mut().wake();
                    return Poll::Ready((storage.handle, pdu));
                }
            }
        }
        if dropped {
            self.outbound_waiters.borrow_mut().wake();
        }
        state.tx_waker.register(cx.waker());
        Poll::Pending
    }

    pub(crate) fn get_att_mtu_handle(&self, conn: ConnHandle) -> u16 {
        for storage in self.connections.borrow_mut().iter_mut() {
            match storage.state {
                ConnectionState::Connected if storage.handle == conn => {
                    return storage.att_mtu();
                }
                _ => {}
            }
        }
        self.default_att_mtu()
    }

    pub(crate) fn exchange_att_mtu(&self, conn: ConnHandle, mtu: u16) -> u16 {
        debug!("exchange_att_mtu: {}, current default: {}", mtu, self.default_att_mtu());
        let default_att_mtu = self.default_att_mtu();
        // Both states are live link-layer connections; the transition
        // to `Connected` is just the application polling `accept()` and
        // is unrelated to ATT activity. `handle_acl` already accepts
        // both via `connection_by_handle_mut`.
        for storage in self.connections.borrow_mut().iter_mut() {
            match storage.state {
                ConnectionState::Connecting | ConnectionState::Connected if storage.handle == conn => {
                    // The ATT_MTU is never below the default of 23, even if the peer sends less.
                    storage.att_mtu = NonZeroU16::new(default_att_mtu.min(mtu).max(23));
                    return storage.att_mtu();
                }
                _ => {}
            }
        }
        mtu
    }

    pub(crate) async fn reply_att_mtu(&self, index: u8, mtu: u16) -> Result<(), Error> {
        if !matches!(
            self.state(index),
            ConnectionState::Connected | ConnectionState::Connecting
        ) {
            return Err(Error::Disconnected);
        }
        let handle = self.handle(index);
        // The response's buffer first: with no buffer there is no response,
        // and the MTU must then stay what the peer still believes it is.
        let stashed = self.connection_mut(index).mtu_reply.take();
        let mut packet = stashed.or_else(P::allocate).ok_or(Error::OutOfMemory)?;
        let mtu = self.exchange_att_mtu(handle, mtu);
        self.diag_links(crate::diag::ev::LINK_AT_MTU_REPLY);

        let rsp = att::Att::Server(AttServer::Response(att::AttRsp::ExchangeMtu { mtu }));
        let l2cap = L2capHeader {
            channel: L2CAP_CID_ATT,
            length: 3,
        };

        let mut w = WriteCursor::new(packet.as_mut());
        w.write_hci(&l2cap)?;
        w.write(rsp)?;
        let len = w.len();

        debug!("[link] agreed att MTU of {} for connection {:?}", mtu, handle);
        self.send(index, Pdu::new(packet, len)).await;
        crate::diag::emit(crate::diag::ev::MTU_REPLY_QUEUED, handle.raw(), mtu as u32);
        Ok(())
    }

    pub(crate) async fn reply_att_mtu_handle(&self, handle: ConnHandle, mtu: u16) -> Result<(), Error> {
        let index = {
            let conns = self.connections.borrow();
            conns
                .iter()
                .position(|storage| {
                    matches!(storage.state, ConnectionState::Connected | ConnectionState::Connecting)
                        && storage.handle == handle
                })
                .map(|idx| idx as u8)
        };
        match index {
            Some(idx) => self.reply_att_mtu(idx, mtu).await,
            None => Err(Error::NotFound),
        }
    }

    pub(crate) fn pass_key_confirm(&self, index: u8, confirm: bool) -> Result<(), Error> {
        #[cfg(feature = "security")]
        {
            let connection = self.connection(index);
            if connection.state == ConnectionState::Connected {
                self.security_manager
                    .handle_pass_key_confirm(confirm, self, &connection)
            } else {
                Err(Error::Disconnected)
            }
        }
        #[cfg(not(feature = "security"))]
        Err(Error::NotSupported)
    }

    pub(crate) fn pass_key_input(&self, index: u8, pass_key: u32) -> Result<(), Error> {
        #[cfg(feature = "security")]
        {
            let connection = self.connection(index);
            if connection.state == ConnectionState::Connected {
                self.security_manager.handle_pass_key_input(pass_key, self, &connection)
            } else {
                Err(Error::Disconnected)
            }
        }
        #[cfg(not(feature = "security"))]
        Err(Error::NotSupported)
    }

    pub(crate) fn request_security(&self, index: u8, user_initiated: bool) -> Result<(), Error> {
        #[cfg(feature = "security")]
        {
            let current_level = self.get_security_level(index)?;
            if current_level != SecurityLevel::NoEncryption {
                return Ok(());
            }
            self.security_manager
                .initiate(self, &self.connection(index), user_initiated)
        }
        #[cfg(not(feature = "security"))]
        Err(Error::NotSupported)
    }

    #[cfg(feature = "security")]
    pub(crate) fn is_bonded_peer(&self, index: u8) -> bool {
        let storage = self.connection(index);
        self.security_manager
            .get_peer_bond_information(&storage.peer_identity)
            .is_some_and(|b| b.is_bonded)
    }

    /// Request encryption with a bonded peer without waiting; returns the address to wait on, or `None` if already encrypted.
    #[cfg(feature = "security")]
    pub(crate) fn start_encryption(&self, index: u8) -> Result<Option<Address>, Error> {
        let address = {
            let storage = self.connection(index);
            if storage.state != ConnectionState::Connected {
                return Err(Error::Disconnected);
            } else if storage.security_level != SecurityLevel::NoEncryption {
                return Ok(None);
            }
            storage
                .resolvable_addrs
                .peer
                .map(|a| Address::new(AddrKind::RANDOM, a))
                .unwrap_or(storage.peer_identity.addr)
        };

        if !self.security_manager.is_pairing_in_progress(address) {
            self.request_security(index, false)?;
        }
        Ok(Some(address))
    }

    #[cfg(feature = "security")]
    pub(crate) async fn try_enable_encryption(&self, index: u8) -> Result<(), Error> {
        let Some(address) = self.start_encryption(index)? else {
            return Ok(());
        };
        match self.security_manager.wait_finished(address).await {
            Ok(()) => Ok(()),
            Err(Error::Busy) => {
                // Another connection is now pairing. Check if pairing succeeded first.
                if self.get_security_level(index)? != SecurityLevel::NoEncryption {
                    Ok(())
                } else {
                    Err(Error::Busy)
                }
            }
            Err(e) => Err(e),
        }
    }

    pub(crate) fn get_security_level(&self, index: u8) -> Result<SecurityLevel, Error> {
        let storage = self.connection(index);
        match storage.state {
            ConnectionState::Connected => {
                #[cfg(feature = "security")]
                {
                    Ok(storage.security_level)
                }
                #[cfg(not(feature = "security"))]
                Ok(SecurityLevel::NoEncryption)
            }
            _ => Err(Error::Disconnected),
        }
    }

    #[cfg(feature = "legacy-pairing")]
    pub(crate) fn get_encryption_key_len(&self, index: u8) -> Result<u8, Error> {
        let storage = self.connection(index);
        match storage.state {
            ConnectionState::Connected => Ok(storage.encryption_key_len),
            _ => Err(Error::Disconnected),
        }
    }

    pub(crate) fn get_bondable(&self, index: u8) -> Result<bool, Error> {
        let storage = self.connection(index);
        match storage.state {
            ConnectionState::Connected => {
                #[cfg(feature = "security")]
                {
                    Ok(storage.bondable)
                }
                #[cfg(not(feature = "security"))]
                Ok(false)
            }
            _ => Err(Error::Disconnected),
        }
    }

    pub(crate) fn set_bondable(&self, index: u8, bondable: bool) -> Result<(), Error> {
        #[cfg(feature = "security")]
        {
            let mut storage = self.connection_mut(index);
            match storage.state {
                ConnectionState::Connected => {
                    storage.bondable = bondable;
                    Ok(())
                }
                _ => Err(Error::Disconnected),
            }
        }
        #[cfg(not(feature = "security"))]
        Err(Error::NotSupported)
    }

    #[cfg(feature = "security")]
    pub(crate) fn set_oob_available(&self, index: u8, available: bool) -> Result<(), Error> {
        let mut storage = self.connection_mut(index);
        match storage.state {
            ConnectionState::Connected => {
                storage.oob_available = available;
                Ok(())
            }
            _ => Err(Error::Disconnected),
        }
    }

    #[cfg(feature = "security")]
    pub(crate) fn provide_oob_data(
        &self,
        index: u8,
        local_oob: crate::security_manager::OobData,
        peer_oob: crate::security_manager::OobData,
    ) -> Result<(), Error> {
        let storage = self.connection(index);
        if storage.state == ConnectionState::Connected {
            self.security_manager
                .handle_oob_data_received(local_oob, peer_oob, self, &storage)
        } else {
            Err(Error::Disconnected)
        }
    }

    pub(crate) fn handle_security_channel(
        &self,
        handle: ConnHandle,
        pdu: Pdu<P::Packet>,
        event_handler: &dyn EventHandler,
    ) -> Result<(), Error> {
        #[cfg(feature = "security")]
        {
            for storage in self.connections.borrow().iter() {
                match storage.state {
                    // Also handle SMP while the connection is still `Connecting`.
                    // A central can send its Pairing Request as soon as the link is
                    // up, before the peripheral has `accept()`ed the connection; if
                    // we only match `Connected` here that packet is silently dropped
                    // and pairing never starts.
                    ConnectionState::Connected | ConnectionState::Connecting if storage.handle == handle => {
                        if storage.smp_timeout {
                            warn!("Ignoring security channel packet after SMP timeout");
                            return Ok(());
                        } else if let Err(error) = self.security_manager.handle_l2cap_command(pdu, self, storage) {
                            // FW-BLE-SMP-NONFATAL: a failed SMP command is a
                            // per-PAIRING outcome, not a host-fatal condition. By
                            // this point `handle_security_error` has already
                            // answered the link with SMP PairingFailed and fired
                            // the failure event — propagating the error further
                            // KILLED THE WHOLE RUNNER ("BLE runner err —
                            // restarting; err=BleHost(InvalidState)"), tearing
                            // down every live connection because one peer sent a
                            // late/duplicate SMP PDU after a pairing completed.
                            // HW-measured on the nRF techo under connect churn:
                            // pairing completes (security_level=Encrypted), a
                            // trailing SMP PDU hits the now-idle SM →
                            // InvalidState → runner restart → unsolicited drop of
                            // ALL centrals + the kernel-side "unexpected SMP
                            // command 0x05" spam as every retry loops the same
                            // path. Mirrors the Connect/advertise-cancel arms:
                            // log, keep the host alive.
                            match error {
                                Error::InvalidState | Error::Security(_) => {
                                    warn!(
                                        "SMP command failed ({:?}) — pairing-level failure, host continues",
                                        error
                                    );
                                    // FW-BLE-SMP-NONFATAL (2): don't keep this
                                    // link's poisoned SM (see reset_pairing_sm docs).
                                    self.security_manager.reset_pairing_sm(storage);
                                }
                                _ => {
                                    error!("Failed to handle security manager packet, {:?}", error);
                                    return Err(error);
                                }
                            }
                        }
                        break;
                    }
                    _ => (),
                }
            }
        }
        Ok(())
    }

    pub(crate) fn handle_security_hci_event(&self, event: bt_hci::event::EventPacket) -> Result<(), Error> {
        #[cfg(feature = "security")]
        {
            // FW-BLE-SMP-NONFATAL: same discipline as the SMP L2CAP dispatch
            // above. An encryption-change / key-refresh event landing on an SM
            // in the "wrong" state (a churned link's leftovers) is a
            // per-connection outcome — the SM has already evented the failure —
            // and propagating it here restarted the whole runner (HW-measured:
            // the guard on the L2CAP path alone still died via THIS path with
            // "BLE runner err — restarting; err=BleHost(InvalidState)").
            if let Err(error) = self.security_manager.handle_hci_event(event, self) {
                match error {
                    // Disconnected/NotFound: the event is for a link that is
                    // already gone here (it raced a disconnect).
                    Error::InvalidState | Error::Security(_) | Error::Disconnected | Error::NotFound => {
                        warn!(
                            "security HCI event failed ({:?}) — connection-level failure, host continues",
                            error
                        );
                        // The security manager already dropped that link's SM.
                    }
                    _ => return Err(error),
                }
            }
        }
        Ok(())
    }

    pub(crate) fn handle_security_hci_le_event(&self, event: bt_hci::event::le::LeEventPacket) -> Result<(), Error> {
        #[cfg(feature = "security")]
        {
            // FW-BLE-SMP-NONFATAL: see handle_security_hci_event — the LTK
            // request path can error the same way on a churned link.
            if let Err(error) = self.security_manager.handle_hci_le_event(event, self) {
                match error {
                    Error::InvalidState | Error::Security(_) | Error::Disconnected | Error::NotFound => {
                        warn!(
                            "security HCI LE event failed ({:?}) — connection-level failure, host continues",
                            error
                        );
                    }
                    _ => return Err(error),
                }
            }
        }
        Ok(())
    }

    #[cfg(feature = "security")]
    pub(crate) async fn handle_security_event<'h, C>(
        &self,
        host: &crate::host::BleHost<'h, C, P>,
        _event: crate::security_manager::SecurityEventData,
    ) -> Result<(), crate::BleHostError<C::Error>>
    where
        C: crate::ControllerCmdSync<bt_hci::cmd::le::LeLongTermKeyRequestReply>
            + crate::ControllerCmdSync<bt_hci::cmd::le::LeLongTermKeyRequestNegativeReply>
            + crate::ControllerCmdAsync<bt_hci::cmd::le::LeEnableEncryption>,
    {
        #[cfg(feature = "central")]
        use bt_hci::cmd::le::LeEnableEncryption;
        use bt_hci::cmd::le::{LeLongTermKeyRequestNegativeReply, LeLongTermKeyRequestReply};

        match _event {
            crate::security_manager::SecurityEventData::SendLongTermKey(handle, ediv, rand) => {
                let identity = self.connection_by_handle(handle).map(|x| x.peer_identity);
                if let Some(identity) = identity {
                    // Match EDIV/Rand against stored bonds to find the correct LTK.
                    // During active legacy pairing (STK phase), the STK is stored with EDIV=0, Rand=0.
                    let bond = self.security_manager.get_peer_bond_information(&identity);
                    #[cfg(not(feature = "legacy-pairing"))]
                    let ltk = bond.map(|b| b.ltk);
                    #[cfg(feature = "legacy-pairing")]
                    let ltk = bond.and_then(|b| {
                        if b.ediv == ediv && b.rand == rand {
                            Some(b.ltk)
                        } else {
                            None
                        }
                    });
                    if let Some(ltk) = ltk {
                        let _ = host
                            .command(LeLongTermKeyRequestReply::new(handle, ltk.to_le_bytes()))
                            .await?;
                    } else {
                        warn!("[host] Long term key request, no long term key");
                        host.command(LeLongTermKeyRequestNegativeReply::new(handle)).await?;
                    }
                } else {
                    warn!("[host] Long term key request, unknown peer");
                    host.command(LeLongTermKeyRequestNegativeReply::new(handle)).await?;
                }
            }
            crate::security_manager::SecurityEventData::EnableEncryption(handle, bond_info) => {
                let role = self.connection_by_handle(handle).map(|x| x.role);
                if let Some(role) = role {
                    #[cfg(feature = "central")]
                    if LeConnRole::Central == role {
                        #[cfg(feature = "legacy-pairing")]
                        let (ediv, rand) = (bond_info.ediv, bond_info.rand);
                        #[cfg(not(feature = "legacy-pairing"))]
                        let (ediv, rand) = (0, [0; 8]);
                        host.async_command(LeEnableEncryption::new(handle, rand, ediv, bond_info.ltk.to_le_bytes()))
                            .await?;
                    }
                } else {
                    warn!("[host] Enable encryption failed, unknown peer")
                }
            }
            crate::security_manager::SecurityEventData::Timeout => {
                warn!("[host] Pairing timeout");
                if let Some(peer_address) = self.security_manager.peer_address() {
                    for (index, storage) in self.connections.borrow_mut().iter_mut().enumerate() {
                        if storage.state == ConnectionState::Connected
                            && storage.peer_identity.match_address(&peer_address)
                        {
                            storage.smp_timeout = true;
                            break;
                        }
                    }
                }
                self.security_manager.cancel_timeout();
            }
            crate::security_manager::SecurityEventData::TimerChange => (),
            #[cfg(feature = "security")]
            crate::security_manager::SecurityEventData::BondAdded(handle, identity) => {
                host.resolving_list_state()
                    .borrow_mut()
                    .push(crate::host::ResolvingListUpdate::Add(identity));
                // Update the connection's stored peer identity to reflect the identity
                // address distributed during key exchange, which may differ from the
                // address seen at connection time (e.g. a temporary RPA).
                if let Some(mut connection) = self.connection_by_handle_mut(handle) {
                    connection.peer_identity = identity;
                }
            }
        }
        Ok(())
    }

    #[cfg(feature = "security")]
    pub(crate) fn poll_security_events(
        &self,
    ) -> impl Future<Output = Result<SecurityEventData, TimeoutError>> + use<'_, P> {
        self.security_manager.poll_events()
    }

    #[cfg(feature = "connection-metrics")]
    pub(crate) fn metrics<F: FnOnce(&Metrics) -> R, R>(&self, index: u8, f: F) -> R {
        f(&self.connection(index).metrics)
    }

    #[cfg(feature = "att-queued-writes")]
    pub(crate) fn prepare_write(
        &self,
        index: u8,
        handle: u16,
        offset: u16,
        value: &[u8],
    ) -> Result<(), crate::att::AttErrorCode> {
        self.connection_mut(index).prepare_write.queue(handle, offset, value)
    }

    #[cfg(feature = "att-queued-writes")]
    pub(crate) fn with_prepare_write<F, R>(&self, index: u8, f: F) -> R
    where
        F: FnOnce(&PrepareWriteState) -> R,
    {
        f(&self.connection(index).prepare_write)
    }

    #[cfg(feature = "att-queued-writes")]
    pub(crate) fn clear_prepare_write(&self, index: u8) {
        self.connection_mut(index).prepare_write.clear();
    }

    pub(crate) fn has_link_credits(&self, handle: ConnHandle, n: usize) -> bool {
        self.connection_by_handle(handle)
            .map(|conn| conn.link_credits >= n)
            .unwrap_or(false)
    }

    pub(crate) fn unlock_acl_send(&self, handle: ConnHandle) {
        if let Some(mut storage) = self.connection_by_handle_mut(handle) {
            if core::mem::replace(&mut storage.acl_send_locked, false) {
                storage.acl_send_lock_waker.wake();
            }
        }
        self.state.borrow_mut().tx_waker.wake();
    }

    pub(crate) fn return_link_credits(&self, handle: ConnHandle, packets: usize) {
        if let Some(mut storage) = self.connection_by_handle_mut(handle) {
            storage.link_credits += packets;
            storage.link_credit_waker.wake();
        }
        self.state.borrow_mut().tx_waker.wake();
    }
}

/// Iterator over currently connected connections.
pub struct ConnectedIter<'d, P: PacketPool> {
    manager: &'d ConnectionManager<'d, P>,
    index: usize,
    len: usize,
}

impl<'d, P: PacketPool> Iterator for ConnectedIter<'d, P> {
    type Item = Connection<'d, P>;

    fn next(&mut self) -> Option<Self::Item> {
        while self.index < self.len {
            let idx = self.index;
            self.index += 1;
            if self.manager.is_connected(idx as u8) {
                self.manager.inc_ref(idx as u8);
                return Some(Connection::new(idx as u8, self.manager));
            }
        }
        None
    }
}

pub struct DisconnectRequest<'a, P> {
    index: usize,
    handle: ConnHandle,
    reason: DisconnectReason,
    connections: &'a RefCell<[ConnectionStorage<P>]>,
}

impl<P> DisconnectRequest<'_, P> {
    pub fn handle(&self) -> ConnHandle {
        self.handle
    }

    pub fn reason(&self) -> DisconnectReason {
        self.reason
    }

    pub fn confirm(self, force: bool) {
        let mut connections = self.connections.borrow_mut();
        let storage = &mut connections[self.index];
        // Only transition if still in DisconnectRequest. The HCI
        // disconnect_complete handler (`disconnected()`) may race ahead and
        // set state = Disconnected; in that case we must NOT overwrite it
        // back to Disconnecting, or the slot becomes unreusable
        // (`state == Disconnected && refcount == 0` is the reuse check).
        if !matches!(storage.state, ConnectionState::DisconnectRequest(_)) {
            return;
        }
        if force {
            storage.disconnect(Status::UNSPECIFIED);
        } else {
            storage.state = ConnectionState::Disconnecting(self.reason);
        }
    }
}
pub struct ConnectionStorage<P> {
    pub state: ConnectionState,
    pub handle: ConnHandle,
    pub role: LeConnRole,
    pub peer_identity: Identity,
    /// The advertising set that made this connection, from LE Advertising Set Terminated.
    #[cfg(feature = "per-connection-address")]
    pub adv_handle: Option<AdvHandle>,
    /// That advertising set's own random address: our address on this connection.
    #[cfg(feature = "per-connection-address")]
    pub local_address: Option<BdAddr>,
    pub params: ConnParams,
    #[cfg(feature = "subrating")]
    pub subrating_params: Option<SubratingParams>,
    pub att_mtu: Option<NonZeroU16>,
    pub link_credits: usize,
    pub link_credit_waker: WakerRegistration,
    pub acl_send_locked: bool,
    pub acl_send_lock_waker: WakerRegistration,
    pub refcount: u8,
    #[cfg(feature = "connection-metrics")]
    pub metrics: Metrics,
    #[cfg(feature = "security")]
    pub security_level: SecurityLevel,
    #[cfg(feature = "security")]
    pub bondable: bool,
    #[cfg(feature = "security")]
    pub oob_available: bool,
    #[cfg(feature = "security")]
    pub bond_rejected: bool,
    #[cfg(feature = "security")]
    pub smp_timeout: bool,
    #[cfg(feature = "security")]
    pub resolvable_addrs: ResolvablePrivateAddrs,
    #[cfg(feature = "legacy-pairing")]
    pub encryption_key_len: u8,
    pub l2cap_listening: bool,
    /// ACL packets received on this link and not yet acknowledged to the
    /// controller (controller-to-host flow control).
    #[cfg(feature = "controller-host-flow-control")]
    pub rx_owed: u16,
    pub events: EventChannel,
    pub reassembly: PacketReassembly<P>,
    /// The buffer of the peer's ATT MTU request, kept for the response.
    pub(crate) mtu_reply: Option<P>,
    /// An ATT MTU request that found the event queue full.
    pub(crate) mtu_pending: Option<u16>,
    /// PDUs waiting for the controller, oldest first (see `ConnectionManager::send`).
    pub(crate) tx: heapless::Deque<Pdu<P>, { config::L2CAP_TX_QUEUE_SIZE }>,
    /// Disconnects of this link the controller reported as failed (see
    /// `ConnectionManager::disconnect_failed`).
    pub(crate) disconnect_retries: u8,
    #[cfg(feature = "gatt")]
    pub gatt: GattChannel<P>,
    #[cfg(feature = "gatt")]
    pub(crate) gatt_client: GattChannel<P>,
    #[cfg(feature = "gatt")]
    pub(crate) gatt_client_waker: WakerRegistration,
    #[cfg(feature = "gatt")]
    pub(crate) indication_in_flight: bool,
    #[cfg(feature = "gatt")]
    pub(crate) indication_slot_waker: WakerRegistration,
    #[cfg(feature = "gatt")]
    pub(crate) indication_cfm_received: bool,
    #[cfg(feature = "gatt")]
    pub(crate) indication_cfm_waker: WakerRegistration,
    #[cfg(feature = "att-queued-writes")]
    pub(crate) prepare_write: PrepareWriteState,
}

/// Connection metrics
#[cfg(feature = "connection-metrics")]
#[derive(Debug)]
pub struct Metrics {
    /// Number of ACL packets sent for this connection.
    pub num_sent: usize,
    /// Number of ACL packets received on this connection.
    pub num_received: usize,
    /// Time of last sent packet.
    pub last_sent: embassy_time::Instant,
    /// Time of last received packet.
    pub last_received: embassy_time::Instant,
    /// Number of times a sender was blocked from sending.
    pub blocked_sends: usize,
}

#[cfg(feature = "connection-metrics")]
impl Metrics {
    pub(crate) const fn new() -> Self {
        Self {
            num_sent: 0,
            num_received: 0,
            last_sent: embassy_time::Instant::MIN,
            last_received: embassy_time::Instant::MIN,
            blocked_sends: 0,
        }
    }
    pub(crate) fn sent(&mut self, num: usize) {
        self.num_sent = self.num_sent.wrapping_add(num);
        self.last_sent = embassy_time::Instant::now();
    }

    pub(crate) fn received(&mut self, num: usize) {
        self.num_received = self.num_received.wrapping_add(num);
        self.last_received = embassy_time::Instant::now();
    }

    pub(crate) fn blocked_send(&mut self) {
        self.blocked_sends = self.blocked_sends.wrapping_add(1);
    }

    pub(crate) fn reset(&mut self) {
        *self = Self::new();
    }
}

#[cfg(feature = "connection-metrics")]
#[cfg(feature = "defmt")]
impl defmt::Format for Metrics {
    fn format(&self, f: defmt::Formatter<'_>) {
        defmt::write!(
            f,
            "sent = {}, since_sent = {} ms, recvd = {}, since_recvd = {} ms, blocked sends = {}",
            self.num_sent,
            self.last_sent.elapsed().as_millis(),
            self.num_received,
            self.last_received.elapsed().as_millis(),
            self.blocked_sends,
        );
    }
}

impl<P> ConnectionStorage<P> {
    pub(crate) const fn new() -> ConnectionStorage<P> {
        ConnectionStorage {
            state: ConnectionState::Disconnected,
            handle: ConnHandle(0),
            role: LeConnRole::Central,
            peer_identity: Identity {
                addr: Address {
                    kind: AddrKind::PUBLIC,
                    addr: BdAddr([0; 6]),
                },
                #[cfg(feature = "security")]
                irk: None,
            },
            #[cfg(feature = "per-connection-address")]
            adv_handle: None,
            #[cfg(feature = "per-connection-address")]
            local_address: None,
            params: ConnParams::new(),
            #[cfg(feature = "subrating")]
            subrating_params: None,
            att_mtu: None,
            link_credits: 0,
            link_credit_waker: WakerRegistration::new(),
            acl_send_locked: false,
            acl_send_lock_waker: WakerRegistration::new(),
            refcount: 0,
            #[cfg(feature = "connection-metrics")]
            metrics: Metrics::new(),
            #[cfg(feature = "security")]
            security_level: SecurityLevel::NoEncryption,
            #[cfg(feature = "security")]
            bond_rejected: false,
            #[cfg(feature = "security")]
            smp_timeout: false,
            #[cfg(feature = "security")]
            resolvable_addrs: ResolvablePrivateAddrs::none(),
            #[cfg(feature = "legacy-pairing")]
            encryption_key_len: 0,
            l2cap_listening: false,
            #[cfg(feature = "controller-host-flow-control")]
            rx_owed: 0,
            events: EventChannel::new(),
            #[cfg(feature = "gatt")]
            gatt: GattChannel::new(),
            #[cfg(feature = "gatt")]
            gatt_client: GattChannel::new(),
            #[cfg(feature = "gatt")]
            gatt_client_waker: WakerRegistration::new(),
            #[cfg(feature = "gatt")]
            indication_in_flight: false,
            #[cfg(feature = "gatt")]
            indication_slot_waker: WakerRegistration::new(),
            #[cfg(feature = "gatt")]
            indication_cfm_received: false,
            #[cfg(feature = "gatt")]
            indication_cfm_waker: WakerRegistration::new(),
            reassembly: PacketReassembly::new(),
            tx: heapless::Deque::new(),
            disconnect_retries: 0,
            mtu_reply: None,
            mtu_pending: None,
            #[cfg(feature = "security")]
            bondable: false,
            #[cfg(feature = "security")]
            oob_available: false,
            #[cfg(feature = "att-queued-writes")]
            prepare_write: PrepareWriteState::new(),
        }
    }

    pub(crate) fn disconnect(&mut self, reason: Status) {
        self.state = ConnectionState::Disconnected;
        // `rx_owed` is kept: `poll_rx_credits` hands a dead link's credits back.
        // The ESP32-S3 controller does not take them back by itself.
        self.reassembly.clear();
        self.tx.clear();
        self.disconnect_retries = 0;
        self.mtu_reply = None;
        self.mtu_pending = None;
        self.acl_send_locked = false;
        self.link_credit_waker.wake();
        self.acl_send_lock_waker.wake();
        // A bond made just before the link dropped is still a bond: the
        // application has to see it to store it, or it is gone at the next
        // reset while the peer keeps its half.
        #[cfg(feature = "security")]
        let mut bonded = None;
        #[cfg(feature = "security")]
        while let Ok(event) = self.events.try_receive() {
            if matches!(event, ConnectionEvent::PairingComplete { bond: Some(_), .. }) {
                bonded = Some(event);
            }
        }
        self.events.clear();
        #[cfg(feature = "security")]
        if let Some(event) = bonded.filter(|_| config::CONNECTION_EVENT_QUEUE_SIZE >= 2) {
            let _ = self.events.try_send(event);
        }
        let _ = self.events.try_send(ConnectionEvent::Disconnected { reason });
        #[cfg(feature = "gatt")]
        {
            self.gatt.clear();
            self.gatt_client.clear();
            self.gatt_client_waker.wake();
            self.indication_in_flight = false;
            self.indication_cfm_received = false;
            self.indication_slot_waker.wake();
            self.indication_cfm_waker.wake();
        }
        #[cfg(feature = "connection-metrics")]
        self.metrics.reset();
        #[cfg(feature = "security")]
        {
            self.security_level = SecurityLevel::NoEncryption;
            self.bondable = false;
        }
        #[cfg(feature = "att-queued-writes")]
        self.prepare_write.clear();
        self.l2cap_listening = false;
    }

    fn inc_ref(&mut self) {
        self.refcount = unwrap!(
            self.refcount.checked_add(1),
            "Too many references to the same connection"
        );
    }

    fn dec_ref(&mut self, waker: &mut WakerRegistration) {
        self.refcount = unwrap!(
            self.refcount.checked_sub(1),
            "bug: dropping a connection with refcount 0"
        );
        if self.refcount == 0 && self.state == ConnectionState::Connected {
            self.state = ConnectionState::DisconnectRequest(DisconnectReason::RemoteUserTerminatedConn);
            waker.wake();
        }
    }

    fn take_link_credits(&mut self, n: usize) -> bool {
        if let Some(credits) = self.link_credits.checked_sub(n) {
            self.link_credits = credits;
            true
        } else {
            false
        }
    }

    fn att_mtu(&self) -> u16 {
        // Default ATT MTU is 23
        self.att_mtu.map_or(23, |mtu| mtu.get())
    }
}

impl<P> core::fmt::Debug for ConnectionStorage<P> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let mut d = f.debug_struct("ConnectionStorage");
        let d = d
            .field("state", &self.state)
            .field("handle", &self.handle)
            .field("role", &self.role)
            .field("peer_identity", &self.peer_identity)
            .field("refcount", &self.refcount);
        #[cfg(feature = "connection-metrics")]
        let d = d.field("metrics", &self.metrics);
        d.finish()
    }
}

#[cfg(feature = "defmt")]
impl<P> defmt::Format for ConnectionStorage<P> {
    fn format(&self, f: defmt::Formatter<'_>) {
        defmt::write!(
            f,
            "state = {}, conn = {}, flow = {}",
            self.state,
            self.handle,
            self.link_credits,
        );

        defmt::write!(
            f,
            ", role = {}, peer = {}, ref = {}, sar = {}",
            self.role,
            self.peer_identity,
            self.refcount,
            self.reassembly,
        );

        #[cfg(feature = "connection-metrics")]
        defmt::write!(f, ", {}", self.metrics);
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum ConnectionState {
    Disconnected,
    DisconnectRequest(DisconnectReason),
    Disconnecting(DisconnectReason),
    Connecting,
    Connected,
}

pub struct AclSendLock<'a, P: PacketPool> {
    handle: ConnHandle,
    manager: &'a ConnectionManager<'a, P>,
}

impl<'a, P: PacketPool> AclSendLock<'a, P> {
    fn new(handle: ConnHandle, manager: &'a ConnectionManager<'a, P>) -> Self {
        Self { handle, manager }
    }

    pub(crate) fn has_link_credits(&self, n_acl: usize) -> bool {
        self.manager.has_link_credits(self.handle, n_acl)
    }

    pub(crate) fn poll_request_to_send(
        &self,
        packets: usize,
        cx: Option<&mut Context<'_>>,
    ) -> Poll<Result<PacketGrant<'a, P>, Error>> {
        let Some(mut storage) = self.manager.connection_by_handle_mut(self.handle) else {
            return Poll::Ready(Err(Error::Disconnected));
        };

        if !matches!(storage.state, ConnectionState::Connecting | ConnectionState::Connected) {
            Poll::Ready(Err(Error::Disconnected))
        } else if storage.take_link_credits(packets) {
            Poll::Ready(Ok(PacketGrant::new(self.handle, self.manager, packets)))
        } else {
            #[cfg(feature = "connection-metrics")]
            storage.metrics.blocked_send();

            if let Some(cx) = cx {
                storage.link_credit_waker.register(cx.waker());
            }

            Poll::Pending
        }
    }
}

impl<P: PacketPool> Drop for AclSendLock<'_, P> {
    fn drop(&mut self) {
        self.manager.unlock_acl_send(self.handle);
    }
}

pub struct PacketGrant<'a, P: PacketPool> {
    handle: ConnHandle,
    manager: &'a ConnectionManager<'a, P>,
    packets: usize,
}

impl<'a, P: PacketPool> PacketGrant<'a, P> {
    fn new(handle: ConnHandle, manager: &'a ConnectionManager<'a, P>, packets: usize) -> Self {
        Self {
            handle,
            manager,
            packets,
        }
    }

    pub(crate) fn confirm(&mut self, sent: usize) {
        self.packets = self.packets.saturating_sub(sent);
        #[cfg(feature = "connection-metrics")]
        {
            if let Some(mut storage) = self.manager.connection_by_handle_mut(self.handle) {
                storage.metrics.sent(sent);
            }
        }
    }
}

impl<P: PacketPool> Drop for PacketGrant<'_, P> {
    fn drop(&mut self) {
        if self.packets > 0 {
            self.manager.return_link_credits(self.handle, self.packets);
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    extern crate std;

    use std::boxed::Box;

    use bt_hci::param::{AddrKind, BdAddr};
    use embassy_futures::block_on;

    use crate::prelude::*;

    pub const ADDR_1: [u8; 6] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
    pub const ADDR_2: [u8; 6] = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];

    pub fn setup() -> &'static ConnectionManager<'static, DefaultPacketPool> {
        let storage: &RefCell<[_]> = Box::leak(Box::new(RefCell::new([const { ConnectionStorage::new() }; 3])));
        #[cfg(feature = "security")]
        let bond_storage: &RefCell<heapless::VecView<_>> = Box::leak(Box::new(RefCell::new(heapless::Vec::<
            crate::security_manager::BondInformation,
            10,
        >::new())));
        let mgr = ConnectionManager::new(
            storage,
            #[cfg(feature = "per-connection-address")]
            Box::leak(Box::new(RefCell::new([]))),
            #[cfg(feature = "security")]
            bond_storage,
        );
        Box::leak(Box::new(mgr))
    }

    #[cfg(feature = "att-queued-writes")]
    #[test]
    fn queued_write_offset_near_u16_max() {
        let mut state = PrepareWriteState::new();
        state.queue(1, u16::MAX, &[1]).unwrap();
        // The next offset would be 0x10000: it does not match, and it must not overflow.
        assert!(state.queue(1, u16::MAX, &[2]).is_err());
        assert!(state.queue(1, 0, &[2]).is_err());
    }

    #[cfg(feature = "controller-host-flow-control")]
    #[test]
    fn rx_credits_follow_live_inbound_packets() {
        use crate::Packet as _;
        let mgr = setup();
        let h = ConnHandle::new(9);
        unwrap!(mgr.connect(
            h,
            Address::new(AddrKind::RANDOM, BdAddr::new(ADDR_1)),
            LeConnRole::Peripheral,
            ConnParams::new(),
        ));
        let Poll::Ready(_conn) = mgr.poll_accept(LeConnRole::Peripheral, &[], None) else {
            panic!("expected connection to be accepted");
        };
        let mut cx = Context::from_waker(core::task::Waker::noop());

        // Flow control off: nothing is owed.
        unwrap!(mgr.received(h));
        assert!(mgr.poll_rx_credits(&mut cx).is_pending());

        mgr.set_rx_flow(true);
        // Three ACL packets arrive; one PDU (two fragments) is still queued.
        let mut held = DefaultPacketPool::allocate().unwrap();
        held.mark_rx();
        for _ in 0..3 {
            unwrap!(mgr.received(h));
        }
        assert_eq!(mgr.poll_rx_credits(&mut cx), Poll::Ready((h, 2)));
        assert!(mgr.poll_rx_credits(&mut cx).is_pending());
        // The application consumes it: the last credit goes back.
        drop(held);
        assert_eq!(mgr.poll_rx_credits(&mut cx), Poll::Ready((h, 1)));
        assert!(mgr.poll_rx_credits(&mut cx).is_pending());

        // A dead link's credits still go back: the controller keeps counting them.
        unwrap!(mgr.received(h));
        unwrap!(mgr.disconnected(h, Status::UNSPECIFIED));
        assert_eq!(mgr.poll_rx_credits(&mut cx), Poll::Ready((h, 1)));
        assert!(mgr.poll_rx_credits(&mut cx).is_pending());
        // So does the credit of a packet that arrives for a link already closed.
        assert!(mgr.received(h).is_err());
        assert_eq!(mgr.poll_rx_credits(&mut cx), Poll::Ready((h, 1)));
        assert!(mgr.poll_rx_credits(&mut cx).is_pending());

        // A return the controller refused stays owed, and goes again behind the next one.
        mgr.rx_credits_failed(h, 1);
        assert!(mgr.poll_rx_credits(&mut cx).is_pending());
        assert!(mgr.received(h).is_err());
        assert_eq!(mgr.poll_rx_credits(&mut cx), Poll::Ready((h, 1)));
        assert_eq!(mgr.poll_rx_credits(&mut cx), Poll::Ready((h, 1)));
        assert!(mgr.poll_rx_credits(&mut cx).is_pending());

        // Dead handles keep their own counts.
        let (a, b) = (ConnHandle::new(8), ConnHandle::new(9));
        let mut owed = RxOwed::new();
        State::owe(&mut owed, a, 1);
        State::owe(&mut owed, b, 2);
        State::owe(&mut owed, a, 1);
        assert_eq!(owed.as_slice(), &[(a, 2), (b, 2)]);
    }

    #[test]
    fn credit_starved_link_does_not_stall_other_links() {
        use embassy_futures::poll_once;

        let mgr = setup();
        mgr.set_link_credits(1);
        let (a, b) = (ConnHandle::new(1), ConnHandle::new(2));
        for (h, addr) in [(a, ADDR_1), (b, ADDR_2)] {
            unwrap!(mgr.connect(
                h,
                Address::new(AddrKind::RANDOM, BdAddr::new(addr)),
                LeConnRole::Peripheral,
                ConnParams::new(),
            ));
        }
        // Link A's only controller credit is in flight: no completed-packets event yet.
        {
            let Poll::Ready(Ok(lock)) = mgr.poll_acquire_acl_send_lock(a, None) else {
                panic!("expected the send lock");
            };
            let Poll::Ready(Ok(mut grant)) = lock.poll_request_to_send(1, None) else {
                panic!("expected a credit");
            };
            grant.confirm(1);
        }
        let pdu = |len: usize| Pdu::new(DefaultPacketPool::allocate().unwrap(), len);
        unwrap!(mgr.try_outbound(a, pdu(1)));
        unwrap!(mgr.try_outbound(b, pdu(2)));
        unwrap!(mgr.try_outbound(b, pdu(3)));

        // B is served, in its own order, although A's PDU was queued first.
        for len in [2usize, 3] {
            let Poll::Ready((h, p)) = poll_once(mgr.outbound()) else {
                panic!("link B stalled behind link A");
            };
            assert_eq!((h, p.len()), (b, len));
        }
        assert!(poll_once(mgr.outbound()).is_pending());

        // A's credit comes back: its PDU goes out.
        unwrap!(mgr.confirm_sent(a, 1));
        let Poll::Ready((h, p)) = poll_once(mgr.outbound()) else {
            panic!("link A not resumed");
        };
        assert_eq!((h, p.len()), (a, 1));

        // A PDU of two ACL packets waits for two credits, not one: taken with
        // one, the TX loop would wait on this link for the other.
        mgr.set_link_credits(2);
        mgr.set_acl_len(27);
        {
            let Poll::Ready(Ok(lock)) = mgr.poll_acquire_acl_send_lock(a, None) else {
                panic!("expected the send lock");
            };
            let Poll::Ready(Ok(mut grant)) = lock.poll_request_to_send(1, None) else {
                panic!("expected a credit");
            };
            grant.confirm(1);
        }
        unwrap!(mgr.try_outbound(a, pdu(28)));
        assert!(poll_once(mgr.outbound()).is_pending());
        unwrap!(mgr.confirm_sent(a, 1));
        let Poll::Ready((h, p)) = poll_once(mgr.outbound()) else {
            panic!("link A not resumed");
        };
        assert_eq!((h, p.len()), (a, 28));

        // A link that goes away takes its queue with it.
        unwrap!(mgr.try_outbound(b, pdu(4)));
        unwrap!(mgr.disconnected(b, Status::UNSPECIFIED));
        assert!(poll_once(mgr.outbound()).is_pending());
    }

    #[test]
    fn controller_acl_buffers_are_shared_across_links() {
        // setup() has 3 connection slots.
        let mgr = setup();
        assert_eq!(mgr.share_link_credits(12), 4);
        let a = ConnHandle::new(1);
        unwrap!(mgr.connect(
            a,
            Address::new(AddrKind::RANDOM, BdAddr::new(ADDR_1)),
            LeConnRole::Peripheral,
            ConnParams::new(),
        ));
        assert!(mgr.has_link_credits(a, 4));
        assert!(!mgr.has_link_credits(a, 5));
        // Fewer buffers than slots: every link still gets one.
        assert_eq!(mgr.share_link_credits(2), 1);
        assert!(mgr.has_link_credits(a, 1) && !mgr.has_link_credits(a, 2));
    }

    #[test]
    fn att_mtu_minimum() {
        let mgr = setup();
        unwrap!(mgr.connect(
            ConnHandle::new(7),
            Address::new(AddrKind::RANDOM, BdAddr::new(ADDR_1)),
            LeConnRole::Peripheral,
            ConnParams::new(),
        ));
        assert_eq!(mgr.exchange_att_mtu(ConnHandle::new(7), 0), 23);
        assert_eq!(mgr.exchange_att_mtu(ConnHandle::new(7), 1), 23);
        assert_eq!(mgr.exchange_att_mtu(ConnHandle::new(7), 22), 23);
        assert_eq!(mgr.exchange_att_mtu(ConnHandle::new(7), 23), 23);
        assert!(mgr.exchange_att_mtu(ConnHandle::new(7), 100) >= 23);
    }

    #[test]
    fn peripheral_connection_established() {
        let mgr = setup();
        assert!(mgr.poll_accept(LeConnRole::Peripheral, &[], None).is_pending());

        unwrap!(mgr.connect(
            ConnHandle::new(0),
            Address::new(AddrKind::RANDOM, BdAddr::new(ADDR_1)),
            LeConnRole::Peripheral,
            ConnParams::new(),
        ));

        let Poll::Ready(handle) = mgr.poll_accept(LeConnRole::Peripheral, &[], None) else {
            panic!("expected connection to be accepted");
        };
        assert_eq!(handle.role(), LeConnRole::Peripheral);
        assert_eq!(
            handle.peer_address(),
            Address::new(AddrKind::RANDOM, BdAddr::new(ADDR_1))
        );

        handle.disconnect();
    }

    #[test]
    fn central_connection_established() {
        let mgr = setup();

        assert!(mgr.poll_accept(LeConnRole::Central, &[], None).is_pending());

        unwrap!(mgr.connect(
            ConnHandle::new(0),
            Address::new(AddrKind::RANDOM, BdAddr::new(ADDR_2)),
            LeConnRole::Central,
            ConnParams::new(),
        ));

        let Poll::Ready(handle) = mgr.poll_accept(LeConnRole::Central, &[], None) else {
            panic!("expected connection to be accepted");
        };
        assert_eq!(handle.role(), LeConnRole::Central);
        assert_eq!(
            handle.peer_address(),
            Address::new(AddrKind::RANDOM, BdAddr::new(ADDR_2))
        );
    }

    #[test]
    fn controller_disconnects_before_host() {
        let mgr = setup();

        unwrap!(mgr.connect(
            ConnHandle::new(3),
            Address::new(AddrKind::RANDOM, BdAddr::new(ADDR_1)),
            LeConnRole::Central,
            ConnParams::new(),
        ));

        unwrap!(mgr.connect(
            ConnHandle::new(2),
            Address::new(AddrKind::RANDOM, BdAddr::new(ADDR_2)),
            LeConnRole::Peripheral,
            ConnParams::new(),
        ));

        let Poll::Ready(central) = mgr.poll_accept(LeConnRole::Central, &[], None) else {
            panic!("expected connection to be accepted");
        };

        let Poll::Ready(peripheral) = mgr.poll_accept(LeConnRole::Peripheral, &[], None) else {
            panic!("expected connection to be accepted");
        };

        assert_eq!(ConnHandle::new(3), central.handle());
        assert_eq!(ConnHandle::new(2), peripheral.handle());

        // Disconnect request from us
        peripheral.disconnect();

        // Polling should return the disconnecting handle
        let Poll::Ready(req) = mgr.poll_disconnecting(None) else {
            panic!("expected connection to be accepted");
        };

        // If nothing happens, polling should behave the same way
        let Poll::Ready(req) = mgr.poll_disconnecting(None) else {
            panic!("expected connection to be accepted");
        };

        // Disconnection event from host arrives before we confirm
        unwrap!(mgr.disconnected(ConnHandle::new(2), Status::UNSPECIFIED));

        // This should be a noop
        req.confirm(false);

        // Polling should not return anything
        assert!(mgr.poll_disconnecting(None).is_pending());
    }

    #[test]
    fn controller_disconnects_after_host() {
        let mgr = setup();

        unwrap!(mgr.connect(
            ConnHandle::new(3),
            Address::new(AddrKind::RANDOM, BdAddr::new(ADDR_1)),
            LeConnRole::Central,
            ConnParams::new(),
        ));

        unwrap!(mgr.connect(
            ConnHandle::new(2),
            Address::new(AddrKind::RANDOM, BdAddr::new(ADDR_2)),
            LeConnRole::Peripheral,
            ConnParams::new(),
        ));

        let Poll::Ready(central) = mgr.poll_accept(LeConnRole::Central, &[], None) else {
            panic!("expected connection to be accepted");
        };

        let Poll::Ready(peripheral) = mgr.poll_accept(LeConnRole::Peripheral, &[], None) else {
            panic!("expected connection to be accepted");
        };

        assert_eq!(ConnHandle::new(3), central.handle());
        assert_eq!(ConnHandle::new(2), peripheral.handle());

        // Disconnect request from us
        peripheral.disconnect();

        // Polling should return the disconnecting handle
        let Poll::Ready(req) = mgr.poll_disconnecting(None) else {
            panic!("expected connection to be accepted");
        };

        // This should remove it from the list
        req.confirm(false);

        // Polling should not return anything
        assert!(mgr.poll_disconnecting(None).is_pending());

        // Disconnection event from host arrives before we confirm
        unwrap!(mgr.disconnected(ConnHandle::new(2), Status::UNSPECIFIED));

        // Check that we get an event
        use crate::connection::ConnectionEvent;
        assert!(matches!(
            block_on(peripheral.next()),
            ConnectionEvent::Disconnected {
                reason: Status::UNSPECIFIED
            }
        ));

        // Polling should not return anything
        assert!(mgr.poll_disconnecting(None).is_pending());
    }

    #[test]
    fn referenced_handle_not_reused() {
        let mgr = setup();

        assert!(mgr.poll_accept(LeConnRole::Peripheral, &[], None).is_pending());

        let handle = ConnHandle::new(42);
        unwrap!(mgr.connect(
            handle,
            Address::new(AddrKind::RANDOM, BdAddr::new(ADDR_1)),
            LeConnRole::Peripheral,
            ConnParams::new()
        ));

        let Poll::Ready(conn) = mgr.poll_accept(LeConnRole::Peripheral, &[], None) else {
            panic!("expected connection to be accepted");
        };
        assert_eq!(conn.role(), LeConnRole::Peripheral);
        assert_eq!(conn.peer_address(), Address::new(AddrKind::RANDOM, BdAddr::new(ADDR_1)));

        unwrap!(mgr.disconnected(handle, Status::UNSPECIFIED));

        // New incoming connection reusing handle
        let handle = ConnHandle::new(42);
        unwrap!(mgr.connect(
            handle,
            Address::new(AddrKind::RANDOM, BdAddr::new(ADDR_2)),
            LeConnRole::Peripheral,
            ConnParams::new()
        ));

        let Poll::Ready(conn2) = mgr.poll_accept(LeConnRole::Peripheral, &[], None) else {
            panic!("expected connection to be accepted");
        };

        // Ensure existing connection doesnt panic things
        assert_eq!(conn.handle(), ConnHandle::new(42));
        assert_eq!(conn.role(), LeConnRole::Peripheral);
        assert_eq!(conn.peer_address(), Address::new(AddrKind::RANDOM, BdAddr::new(ADDR_1)));
        assert!(!conn.is_connected());

        assert_eq!(conn2.handle(), ConnHandle::new(42));
        assert_eq!(conn2.role(), LeConnRole::Peripheral);
        assert_eq!(
            conn2.peer_address(),
            Address::new(AddrKind::RANDOM, BdAddr::new(ADDR_2))
        );
        assert!(conn2.is_connected());
    }

    #[test]
    fn disconnect_correct_handle() {
        let mgr = setup();

        assert!(mgr.poll_accept(LeConnRole::Peripheral, &[], None).is_pending());

        let handle = ConnHandle::new(42);
        unwrap!(mgr.connect(
            handle,
            Address::new(AddrKind::RANDOM, BdAddr::new(ADDR_1)),
            LeConnRole::Peripheral,
            ConnParams::new()
        ));

        let Poll::Ready(conn) = mgr.poll_accept(LeConnRole::Peripheral, &[], None) else {
            panic!("expected connection to be accepted");
        };
        assert_eq!(conn.role(), LeConnRole::Peripheral);
        assert_eq!(conn.peer_address(), Address::new(AddrKind::RANDOM, BdAddr::new(ADDR_1)));

        unwrap!(mgr.disconnected(handle, Status::UNSPECIFIED));

        // New incoming connection reusing handle
        let handle = ConnHandle::new(42);
        unwrap!(mgr.connect(
            handle,
            Address::new(AddrKind::RANDOM, BdAddr::new(ADDR_2)),
            LeConnRole::Peripheral,
            ConnParams::new()
        ));

        let Poll::Ready(conn2) = mgr.poll_accept(LeConnRole::Peripheral, &[], None) else {
            panic!("expected connection to be accepted");
        };

        assert_eq!(conn2.handle(), ConnHandle::new(42));
        assert_eq!(conn2.role(), LeConnRole::Peripheral);
        assert_eq!(
            conn2.peer_address(),
            Address::new(AddrKind::RANDOM, BdAddr::new(ADDR_2))
        );
        assert!(conn2.is_connected());

        unwrap!(mgr.disconnected(handle, Status::UNSPECIFIED));

        assert!(!conn2.is_connected());
    }

    #[test]
    fn disconnecting_iterator_invalid() {
        let mgr = setup();

        assert!(mgr.poll_accept(LeConnRole::Peripheral, &[], None).is_pending());

        unwrap!(mgr.connect(
            ConnHandle::new(3),
            Address::new(AddrKind::RANDOM, BdAddr::new(ADDR_1)),
            LeConnRole::Peripheral,
            ConnParams::new()
        ));

        let Poll::Ready(handle) = mgr.poll_accept(LeConnRole::Peripheral, &[], None) else {
            panic!("expected connection to be accepted");
        };
        assert_eq!(handle.role(), LeConnRole::Peripheral);
        assert_eq!(
            handle.peer_address(),
            Address::new(AddrKind::RANDOM, BdAddr::new(ADDR_1))
        );

        assert!(mgr.poll_disconnecting(None).is_pending());

        // Disconnect request from us
        drop(handle);

        // Polling should return the disconnecting handle
        let Poll::Ready(req) = mgr.poll_disconnecting(None) else {
            panic!("expected connection to be accepted");
        };

        //        unwrap!(mgr.disconnected(ConnHandle::new(3)));

        req.confirm(false);

        assert!(mgr.poll_disconnecting(None).is_pending());
    }

    #[test]
    fn controller_disconnect_force() {
        let mgr = setup();

        unwrap!(mgr.connect(
            ConnHandle::new(2),
            Address::new(AddrKind::RANDOM, BdAddr::new(ADDR_2)),
            LeConnRole::Peripheral,
            ConnParams::new(),
        ));

        let Poll::Ready(peripheral) = mgr.poll_accept(LeConnRole::Peripheral, &[], None) else {
            panic!("expected connection to be accepted");
        };

        // Disconnect request from us
        peripheral.disconnect();

        let Poll::Ready(req) = mgr.poll_disconnecting(None) else {
            panic!("expected connection to be accepted");
        };

        // Controller returned an error (e.g. UNKNOWN_CONN_IDENTIFIER) -> force disconnect
        req.confirm(true);

        // Polling should not return anything
        assert!(mgr.poll_disconnecting(None).is_pending());

        // Slot must now be immediately disconnected
        assert!(!mgr.is_handle_connected(ConnHandle::new(2)));

        // And peripheral.next() must receive Disconnected
        use crate::connection::ConnectionEvent;
        assert!(matches!(
            block_on(peripheral.next()),
            ConnectionEvent::Disconnected { .. }
        ));
    }

    #[test]
    fn failed_link_updates_reach_the_connection() {
        use embassy_time::Duration;

        use crate::connection::ConnectionEvent;

        let mgr = setup();
        unwrap!(mgr.connect(
            ConnHandle::new(4),
            Address::new(AddrKind::RANDOM, BdAddr::new(ADDR_1)),
            LeConnRole::Peripheral,
            ConnParams {
                conn_interval: Duration::from_millis(30),
                peripheral_latency: 0,
                supervision_timeout: Duration::from_secs(5),
            },
        ));
        let Poll::Ready(handle) = mgr.poll_accept(LeConnRole::Peripheral, &[], None) else {
            panic!("expected connection to be accepted");
        };

        unwrap!(mgr.post_handle_event(
            ConnHandle::new(4),
            ConnectionEvent::PhyUpdateFailed {
                status: Status::DIFFERENT_TRANSACTION_COLLISION
            }
        ));
        assert!(matches!(
            block_on(handle.next()),
            ConnectionEvent::PhyUpdateFailed {
                status: Status::DIFFERENT_TRANSACTION_COLLISION
            }
        ));

        unwrap!(mgr.post_handle_event(
            ConnHandle::new(4),
            ConnectionEvent::ConnectionParamsUpdateFailed {
                status: Status::UNACCEPTABLE_CONN_PARAMETERS
            }
        ));
        assert!(matches!(
            block_on(handle.next()),
            ConnectionEvent::ConnectionParamsUpdateFailed {
                status: Status::UNACCEPTABLE_CONN_PARAMETERS
            }
        ));
        // A failed update leaves the parameters as they were
        let params = handle.params();
        assert_eq!(params.conn_interval, Duration::from_millis(30));
        assert_eq!(params.supervision_timeout, Duration::from_secs(5));
    }

    #[test]
    fn nonexisting_handle_is_disconnected() {
        let mgr = setup();

        assert!(!mgr.is_handle_connected(ConnHandle::new(5)));

        unwrap!(mgr.connect(
            ConnHandle::new(3),
            Address::new(AddrKind::RANDOM, BdAddr::new(ADDR_1)),
            LeConnRole::Peripheral,
            ConnParams::new()
        ));

        assert!(mgr.is_handle_connected(ConnHandle::new(3)));

        let Poll::Ready(handle) = mgr.poll_accept(LeConnRole::Peripheral, &[], None) else {
            panic!("expected connection to be accepted");
        };

        assert!(mgr.is_handle_connected(ConnHandle::new(3)));

        handle.disconnect();

        assert!(!mgr.is_handle_connected(ConnHandle::new(3)));
    }

    #[test]
    fn disconnect_closes_every_slot_with_the_handle_and_unaccepted_links_can_be_closed() {
        let mgr = setup();
        let h = ConnHandle::new(4);
        for addr in [ADDR_1, ADDR_2] {
            unwrap!(mgr.connect(
                h,
                Address::new(AddrKind::RANDOM, BdAddr::new(addr)),
                LeConnRole::Peripheral,
                ConnParams::new(),
            ));
        }
        // Not accepted yet (`Connecting`): a disconnect request still takes.
        mgr.request_handle_disconnect(h, DisconnectReason::RemoteUserTerminatedConn);
        assert!(mgr.poll_disconnecting(None).is_ready());

        unwrap!(mgr.disconnected(h, Status::UNSPECIFIED));
        assert!(mgr
            .connections
            .borrow()
            .iter()
            .all(|s| s.state == ConnectionState::Disconnected));
    }

    #[test]
    fn failed_disconnect_is_retried_a_bounded_number_of_times() {
        let mgr = setup();
        let h = ConnHandle::new(4);
        unwrap!(mgr.connect(
            h,
            Address::new(AddrKind::RANDOM, BdAddr::new(ADDR_1)),
            LeConnRole::Peripheral,
            ConnParams::new(),
        ));
        // Not asked for by this host: the link stays up.
        assert!(mgr.disconnect_failed(h));
        assert!(mgr.is_handle_connected(h));
        assert!(mgr.poll_disconnecting(None).is_pending());
        // No slot has the handle: nothing to keep.
        assert!(!mgr.disconnect_failed(ConnHandle::new(9)));

        mgr.request_handle_disconnect(h, DisconnectReason::RemoteUserTerminatedConn);
        for _ in 0..DISCONNECT_RETRY_MAX {
            let Poll::Ready(request) = mgr.poll_disconnecting(None) else {
                panic!("expected a disconnect request");
            };
            request.confirm(false);
            assert!(mgr.poll_disconnecting(None).is_pending());
            // The controller reports the disconnect failed: it is asked again.
            assert!(mgr.disconnect_failed(h));
        }
        let Poll::Ready(request) = mgr.poll_disconnecting(None) else {
            panic!("expected the last retry");
        };
        request.confirm(false);
        // Out of retries: the caller closes the slot.
        assert!(!mgr.disconnect_failed(h));
        unwrap!(mgr.disconnected(h, Status::UNSPECIFIED));
        // A new link in the slot starts with a fresh count.
        assert!(mgr.connections.borrow().iter().all(|s| s.disconnect_retries == 0));
    }

    #[cfg(feature = "security")]
    #[test]
    fn bond_made_just_before_a_disconnect_is_still_delivered() {
        use crate::prelude::SecurityLevel;
        use crate::{BondInformation, LongTermKey};

        let mgr = setup();
        let h = ConnHandle::new(3);
        unwrap!(mgr.connect(
            h,
            Address::new(AddrKind::RANDOM, BdAddr::new(ADDR_1)),
            LeConnRole::Peripheral,
            ConnParams::new()
        ));
        let Poll::Ready(conn) = mgr.poll_accept(LeConnRole::Peripheral, &[], None) else {
            panic!("expected connection to be accepted");
        };
        let bond = BondInformation::new(conn.peer_identity(), LongTermKey::new(3), SecurityLevel::Encrypted, true);
        unwrap!(mgr.post_handle_event(
            h,
            ConnectionEvent::PairingComplete {
                security_level: SecurityLevel::Encrypted,
                bond: Some(bond),
            }
        ));
        unwrap!(mgr.disconnected(h, Status::UNSPECIFIED));

        assert!(matches!(
            block_on(conn.next()),
            ConnectionEvent::PairingComplete { bond: Some(_), .. }
        ));
        assert!(matches!(block_on(conn.next()), ConnectionEvent::Disconnected { .. }));
    }

    #[test]
    fn att_mtu_request_survives_a_full_event_queue() {
        let mgr = setup();
        let conn = ConnHandle::new(3);
        unwrap!(mgr.connect(
            conn,
            Address::new(AddrKind::RANDOM, BdAddr::new(ADDR_1)),
            LeConnRole::Peripheral,
            ConnParams::new()
        ));
        let Poll::Ready(handle) = mgr.poll_accept(LeConnRole::Peripheral, &[], None) else {
            panic!("expected connection to be accepted");
        };
        let mut queued = 0;
        while mgr
            .post_handle_event(conn, ConnectionEvent::PhyUpdateFailed { status: Status::UNSPECIFIED })
            .is_ok()
        {
            queued += 1;
        }

        unwrap!(mgr.post_att_mtu_request(conn, 100, DefaultPacketPool::allocate().unwrap()));
        let ConnectionEvent::RequestAttMtu(req) = block_on(handle.next()) else {
            panic!("the MTU request was lost");
        };
        // The MTU changes only with the response.
        assert_eq!(handle.att_mtu(), 23);
        block_on(handle.accept_att_mtu(req)).unwrap();
        assert_eq!(handle.att_mtu(), 100.min(mgr.default_att_mtu()));
        let (_, pdu) = block_on(mgr.outbound());
        assert_eq!(pdu.as_ref()[4], att::ATT_EXCHANGE_MTU_RSP);
        // Nothing else was displaced.
        for _ in 0..queued {
            assert!(matches!(block_on(handle.next()), ConnectionEvent::PhyUpdateFailed { .. }));
        }
    }

    #[test]
    fn att_mtu_request_accept() {
        let mgr = setup();

        unwrap!(mgr.connect(
            ConnHandle::new(3),
            Address::new(AddrKind::RANDOM, BdAddr::new(ADDR_1)),
            LeConnRole::Peripheral,
            ConnParams::new()
        ));

        let Poll::Ready(handle) = mgr.poll_accept(LeConnRole::Peripheral, &[], None) else {
            panic!("expected connection to be accepted");
        };

        // Post AttMtuRequest event
        let req = AttMtuRequest::new(ConnHandle::new(3), 256);
        unwrap!(mgr.post_handle_event(ConnHandle::new(3), ConnectionEvent::RequestAttMtu(req)));

        // Receive event on connection
        let event = block_on(handle.next());
        let ConnectionEvent::RequestAttMtu(req) = event else {
            panic!("expected RequestAttMtu event");
        };
        assert_eq!(req.mtu(), 256);

        // Accept request
        block_on(handle.accept_att_mtu(req)).unwrap();

        // Check agreed MTU
        assert_eq!(handle.att_mtu(), 256.min(mgr.default_att_mtu()));

        // Outbound packet should contain L2CAP ATT MTU response
        let (conn_handle, pdu) = block_on(mgr.outbound());
        assert_eq!(conn_handle, ConnHandle::new(3));
        assert_eq!(pdu.as_ref()[0..4], [3, 0, 4, 0]); // len=3, cid=4 (ATT)
        assert_eq!(pdu.as_ref()[4], att::ATT_EXCHANGE_MTU_RSP);
    }
}
