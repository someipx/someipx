use super::types::DirectGrantKey;
use crate::call::SeenWindow;
use std::collections::{BTreeMap, BTreeSet};

/// Admission result when a direct Request arrives at the provider I/O reader.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectProviderAdmit {
    Admit {
        key: DirectGrantKey,
    },
    /// Duplicate, already cancelled, or already expired before execution -> silent drop.
    DropSilent,
    /// Reject with SOME/IP error code (for RR; FF drops silently).
    Reject {
        return_code: u8,
    },
}

/// Pre-execution final admission result right before invoking user handler.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectProviderFinalAdmit {
    Execute,
    DropSilent,
    Reject { return_code: u8 },
}

/// Pure-data state of one provider-side direct grant slot.
#[derive(Clone, Debug)]
pub struct DirectProviderSlotCore {
    pub key: DirectGrantKey,
    pub methods: BTreeSet<u16>,
    pub open: bool,
    pub caller_detached: bool,
    pub authority_revoked: bool,
    pub cancelled: SeenWindow,
    pub seen_requests: SeenWindow,
}

impl DirectProviderSlotCore {
    pub fn new(key: DirectGrantKey, methods: BTreeSet<u16>, open: bool) -> Self {
        Self {
            key,
            methods,
            open,
            caller_detached: false,
            authority_revoked: false,
            cancelled: SeenWindow::default(),
            seen_requests: SeenWindow::default(),
        }
    }

    /// Soft peer detach (caller closed token/socket): closes RR (`open = false`),
    /// preserves already-transmitted FF draining unless hard-revoked.
    pub fn close_peer_detached(&mut self) {
        self.open = false;
        if !self.authority_revoked {
            self.caller_detached = true;
        }
    }

    /// Hard authority revocation: ALWAYS overrides prior soft peer-detach drain!
    pub fn close_authority_revoked(&mut self) {
        self.open = false;
        self.caller_detached = false;
        self.authority_revoked = true;
    }

    #[inline]
    pub fn is_admitted(&self, ff: bool) -> bool {
        if self.authority_revoked {
            return false;
        }
        self.open || (ff && self.caller_detached)
    }
}

/// Pure-data state machine for one SDK `DirectConnection`'s provider side.
#[derive(Default, Debug)]
pub struct DirectProviderCore {
    closed: bool,
    slots: BTreeMap<u64, DirectProviderSlotCore>,
}

impl DirectProviderCore {
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub fn is_closed(&self) -> bool {
        self.closed
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    pub fn install_slot(&mut self, generation: u64, key: DirectGrantKey, methods: BTreeSet<u16>) {
        self.slots
            .insert(generation, DirectProviderSlotCore::new(key, methods, true));
    }

    pub fn record_cancel(&mut self, generation: u64, op_id: u64) {
        if let Some(slot) = self.slots.get_mut(&generation) {
            slot.cancelled.record(op_id);
        }
    }

    pub fn close_peer_detached(&mut self, generation: u64) -> bool {
        if let Some(slot) = self.slots.get_mut(&generation) {
            slot.close_peer_detached();
            true
        } else {
            false
        }
    }

    pub fn detach_slot(&mut self, generation: u64, revoke_authority: bool) -> bool {
        if let Some(mut slot) = self.slots.remove(&generation) {
            if revoke_authority {
                slot.close_authority_revoked();
            } else {
                slot.close_peer_detached();
            }
        }
        self.slots.is_empty()
    }

    pub fn fail_all(&mut self, peer_closed: bool) -> Vec<(u64, DirectGrantKey)> {
        self.closed = true;
        let keys: Vec<(u64, DirectGrantKey)> = self
            .slots
            .iter_mut()
            .map(|(&g, slot)| {
                if peer_closed {
                    slot.close_peer_detached();
                } else {
                    slot.close_authority_revoked();
                }
                (g, slot.key)
            })
            .collect();
        self.slots.clear();
        keys
    }

    /// Initial admission check on receiving a direct Request frame.
    /// `expired_check`: `None` = clock domain mismatch, `Some(true)` = expired, `Some(false)` = valid.
    #[allow(clippy::too_many_arguments)]
    pub fn admit_request(
        &mut self,
        generation: u64,
        op_id: u64,
        method: u16,
        ff: bool,
        expired_check: Option<bool>,
        has_receive_rejection: bool,
        handler_available: bool,
    ) -> DirectProviderAdmit {
        use someipx_wire::protocol::return_code;
        let Some(slot) = self.slots.get_mut(&generation) else {
            return DirectProviderAdmit::Reject {
                return_code: return_code::NOT_READY,
            };
        };
        if !slot.is_admitted(ff) {
            return DirectProviderAdmit::Reject {
                return_code: return_code::NOT_READY,
            };
        }
        if !slot.methods.contains(&method) {
            return DirectProviderAdmit::Reject {
                return_code: return_code::UNKNOWN_METHOD,
            };
        }
        if !slot.seen_requests.record(op_id) || slot.cancelled.contains(op_id) {
            return DirectProviderAdmit::DropSilent;
        }
        match expired_check {
            Some(true) => return DirectProviderAdmit::DropSilent,
            None => {
                return DirectProviderAdmit::Reject {
                    return_code: return_code::MALFORMED_MESSAGE,
                };
            }
            Some(false) => {}
        }
        if has_receive_rejection || !handler_available {
            return DirectProviderAdmit::Reject {
                return_code: return_code::NOT_READY,
            };
        }
        DirectProviderAdmit::Admit { key: slot.key }
    }

    /// Final pre-execution check right before invoking the user callback.
    #[allow(clippy::too_many_arguments)]
    pub fn final_admit(
        &self,
        generation: u64,
        expected_key: DirectGrantKey,
        op_id: u64,
        method: u16,
        ff: bool,
        expired: bool,
        authority_gate_open: bool,
        handler_still_admitted: bool,
    ) -> DirectProviderFinalAdmit {
        use someipx_wire::protocol::return_code;
        if ff {
            if !authority_gate_open || expired || !handler_still_admitted {
                return DirectProviderFinalAdmit::DropSilent;
            }
            if let Some(slot) = self.slots.get(&generation)
                && (slot.authority_revoked
                    || slot.key != expected_key
                    || !slot.methods.contains(&method)
                    || slot.cancelled.contains(op_id))
            {
                return DirectProviderFinalAdmit::DropSilent;
            }
            return DirectProviderFinalAdmit::Execute;
        }
        if self.closed {
            return DirectProviderFinalAdmit::Reject {
                return_code: return_code::NOT_READY,
            };
        }
        let Some(slot) = self.slots.get(&generation) else {
            return DirectProviderFinalAdmit::Reject {
                return_code: return_code::NOT_READY,
            };
        };
        if slot.key != expected_key || !slot.open || slot.authority_revoked {
            return DirectProviderFinalAdmit::Reject {
                return_code: return_code::NOT_READY,
            };
        }
        if !slot.methods.contains(&method) {
            return DirectProviderFinalAdmit::Reject {
                return_code: return_code::UNKNOWN_METHOD,
            };
        }
        if slot.cancelled.contains(op_id) || expired {
            return DirectProviderFinalAdmit::DropSilent;
        }
        if !handler_still_admitted {
            return DirectProviderFinalAdmit::Reject {
                return_code: return_code::NOT_READY,
            };
        }
        DirectProviderFinalAdmit::Execute
    }
}
