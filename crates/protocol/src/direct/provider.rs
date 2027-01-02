use super::types::DirectGrantKey;
use crate::call::SeenWindow;
use std::collections::BTreeSet;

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

/// Pure-data state of the single provider-side direct grant slot on a 1:1 connection.
#[derive(Clone, Debug)]
pub struct DirectProviderSlotCore {
    pub key: DirectGrantKey,
    pub generation: u64,
    pub methods: BTreeSet<u16>,
    pub open: bool,
    pub caller_detached: bool,
    pub authority_revoked: bool,
    pub cancelled: SeenWindow,
    pub seen_requests: SeenWindow,
}

impl DirectProviderSlotCore {
    pub fn new(generation: u64, key: DirectGrantKey, methods: BTreeSet<u16>, open: bool) -> Self {
        Self {
            key,
            generation,
            methods,
            open,
            caller_detached: false,
            authority_revoked: false,
            cancelled: SeenWindow::default(),
            seen_requests: SeenWindow::default(),
        }
    }

    /// Normal peer close (caller released token or closed socket): closes RR
    /// (`open = false`), while allowing already-buffered FF frames on the 1:1
    /// Unix stream to finish draining until EOF unless hard authority revocation occurs.
    pub fn close_peer_detached(&mut self) {
        self.open = false;
        if !self.authority_revoked {
            self.caller_detached = true;
        }
    }

    /// Hard authority revocation: ALWAYS overrides prior peer-detach FF draining.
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

/// Pure-data state machine for one 1:1 SDK `DirectConnection`'s provider side.
#[derive(Default, Debug)]
pub struct DirectProviderCore {
    closed: bool,
    slot: Option<DirectProviderSlotCore>,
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
        self.slot.is_none()
    }

    pub fn install_slot(&mut self, generation: u64, key: DirectGrantKey, methods: BTreeSet<u16>) {
        self.slot = Some(DirectProviderSlotCore::new(generation, key, methods, true));
    }

    pub fn record_cancel(&mut self, generation: u64, op_id: u64) {
        if let Some(slot) = self.slot.as_mut()
            && slot.generation == generation
        {
            slot.cancelled.record(op_id);
        }
    }

    pub fn close_peer_detached(&mut self, generation: u64) -> bool {
        if let Some(slot) = self.slot.as_mut()
            && slot.generation == generation
        {
            slot.close_peer_detached();
            true
        } else {
            false
        }
    }

    pub fn fail_all(&mut self, peer_closed: bool) -> Option<(u64, DirectGrantKey)> {
        self.closed = true;
        let mut slot = self.slot.take()?;
        if peer_closed {
            slot.close_peer_detached();
        } else {
            slot.close_authority_revoked();
        }
        Some((slot.generation, slot.key))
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
        let Some(slot) = self.slot.as_mut().filter(|s| s.generation == generation) else {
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
            if let Some(slot) = self.slot.as_ref().filter(|s| s.generation == generation)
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
        let Some(slot) = self.slot.as_ref().filter(|s| s.generation == generation) else {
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
