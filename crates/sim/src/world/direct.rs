//! Local direct IPC provider setup, grant attachment, direct call submission,
//! and soft-drain / hard-revocation control on ECU-A.

use super::IntegratedWorld;
use super::types::{
    DIRECT_SERVICE_ID, MAIN_MINOR, METHOD_UDP_FF, METHOD_UDP_RR, SESS_LOCAL_A, SESS_P_DIRECT,
    SESS_P_DIRECT_CO, WorldEvent, WorldFailure, direct_domain_key,
};
use crate::oracle::OracleCallOutcome;
use crate::scenario::DirectGrantMode;
use someipx_protocol::direct::{
    DIRECT_ATTACH_FD_HOLD_MICROS, DirectCallerSlot, DirectCandidate, DirectDetachCode,
    DirectFinishDecision, DirectGrantKey, DirectGrantMember, DirectGrantPlan, DirectPairOutcome,
    DirectProposalInput, DirectProviderAdmit, DirectRecheckFacts, DirectResourceRef,
    DirectRevokeScope, DirectRouteDecision,
};
use someipx_protocol::id::{HandleId, SessionId};
use someipx_protocol::service::RegistrationKind;
use someipx_protocol::time::{MonoDuration, MonoTime};
use std::collections::BTreeSet;

fn build_direct_candidates(mode: DirectGrantMode) -> Vec<DirectCandidate> {
    let mut candidates = Vec::new();
    if matches!(mode, DirectGrantMode::RrOnly | DirectGrantMode::Mixed) {
        candidates.push(DirectCandidate {
            member: DirectGrantMember::Method {
                id: METHOD_UDP_RR,
                fire_and_forget: false,
            },
            policy_allowed: true,
        });
    }
    if matches!(mode, DirectGrantMode::FfOnly | DirectGrantMode::Mixed) {
        candidates.push(DirectCandidate {
            member: DirectGrantMember::Method {
                id: METHOD_UDP_FF,
                fire_and_forget: true,
            },
            policy_allowed: true,
        });
    }
    candidates
}

impl IntegratedWorld {
    pub(super) fn start_direct_provider(
        &mut self,
        mode: DirectGrantMode,
    ) -> Result<(), WorldFailure> {
        let dir_dom = direct_domain_key();
        let empty = BTreeSet::new();
        let mut removed = Vec::new();
        let mut actions = Vec::new();

        // Tear down any previous grant & provider handles cleanly before re-configuring mode.
        self.revoke_local_direct(true)?;
        for h in std::mem::take(&mut self.ecu_a.direct_coprovider_handles) {
            let _ = self
                .ecu_a
                .registry
                .release(SESS_P_DIRECT_CO, h, &empty, &empty, &mut actions);
        }
        for h in std::mem::take(&mut self.ecu_a.direct_provider_handles) {
            let _ = self
                .ecu_a
                .registry
                .release(SESS_P_DIRECT, h, &empty, &empty, &mut actions);
        }
        if let Some(tok) = self.ecu_a.direct_token_handle.take() {
            let _ = self
                .ecu_a
                .registry
                .release(SESS_LOCAL_A, tok, &empty, &empty, &mut actions);
        }

        // Register sole local provider SESS_P_DIRECT for DIRECT_SERVICE_ID (`0x5678`).
        let h_prov = self.alloc_handle_a();
        self.ecu_a
            .registry
            .register_provide(
                h_prov,
                SESS_P_DIRECT,
                dir_dom.clone(),
                &empty,
                &empty,
                &mut removed,
                &mut actions,
            )
            .unwrap();
        self.ecu_a.direct_provider_handles.push(h_prov);
        for m in [METHOD_UDP_RR, METHOD_UDP_FF] {
            let h = self.alloc_handle_a();
            self.ecu_a
                .registry
                .register(
                    h,
                    SESS_P_DIRECT,
                    RegistrationKind::Method {
                        service: dir_dom.clone(),
                        method: m,
                    },
                    &empty,
                    &empty,
                    &mut actions,
                )
                .unwrap();
            self.ecu_a.direct_provider_handles.push(h);
        }
        // Register real Use + AccessToken on SESS_LOCAL_A via ServiceRegistry!
        let h_tok = self.alloc_handle_a();
        let _ = self
            .ecu_a
            .registry
            .acquire_service_token(h_tok, SESS_LOCAL_A, dir_dom, &empty, &empty, &mut actions)
            .unwrap();
        self.ecu_a.direct_token_handle = Some(h_tok);
        if self.scenario.topology.allow_local_direct {
            self.establish_direct_grant_for_service(mode)?;
        }
        self.record_trace(
            "ecu-a",
            format!("direct_svc:0x{:04x}", DIRECT_SERVICE_ID),
            "start_direct_provider",
            format!(
                "mode={} granted={:?}",
                mode.as_str(),
                self.ecu_a.direct_submit.caller_grant_keys()
            ),
        )
    }

    pub(super) fn add_direct_coprovider(&mut self) -> Result<(), WorldFailure> {
        let dir_dom = direct_domain_key();
        let empty = BTreeSet::new();
        let mut removed = Vec::new();
        let mut actions = Vec::new();
        let h_prov = self.alloc_handle_a();
        self.ecu_a
            .registry
            .register_provide(
                h_prov,
                SESS_P_DIRECT_CO,
                dir_dom,
                &empty,
                &empty,
                &mut removed,
                &mut actions,
            )
            .unwrap();
        self.ecu_a.direct_coprovider_handles.push(h_prov);
        // Second provider breaks sole-provider invariant -> hard revoke existing direct grant!
        self.revoke_local_direct(true)?;
        self.record_trace(
            "ecu-a",
            format!("direct_svc:0x{:04x}", DIRECT_SERVICE_ID),
            "direct_coprovider_revoked_grant",
            format!(
                "owners=2 grant_count={}",
                self.ecu_a.direct_coord.grant_count()
            ),
        )
    }

    fn establish_direct_grant_for_service(
        &mut self,
        mode: DirectGrantMode,
    ) -> Result<(), WorldFailure> {
        let dir_dom = direct_domain_key();
        // Compute sole local provider strictly from ServiceRegistry (matching runtime/src/direct.rs:200-224).
        let providers = self.ecu_a.registry.local_provide_handles(&dir_dom);
        let unique_owners: BTreeSet<SessionId> = providers.iter().map(|(s, _)| *s).collect();
        if unique_owners.len() != 1 {
            self.cooperative_direct_denied += 1;
            return Ok(());
        }
        let (provider_sess, provider_handle) = providers[0];
        let Some(token_handle) = self.ecu_a.direct_token_handle else {
            return Ok(());
        };
        let token_valid = self.ecu_a.registry.registration(token_handle).is_some();
        if !token_valid {
            return Ok(());
        }

        let plans = self
            .ecu_a
            .direct_coord
            .propose_for_token(DirectProposalInput {
                issuer_boot: self.ecu_a.boot,
                auth_gen: 1,
                platform_supports_direct: true,
                stopping: false,
                domain_offline: self.ecu_a.registry.domain_effectively_offline("ecu"),
                local_available: self.ecu_a.registry.local_available(&dir_dom),
                method_paused: false,
                caller: SESS_LOCAL_A,
                provider: provider_sess,
                caller_is_local_alive: true,
                provider_is_sole_local_alive: unique_owners.len() == 1,
                both_have_peer_identity: true,
                service: dir_dom.clone(),
                minor: MAIN_MINOR,
                token_resource: DirectResourceRef {
                    session_boot: self.ecu_a.boot,
                    session_id: SESS_LOCAL_A,
                    session_generation: 1,
                    handle: token_handle,
                },
                provider_resource: DirectResourceRef {
                    session_boot: self.ecu_a.boot,
                    session_id: provider_sess,
                    session_generation: 1,
                    handle: provider_handle,
                },
                candidates: build_direct_candidates(mode),
            });
        let recheck = DirectRecheckFacts {
            stopping: false,
            current_auth_gen: 1,
            method_paused: false,
            domain_offline: self.ecu_a.registry.domain_effectively_offline("ecu"),
            caller_alive: true,
            provider_alive: true,
            local_available: self.ecu_a.registry.local_available(&dir_dom),
            sole_provider_valid: unique_owners.len() == 1,
            token_valid,
            member_valid: true,
        };
        for plan in plans {
            self.finish_direct_plan(plan, provider_sess, token_handle, recheck)?;
        }
        Ok(())
    }

    fn finish_direct_plan(
        &mut self,
        plan: DirectGrantPlan,
        provider_sess: SessionId,
        token_handle: HandleId,
        recheck: DirectRecheckFacts,
    ) -> Result<(), WorldFailure> {
        let hold = MonoDuration::from_micros(DIRECT_ATTACH_FD_HOLD_MICROS);
        let dec = self.ecu_a.direct_coord.finish_attachment(
            plan.key,
            plan.generation,
            1,
            recheck,
            if plan.needs_socket_pair {
                DirectPairOutcome::Created
            } else {
                DirectPairOutcome::NotNeeded
            },
            self.now(),
            hold,
        );
        let DirectFinishDecision::Deliver {
            key,
            generation,
            send_fds,
            ..
        } = dec
        else {
            return Ok(());
        };
        if send_fds {
            let provider =
                self.ecu_a
                    .direct_coord
                    .handle_attach_ack(provider_sess, key, generation);
            let caller = self
                .ecu_a
                .direct_coord
                .handle_attach_ack(SESS_LOCAL_A, key, generation);
            if !provider.release_provider_fd || !caller.release_caller_fd {
                self.ecu_a.direct_coord.on_attach_delivery_failed(
                    key,
                    generation,
                    provider.release_provider_fd.then_some(provider_sess),
                );
                return Err(WorldFailure::InvalidScenario(
                    "direct attachment was not acknowledged".into(),
                ));
            }
        }
        let DirectGrantMember::Method {
            id,
            fire_and_forget,
        } = plan.member
        else {
            return Err(WorldFailure::InvalidScenario(
                "expected a direct method".into(),
            ));
        };
        let methods = BTreeSet::from([id]);
        if !self.ecu_a.direct_submit.install_grant(
            generation,
            Some(DirectCallerSlot {
                key,
                token_handle,
                methods: methods.clone(),
                fire_and_forget: fire_and_forget.then_some(id).into_iter().collect(),
                active: true,
                draining: false,
            }),
        ) {
            self.ecu_a
                .direct_coord
                .on_attach_delivery_failed(key, generation, Some(provider_sess));
            return Err(WorldFailure::InvalidScenario(
                "direct caller slot rejected".into(),
            ));
        }
        self.ecu_a
            .direct_provider
            .install_slot(generation, key, methods);
        self.record_trace(
            "ecu-a",
            format!("direct_grant:gen={generation}"),
            "direct_attached",
            format!("send_fds={send_fds} method={id}"),
        )
    }

    pub(super) fn call_direct(
        &mut self,
        op_label: u32,
        fire_and_forget: bool,
        payload_len: usize,
        timeout_ms: u64,
        reply_rc: u8,
    ) -> Result<(), WorldFailure> {
        let dir_dom = direct_domain_key();
        let deadline = self
            .now()
            .saturating_add(MonoDuration::saturating_from_millis(timeout_ms.max(1)));
        let payload: Vec<u8> = (0..payload_len)
            .map(|i| (op_label as u8).wrapping_add((i & 0xff) as u8))
            .collect();
        if !self.ecu_a.registry.local_available(&dir_dom) {
            return self.record_trace(
                "ecu-a",
                format!("direct:op={op_label}"),
                "direct_skipped",
                "service_unavailable",
            );
        }
        let method = if fire_and_forget {
            METHOD_UDP_FF
        } else {
            METHOD_UDP_RR
        };
        let Some((grant_gen, grant_key)) =
            self.select_direct_grant(op_label, method, fire_and_forget, deadline)?
        else {
            return Ok(());
        };
        let Some(direct_op) = self.admit_direct_call(
            op_label,
            grant_gen,
            grant_key,
            method,
            fire_and_forget,
            deadline,
        )?
        else {
            return Ok(());
        };

        self.oracle
            .record_call_admitted(
                self.step_index,
                self.now(),
                op_label,
                fire_and_forget,
                deadline,
                (!fire_and_forget).then_some(reply_rc),
                (!fire_and_forget && reply_rc == 0).then(|| payload.clone()),
            )
            .map_err(WorldFailure::Oracle)?;

        let written_at = self.fine_now();
        self.oracle.record_call_written(op_label, written_at);

        if fire_and_forget {
            self.ecu_a.direct_submit.record_write_queued(grant_gen);
            self.ecu_a.direct_submit.record_write_finished(grant_gen);
            self.direct_calls_completed += 1;
            self.oracle
                .check_call_terminal(
                    self.step_index,
                    self.now(),
                    op_label,
                    OracleCallOutcome::FfSent,
                    Some(written_at),
                    None,
                )
                .map_err(WorldFailure::Oracle)?;
            return self.record_trace(
                "ecu-a",
                format!("direct:op={op_label}"),
                "direct_ff_sent",
                format!("gen={grant_gen}"),
            );
        }

        self.ecu_a
            .direct_submit
            .mark_call_sent(direct_op, grant_gen);
        self.direct_ops.insert(op_label, (grant_gen, direct_op));
        self.oracle
            .acquire_resource("direct_call_a", format!("op={op_label}"), 1);

        let deliver_at = self.now().saturating_add(MonoDuration::from_micros(500));
        let len = payload.len();
        self.schedule_event(
            deliver_at,
            len,
            WorldEvent::DirectReplyDeliver {
                ecu_a_boot: self.ecu_a.boot,
                op_label,
                grant_gen,
                direct_op,
                payload,
                return_code: reply_rc,
            },
        )?;
        self.record_trace(
            "ecu-a",
            format!("direct:op={op_label}"),
            "direct_rr_submit",
            format!("gen={grant_gen} direct_op={direct_op} rc={reply_rc}"),
        )
    }

    fn select_direct_grant(
        &mut self,
        op_label: u32,
        method: u16,
        fire_and_forget: bool,
        deadline: MonoTime,
    ) -> Result<Option<(u64, DirectGrantKey)>, WorldFailure> {
        let grants = self.ecu_a.direct_submit.caller_grant_keys();
        let route = grants.iter().copied().find(|&(generation, key)| {
            self.ecu_a
                .direct_submit
                .check_caller_route(generation, key, method, false)
                == DirectRouteDecision::Admit {
                    is_ff: fire_and_forget,
                }
        });
        if route.is_none() {
            // CallDirect explicitly asks for a direct route. Report the denial
            // rather than silently submitting on a different transport.
            let action = if grants.is_empty() || self.ecu_a.direct_submit.has_soft_draining() {
                self.cooperative_direct_denied += 1;
                "direct_denied_no_grant"
            } else {
                self.direct_method_not_granted += 1;
                "direct_method_not_granted"
            };
            self.record_rejected_call(op_label, fire_and_forget, deadline)?;
            self.record_trace(
                "ecu-a",
                format!("direct:op={op_label}"),
                action,
                format!("method={method}"),
            )?;
        }
        Ok(route)
    }

    fn admit_direct_call(
        &mut self,
        op_label: u32,
        grant_gen: u64,
        grant_key: DirectGrantKey,
        method: u16,
        fire_and_forget: bool,
        deadline: MonoTime,
    ) -> Result<Option<u64>, WorldFailure> {
        let direct_op = self.ecu_a.next_direct_op;
        self.ecu_a.next_direct_op += 1;

        if !fire_and_forget
            && self
                .ecu_a
                .direct_submit
                .admit_call(direct_op, grant_key, grant_gen, deadline, false)
                .is_err()
        {
            self.record_rejected_call(op_label, false, deadline)?;
            self.record_trace(
                "ecu-a",
                format!("direct:op={op_label}"),
                "direct_rejected",
                "submit_budget",
            )?;
            return Ok(None);
        }
        let provider_admit = self.ecu_a.direct_provider.admit_request(
            grant_gen,
            direct_op,
            method,
            fire_and_forget,
            Some(false),
            false,
            true,
        );
        if !matches!(provider_admit, DirectProviderAdmit::Admit { .. }) {
            if !fire_and_forget {
                self.ecu_a.direct_submit.cancel_call(direct_op, self.now());
            }
            self.record_rejected_call(op_label, fire_and_forget, deadline)?;
            self.record_trace(
                "ecu-a",
                format!("direct:op={op_label}"),
                "direct_provider_rejected",
                format!("{provider_admit:?}"),
            )?;
            return Ok(None);
        }
        Ok(Some(direct_op))
    }

    pub(super) fn revoke_local_direct(&mut self, hard_revoke: bool) -> Result<(), WorldFailure> {
        let (_cnt, _actions) = self.ecu_a.direct_coord.revoke_scope(
            DirectRevokeScope::All,
            DirectDetachCode::Cancelled,
            !hard_revoke,
        );
        for (gen_id, key) in self.ecu_a.direct_submit.caller_grant_keys() {
            if hard_revoke {
                let (_empty, calls, _acks) = self.ecu_a.direct_submit.detach_grant(gen_id);
                self.ecu_a.direct_provider.detach_slot(gen_id, true);
                for direct_op in calls {
                    if let Some((&op_label, _)) = self
                        .direct_ops
                        .iter()
                        .find(|&(_, &(g, d))| g == gen_id && d == direct_op)
                    {
                        self.direct_ops.remove(&op_label);
                        self.oracle
                            .check_call_terminal(
                                self.step_index,
                                self.now(),
                                op_label,
                                OracleCallOutcome::Revoked,
                                None,
                                None,
                            )
                            .map_err(WorldFailure::Oracle)?;
                        self.oracle
                            .release_resource(
                                self.step_index,
                                self.now(),
                                "direct_call_a",
                                format!("op={op_label}"),
                                1,
                            )
                            .map_err(WorldFailure::Oracle)?;
                    }
                }
            } else {
                let _ = self.ecu_a.direct_submit.begin_soft_drain(gen_id);
                let _ = self.ecu_a.direct_provider.close_peer_detached(gen_id);
            }
            self.record_trace(
                "ecu-a",
                format!("direct_grant:key={}:gen={gen_id}", key.grant_id),
                if hard_revoke {
                    "direct_hard_revoke"
                } else {
                    "direct_soft_drain"
                },
                "ok",
            )?;
            self.finish_direct_drain(gen_id);
        }
        Ok(())
    }

    pub(super) fn finish_direct_drain(&mut self, generation: u64) {
        if self
            .ecu_a
            .direct_submit
            .try_complete_soft_drain(generation)
            .is_some()
        {
            self.ecu_a.direct_provider.detach_slot(generation, false);
        }
    }
}
