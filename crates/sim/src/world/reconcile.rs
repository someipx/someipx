//! Tick/expiry, offer & subscription reconciliation, SD packet transmission,
//! and SD event draining across ECU-A, ECU-B, and ECU-C.

use super::IntegratedWorld;
use super::types::{
    ECU_A_SD, ECU_A_TCP_PORT, ECU_A_UDP_PORT, ECU_B_SD, MAIN_MAJOR, MAIN_MINOR, MAIN_SERVICE_ID,
    WorldEvent, WorldFailure, event_kind_from_id, ipv4_octets, main_domain_key, main_wire_key,
};
use crate::oracle::OracleCallOutcome;
use crate::scenario::{EventKind, FaultKind, FaultTarget, NodeId, SimTransport};
use someipx_protocol::call::SdkDeadlinePoll;
use someipx_protocol::id::{
    EventgroupDemandPeriod, HandleId, ProviderRegistration, ProviderTransport,
    RemoteInterestPeriod, SubscriptionPeriod,
};
use someipx_protocol::offer::{
    DesiredNetworkOffer, NetworkOfferAction, NetworkOfferSpec, NetworkOfferTimingSpec,
};
use someipx_protocol::sd::{
    OfferConfig, OfferTiming, OfferedGroupSpec, SdEvent, TransmitErrorKind, TransmitOutcome,
};
use someipx_protocol::subscription::{
    ConsumerAction, ConsumerGroupLedger, selected_groups_and_transports,
};
use someipx_protocol::time::{FineMonoTime, MonoDuration, MonoTime};
use someipx_wire::protocol::{ip_protocol, message_type, return_code};
use someipx_wire::sd::{OptionValue, Packet, entry_type};
use someipx_wire::{Bytes, Message};
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;

impl IntegratedWorld {
    pub(super) fn tick_all(&mut self) -> Result<(), WorldFailure> {
        let now = self.now();
        let _ = self.ecu_a.sd.tick(now, &mut self.sampler_a);
        let _ = self.ecu_b.sd.tick(now, &mut self.sampler_b);
        let _ = self.ecu_c.sd.tick(now, &mut self.sampler_c);
        self.ecu_a.tp_reassembler.expire(now.as_millis());
        self.ecu_b.tp_reassembler.expire(now.as_millis());
        let _ = self.ecu_a.direct_coord.expire_unacked_fds(now);
        self.udp.reclaim(now);
        self.expire_ecu_a_race_calls(now)?;
        self.expire_ecu_b_remote_calls(now)
    }

    fn expire_ecu_a_race_calls(&mut self, now: MonoTime) -> Result<(), WorldFailure> {
        // Expire timed-out centralized race calls on ECU-A and release SessionCallAdmission!
        for expired in self.ecu_a.central_calls.expire_at(now) {
            let op_label = expired.record.operation as u32;
            self.ecu_a
                .adm_local
                .remove_in_flight(expired.record.operation);
            if self.race_ops.remove(&op_label).is_some() {
                self.oracle
                    .check_call_terminal(
                        self.step_index,
                        now,
                        op_label,
                        OracleCallOutcome::Timeout,
                        None,
                        None,
                    )
                    .map_err(WorldFailure::Oracle)?;
                self.oracle
                    .release_resource(
                        self.step_index,
                        now,
                        "race_call",
                        format!("op={op_label}"),
                        1,
                    )
                    .map_err(WorldFailure::Oracle)?;
            }
        }
        Ok(())
    }

    fn expire_ecu_b_remote_calls(&mut self, now: MonoTime) -> Result<(), WorldFailure> {
        // Expire timed-out calls on ECU-B via real SdkWaitTable + OutboundAssociationCore.
        let fine_now = FineMonoTime::from_mono_time(now);
        let mut expired_udp = self.udp.association.expire_pending(fine_now, &[]);
        let mut expired_tcp = self.ecu_b.tcp_outbound.expire_pending(fine_now, &[]);
        while let SdkDeadlinePoll::CentralizedExpired { op_id, .. } =
            self.ecu_b.sdk_wait.poll_deadline(now)
        {
            let op = u32::try_from(op_id).expect("SDK operation label");
            let call = self
                .ecu_b
                .in_flight_calls
                .remove(&op)
                .expect("SDK deadline owns an active call");
            self.ecu_b.remote_reply_rc.remove(&op);
            let expired = match call.transport {
                SimTransport::Udp => &mut expired_udp,
                SimTransport::Tcp => &mut expired_tcp,
            };
            let pos = expired
                .iter()
                .position(|pair| *pair == (call.key, call.job_id))
                .expect("SDK and transport must expire the same call");
            expired.swap_remove(pos);
            self.oracle
                .check_call_terminal(
                    self.step_index,
                    now,
                    op,
                    OracleCallOutcome::Timeout,
                    None,
                    None,
                )
                .map_err(WorldFailure::Oracle)?;
            self.oracle
                .release_resource(self.step_index, now, "call_b", format!("op={op}"), 1)
                .map_err(WorldFailure::Oracle)?;
            self.record_trace("ecu-b", format!("call:op={op}"), "call_timeout", "timeout")?;
        }
        assert!(
            expired_udp.is_empty() && expired_tcp.is_empty(),
            "transport expiry without an SDK deadline"
        );
        Ok(())
    }

    pub(super) fn reconcile_all(&mut self) -> Result<(), WorldFailure> {
        let now = self.now();
        self.reconcile_ecu_a_offers(now);
        self.drain_sd_events()?;
        self.reconcile_ecu_b_subscriptions(now)?;
        self.tick_and_flush_all_sd(now)
    }

    fn reconcile_ecu_a_offers(&mut self, now: MonoTime) {
        let dom = main_domain_key();
        let wire_key = main_wire_key();
        let mut desired = BTreeMap::new();
        let domain_online = !self.ecu_a.registry.domain_effectively_offline("ecu");
        if let Some(period) = self.ecu_a.registry.local_offer_period(&dom) {
            let spec = NetworkOfferSpec {
                minor: MAIN_MINOR,
                ttl_seconds: self.scenario.topology.offer_ttl_secs,
                udp_port: Some(ECU_A_UDP_PORT),
                tcp_port: Some(ECU_A_TCP_PORT),
                groups: BTreeSet::from([1, 2]),
                event_transports: BTreeMap::from([
                    (
                        EventKind::EvA.event_id(),
                        (ProviderTransport::Udp, BTreeSet::from([1])),
                    ),
                    (
                        EventKind::EvB.event_id(),
                        (ProviderTransport::Tcp, BTreeSet::from([1, 2])),
                    ),
                    (
                        EventKind::FieldNotifier.event_id(),
                        (ProviderTransport::Udp, BTreeSet::from([1])),
                    ),
                    (
                        EventKind::EvC.event_id(),
                        (ProviderTransport::Udp, BTreeSet::from([2])),
                    ),
                ]),
                field_notifiers: BTreeSet::from([EventKind::FieldNotifier.event_id()]),
                multicast_groups: Vec::new(),
                offer_timing: NetworkOfferTimingSpec {
                    initial_delay_min_ms: 0,
                    initial_delay_max_ms: 0,
                    repetition_base_ms: 100,
                    repetitions: 1,
                    cyclic_offer_ms: self.scenario.topology.cyclic_offer_ms,
                    request_response_min_ms: 0,
                    request_response_max_ms: 0,
                },
            };
            desired.insert(
                wire_key,
                DesiredNetworkOffer {
                    local_offer_period: period,
                    spec,
                    udp_ready: self.ecu_a.udp_ready && self.ecu_a.sec_ready,
                },
            );
        }

        self.ecu_a
            .sd
            .set_service_udp_ready(wire_key, self.ecu_a.udp_ready && self.ecu_a.sec_ready);
        self.ecu_a.sd.set_offered_group_specs(
            wire_key,
            BTreeMap::from([
                (
                    1u16,
                    OfferedGroupSpec {
                        transports: BTreeSet::from([
                            ProviderTransport::Udp,
                            ProviderTransport::Tcp,
                        ]),
                        has_udp_field: true,
                    },
                ),
                (
                    2u16,
                    OfferedGroupSpec {
                        transports: BTreeSet::from([
                            ProviderTransport::Udp,
                            ProviderTransport::Tcp,
                        ]),
                        has_udp_field: false,
                    },
                ),
            ]),
        );

        let offer_actions = self.ecu_a.offer_tracker.plan(domain_online, &desired);
        for act in offer_actions {
            match act {
                NetworkOfferAction::Withdraw(k) => {
                    if self.ecu_a.sd.withdraw(k).is_ok() {
                        self.ecu_a.offer_tracker.commit_withdraw_accepted(k);
                    }
                }
                NetworkOfferAction::Offer {
                    key,
                    local_offer_period,
                } => {
                    let want = &desired[&key];
                    let eps = vec![
                        OptionValue::ipv4(ipv4_octets(ECU_A_SD), ECU_A_UDP_PORT, false, false),
                        OptionValue::ipv4(ipv4_octets(ECU_A_SD), ECU_A_TCP_PORT, true, false),
                    ];
                    let cfg = OfferConfig {
                        schedule: OfferTiming {
                            initial_ms: 0,
                            repetition_base_ms: 100,
                            repetitions: 1,
                            cyclic_ms: self.scenario.topology.cyclic_offer_ms,
                        },
                        response_min_ms: 0,
                        response_max_ms: 0,
                    };
                    if self
                        .ecu_a
                        .sd
                        .provide(
                            now,
                            key,
                            MAIN_MINOR,
                            want.spec.ttl_seconds,
                            eps,
                            vec![1, 2],
                            cfg,
                        )
                        .is_ok()
                    {
                        self.ecu_a.offer_tracker.commit_offer_accepted(
                            key,
                            local_offer_period,
                            want.spec.clone(),
                        );
                    }
                }
            }
        }
    }

    fn reconcile_ecu_b_subscriptions(&mut self, now: MonoTime) -> Result<(), WorldFailure> {
        let dom = main_domain_key();
        let wire_key = main_wire_key();
        let demand_periods = self.ecu_b.registry.service_group_demand_periods(&dom);
        let intents = self.ecu_b.registry.subscription_intents();
        let selected_events: BTreeSet<u16> = intents
            .iter()
            .filter(|i| i.service == dom)
            .flat_map(|i| i.events.iter().copied())
            .collect();
        let demanded_groups: BTreeSet<u16> =
            selected_groups_and_transports(&self.ecu_b.event_members, &selected_events)
                .into_keys()
                .collect();
        // Verify exact set-algebra demand against independent oracle at EVERY reconcile!
        self.oracle
            .check_remote_demand(self.step_index, now, &demanded_groups)
            .map_err(WorldFailure::Oracle)?;

        // Unsubscribe groups no longer demanded or whose demand period changed.
        for g in [1u16, 2, 3] {
            if self.ecu_b.sd.has_subscription(wire_key, g) {
                let period_changed = self
                    .ecu_b
                    .ledger
                    .as_ref()
                    .and_then(|l| l.group_binding(g))
                    .is_some_and(|b| demand_periods.get(&g) != Some(&b.demand_period));
                if !demanded_groups.contains(&g) || period_changed {
                    let _ = self.ecu_b.sd.unsubscribe(now, wire_key, g);
                    self.oracle.unregister_group(g);
                }
            }
        }

        let consumers_map: BTreeMap<HandleId, Vec<u16>> = intents
            .iter()
            .filter(|i| i.service == dom)
            .map(|i| (i.handle, i.events.to_vec()))
            .collect();
        self.sync_ecu_b_ledger(now, &demanded_groups, &demand_periods, &consumers_map)?;
        self.subscribe_demanded_groups(now, &demanded_groups, &demand_periods)
    }

    fn sync_ecu_b_ledger(
        &mut self,
        now: MonoTime,
        demanded_groups: &BTreeSet<u16>,
        demand_periods: &BTreeMap<u16, EventgroupDemandPeriod>,
        consumers_map: &BTreeMap<HandleId, Vec<u16>>,
    ) -> Result<(), WorldFailure> {
        let wire_key = main_wire_key();
        let Some(ledger) = &mut self.ecu_b.ledger else {
            return Ok(());
        };
        let live_consumers: BTreeSet<HandleId> =
            self.ecu_b.subs.values().map(|&(_, h, _)| h).collect();
        let supported: BTreeSet<u16> = self.ecu_b.event_members.iter().map(|m| m.id).collect();
        let mut cactions = Vec::new();
        self.oracle.refresh_attempts(&self.ecu_b.sd, wire_key);
        ledger.sync_groups_and_events(
            &self.ecu_b.event_members,
            supported,
            demanded_groups,
            demand_periods,
            &live_consumers,
            &mut cactions,
        );
        for (&g, &period) in demand_periods {
            if let Some(binding) = ledger.group_binding(g)
                && binding.demand_period == period
            {
                let st =
                    self.ecu_b
                        .sd
                        .subscription_attempt_state(wire_key, g, binding.sd_generation);
                ledger.sync_group_attempt(g, binding.sd_generation, st, &mut cactions);
            }
        }
        ledger.project_consumers(&self.ecu_b.event_members, consumers_map, &mut cactions);
        // Drive dynamic Field initial-value requests on already-bound groups (matching event_bridge.rs:1042).
        for &g in demanded_groups {
            let sd_has_sub = self.ecu_b.sd.has_subscription(wire_key, g);
            if let Some((field_consumers, added, retry)) = ledger.check_dynamic_group_initial_need(
                now,
                g,
                ProviderTransport::Udp,
                &self.ecu_b.event_members,
                consumers_map,
                sd_has_sub,
            ) {
                let ok = if added.is_empty() {
                    true
                } else {
                    self.ecu_b
                        .sd
                        .request_initial_value(now, wire_key, g)
                        .is_ok()
                };
                ledger.commit_dynamic_group_initial_request(
                    now,
                    g,
                    field_consumers,
                    added,
                    retry,
                    ok,
                );
            }
        }
        self.apply_consumer_actions(now, cactions)
    }

    fn subscribe_demanded_groups(
        &mut self,
        now: MonoTime,
        demanded_groups: &BTreeSet<u16>,
        demand_periods: &BTreeMap<u16, EventgroupDemandPeriod>,
    ) -> Result<(), WorldFailure> {
        let dom = main_domain_key();
        let wire_key = main_wire_key();
        let remote_avail = self.ecu_b.sd.remote_service(now, wire_key).is_some();
        let link_ready = self.ecu_b.udp_ready && self.ecu_b.tcp_ready && self.ecu_b.sec_ready;
        if !(remote_avail && link_ready) {
            return Ok(());
        }
        if self.ecu_b.ledger.is_none() {
            let interest = self
                .ecu_b
                .registry
                .used_service_period(&dom, false)
                .unwrap_or(RemoteInterestPeriod(1));
            let sub_p = self
                .ecu_b
                .registry
                .service_subscription_period(&dom)
                .unwrap_or(SubscriptionPeriod(1));
            self.ecu_b.ledger = Some(ConsumerGroupLedger::new(interest, sub_p, false, 64 * 1024));
        }
        for &g in demanded_groups {
            let Some(&demand_period) = demand_periods.get(&g) else {
                continue;
            };
            if !self.ecu_b.sd.has_subscription(wire_key, g)
                && !self.ecu_b.sd.is_unsubscribing(wire_key, g)
            {
                let counter = self.ecu_b.sub_counter & 0x0f;
                self.ecu_b.sub_counter = self.ecu_b.sub_counter.wrapping_add(1) & 0x0f;
                let eps = vec![
                    OptionValue::ipv4(ipv4_octets(ECU_B_SD), self.notif_udp_port, false, false),
                    OptionValue::ipv4(ipv4_octets(ECU_B_SD), self.tcp_local_port, true, false),
                ];
                if let Ok(sd_gen) = self.ecu_b.sd.subscribe(
                    now,
                    wire_key,
                    g,
                    counter,
                    self.scenario.topology.sub_ttl_secs,
                    eps,
                    false,
                    &mut self.sampler_b,
                ) {
                    let st = self
                        .ecu_b
                        .sd
                        .subscription_attempt_state(wire_key, g, sd_gen);
                    let mut cactions = Vec::new();
                    if let Some(ledger) = &mut self.ecu_b.ledger {
                        self.oracle.register_group(g, sd_gen);
                        self.oracle.refresh_attempts(&self.ecu_b.sd, wire_key);
                        ledger.bind_dynamic_group(g, demand_period, sd_gen, st, &mut cactions);
                    }
                    self.apply_consumer_actions(now, cactions)?;
                }
            }
        }
        Ok(())
    }

    fn tick_and_flush_all_sd(&mut self, now: MonoTime) -> Result<(), WorldFailure> {
        let _ = self.ecu_a.sd.tick(now, &mut self.sampler_a);
        let _ = self.ecu_b.sd.tick(now, &mut self.sampler_b);
        let _ = self.ecu_c.sd.tick(now, &mut self.sampler_c);
        self.flush_sd_node(NodeId::EcuA)?;
        self.flush_sd_node(NodeId::EcuB)?;
        self.flush_sd_node(NodeId::EcuC)
    }

    fn flush_sd_node(&mut self, node: NodeId) -> Result<(), WorldFailure> {
        let now = self.now();
        loop {
            let attempt = match node {
                NodeId::EcuA => self.ecu_a.sd.prepare_transmit(now),
                NodeId::EcuB => self.ecu_b.sd.prepare_transmit(now),
                NodeId::EcuC => self.ecu_c.sd.prepare_transmit(now),
            };
            let Ok(Some(att)) = attempt else {
                break;
            };

            // Check pre-wire local send failure on ECU-A (distinct from post-send wire drop!).
            if node == NodeId::EcuA
                && let Some((rid, kind)) = self.match_fault(FaultTarget::LocalSdSendA)
            {
                match kind {
                    FaultKind::LocalSendWouldBlock => {
                        let _ = self.ecu_a.sd.complete_transmit(
                            att.id,
                            TransmitOutcome::WouldBlock,
                            now,
                        );
                        self.mark_fault_observed(rid);
                        self.record_trace(
                            "ecu-a",
                            format!("sd_tx:id={}", att.id.raw()),
                            "sd_local_would_block",
                            format!("fault_id={rid}"),
                        )?;
                        break;
                    }
                    FaultKind::LocalSendFailed => {
                        let _ = self.ecu_a.sd.complete_transmit(
                            att.id,
                            TransmitOutcome::Failed(TransmitErrorKind::Other),
                            now,
                        );
                        self.mark_fault_observed(rid);
                        self.record_trace(
                            "ecu-a",
                            format!("sd_tx:id={}", att.id.raw()),
                            "sd_local_send_failed",
                            format!("fault_id={rid}"),
                        )?;
                        continue;
                    }
                    _ => {}
                }
            }

            // Local send succeeds -> commit Sent BEFORE wire transit faults!
            let _ = match node {
                NodeId::EcuA => self
                    .ecu_a
                    .sd
                    .complete_transmit(att.id, TransmitOutcome::Sent, now),
                NodeId::EcuB => self
                    .ecu_b
                    .sd
                    .complete_transmit(att.id, TransmitOutcome::Sent, now),
                NodeId::EcuC => self
                    .ecu_c
                    .sd
                    .complete_transmit(att.id, TransmitOutcome::Sent, now),
            };
            self.sd_packets_sent += 1;

            // Inspect decoded real SD packet entries to match wire fault targets accurately.
            if let Some(ft) = classify_sd_packet(&att.bytes)
                && let Some((rid, fkind)) = self.match_fault(ft)
            {
                match fkind {
                    FaultKind::DropWire => {
                        if ft == FaultTarget::SdSubscribeAck {
                            self.sd_acks_dropped += 1;
                        }
                        self.mark_fault_observed(rid);
                        self.record_trace(
                            node.as_str(),
                            format!("sd_wire:target={}", ft.as_str()),
                            "sd_dropped_wire",
                            format!("fault_id={rid} bytes={}", att.bytes.len()),
                        )?;
                        continue;
                    }
                    FaultKind::DelayUs(extra) => {
                        self.mark_fault_observed(rid);
                        self.route_sd_datagram(node, att.target, att.bytes, extra)?;
                        continue;
                    }
                    _ => {}
                }
            }

            self.route_sd_datagram(node, att.target, att.bytes, 0)?;
        }
        Ok(())
    }

    fn route_sd_datagram(
        &mut self,
        from: NodeId,
        target: SocketAddr,
        bytes: Vec<u8>,
        extra_delay_us: u64,
    ) -> Result<(), WorldFailure> {
        let at = self
            .now()
            .saturating_add(MonoDuration::from_micros(500 + extra_delay_us));
        let (src, dest_node) = match from {
            NodeId::EcuA => (ECU_A_SD, NodeId::EcuB),
            NodeId::EcuB => (ECU_B_SD, NodeId::EcuA),
            // ECU-C is on isolated multicast/subnet — never delivered to ECU-A or ECU-B!
            NodeId::EcuC => return Ok(()),
        };
        let len = bytes.len();
        self.schedule_event(
            at,
            len,
            WorldEvent::SdDatagramDeliver {
                to: dest_node,
                source: src,
                destination: target.ip(),
                bytes,
            },
        )
    }

    pub(super) fn drain_sd_events(&mut self) -> Result<(), WorldFailure> {
        let now = self.now();
        self.drain_ecu_a_sd_events(now)?;
        self.drain_ecu_b_sd_events(now)
    }

    fn drain_ecu_a_sd_events(&mut self, now: MonoTime) -> Result<(), WorldFailure> {
        while let Some(ev) = self.ecu_a.sd.next_event() {
            let initial_reg = match ev {
                SdEvent::Subscribed {
                    registration,
                    initial: true,
                    ..
                } => Some((registration, false)),
                SdEvent::InitialValueRetry { registration, .. } => Some((registration, true)),
                _ => None,
            };
            if let Some((registration, retry)) = initial_reg {
                self.send_field_initial_value(now, registration, retry)?;
            }
        }
        Ok(())
    }

    fn send_field_initial_value(
        &mut self,
        now: MonoTime,
        registration: ProviderRegistration,
        retry: bool,
    ) -> Result<(), WorldFailure> {
        let planned = self.ecu_a.initial_tracker.take_dynamic_plan(
            registration.key,
            registration,
            &[EventKind::FieldNotifier.event_id()],
            retry,
        );
        if planned.is_empty() {
            return Ok(());
        }
        // Find the subscriber's actual advertised UDP port from `ecu_a.sd.subscribers`.
        let dest_port = self
            .ecu_a
            .sd
            .subscribers(now, registration.key, registration.group)
            .into_iter()
            .find(|(r, _)| *r == registration)
            .and_then(|(_, opts)| {
                opts.into_iter().find_map(|o| {
                    o.endpoint()
                        .ok()
                        .and_then(|(_, port, proto)| (proto == ip_protocol::UDP).then_some(port))
                })
            })
            .unwrap_or(self.notif_udp_port);

        let dom = main_domain_key();
        // Immediately send Field initial value using current cached tag!
        if let Some(tag) = self.ecu_a.field_cached_tag
            && self.ecu_a.registry.local_available(&dom)
            && self.ecu_a.udp_ready
            && self.ecu_a.sec_ready
        {
            // The value is fixed at publication. A later Setter may
            // commit while the initial sample is still in transit.
            self.oracle
                .check_field_value(self.step_index, now, "initial_at_send", Some(tag))
                .map_err(WorldFailure::Oracle)?;
            let init_payload = vec![tag; 24];
            let msg = Message {
                service_id: MAIN_SERVICE_ID,
                method_id: EventKind::FieldNotifier.event_id(),
                client_id: 0,
                session_id: self.ecu_a.next_notif_session,
                interface_version: MAIN_MAJOR,
                message_type: message_type::NOTIFICATION,
                return_code: return_code::OK,
                payload: Bytes::from(init_payload.clone()),
            };
            self.ecu_a.next_notif_session = if self.ecu_a.next_notif_session == u16::MAX {
                1
            } else {
                self.ecu_a.next_notif_session + 1
            };
            self.send_udp_message(
                NodeId::EcuA,
                NodeId::EcuB,
                SocketAddr::new(ECU_A_SD.ip(), ECU_A_UDP_PORT),
                dest_port,
                self.ecu_a.boot,
                None,
                &msg,
                Some(init_payload),
                0,
                true,
            )?;
        }
        Ok(())
    }

    fn drain_ecu_b_sd_events(&mut self, now: MonoTime) -> Result<(), WorldFailure> {
        let dom = main_domain_key();
        let empty = BTreeSet::new();
        let mut removed = Vec::new();
        let mut sactions = Vec::new();

        while let Some(ev) = self.ecu_b.sd.next_event() {
            match ev {
                SdEvent::PeerRestarted(peer) => {
                    if peer != ECU_A_SD {
                        continue;
                    }
                    self.invalidate_endpoints(now)?;
                    self.oracle.on_ecu_b_observed_reboot(self.ecu_a.boot);
                    let new_gen = self.tcp_conn_gen;
                    self.record_trace(
                        "ecu-b",
                        format!("peer={peer}"),
                        "sd_peer_restarted",
                        format!(
                            "new_tcp_gen={new_gen} udp_port={} notif_port={}",
                            self.udp.port, self.notif_udp_port
                        ),
                    )?;
                }
                SdEvent::Available(remote) => {
                    let _ = self.ecu_b.registry.discovered(
                        dom.clone(),
                        remote.minor,
                        true,
                        true,
                        &empty,
                        &empty,
                        &mut removed,
                        &mut sactions,
                    );
                    self.record_trace(
                        "ecu-b",
                        format!("svc=0x{:04x}", MAIN_SERVICE_ID),
                        "sd_service_available",
                        format!("minor={}", remote.minor),
                    )?;
                }
                SdEvent::Unavailable { cause, .. } => {
                    // PeerRestarted owns transport invalidation. This per-service
                    // event must never charge another socket for the same reboot.
                    self.ecu_b.ledger = None;
                    self.ecu_b.pending_sample_meta.clear();
                    self.oracle.clear_remote_bindings();
                    let _ = self.ecu_b.registry.discovered(
                        dom.clone(),
                        MAIN_MINOR,
                        false,
                        true,
                        &empty,
                        &empty,
                        &mut removed,
                        &mut sactions,
                    );
                    self.record_trace(
                        "ecu-b",
                        format!("svc=0x{:04x}", MAIN_SERVICE_ID),
                        "sd_service_unavailable",
                        format!("{cause:?}"),
                    )?;
                }
                SdEvent::Subscription {
                    group,
                    generation,
                    attempt,
                    state,
                    ..
                } => {
                    self.oracle
                        .observe_subscription(group, generation, attempt, &state);
                    let live_handles: BTreeSet<HandleId> =
                        self.ecu_b.subs.values().map(|&(_, h, _)| h).collect();
                    let mut cactions = Vec::new();
                    if let Some(ledger) = &mut self.ecu_b.ledger {
                        let applied = ledger.on_sd_subscription_state(
                            &self.ecu_b.event_members,
                            group,
                            generation,
                            attempt,
                            state.clone(),
                            &live_handles,
                            &mut cactions,
                        );
                        if applied {
                            self.apply_consumer_actions(now, cactions)?;
                        }
                    }
                    self.oracle
                        .check_dispatch(self.step_index, now)
                        .map_err(WorldFailure::Oracle)?;
                    self.record_trace(
                        "ecu-b",
                        format!(
                            "sd_sub:g={group}:gen={}:att={}",
                            generation.raw(),
                            attempt.raw()
                        ),
                        "sd_subscription_event",
                        format!("{state:?}"),
                    )?;
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn apply_consumer_actions(
        &mut self,
        now: MonoTime,
        cactions: Vec<ConsumerAction>,
    ) -> Result<(), WorldFailure> {
        let dom = main_domain_key();
        let mut sactions = Vec::new();
        for ca in cactions {
            match ca {
                ConsumerAction::SetStatus {
                    events,
                    state: sub_st,
                    recipients,
                } => {
                    self.ecu_b.registry.network_subscription_status(
                        &dom,
                        &events,
                        sub_st,
                        recipients.as_ref(),
                        &mut sactions,
                    );
                }
                ConsumerAction::DropPendingSamples { event_ids } => {
                    for ev_id in event_ids {
                        self.ecu_b.pending_sample_meta.remove(&ev_id);
                    }
                }
                ConsumerAction::FlushPendingSample {
                    event_id,
                    recipients,
                    cache_field: _,
                } => {
                    let meta = self.ecu_b.pending_sample_meta.remove(&event_id);
                    if let Some(ek) = event_kind_from_id(event_id) {
                        let labels: BTreeSet<u32> = self
                            .ecu_b
                            .subs
                            .iter()
                            .filter(|(_, (_, h, _))| recipients.contains(h))
                            .map(|(&l, _)| l)
                            .collect();
                        self.oracle
                            .check_flush(self.step_index, now, ek, &labels, meta.as_ref())
                            .map_err(WorldFailure::Oracle)?;
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }
}

fn classify_sd_packet(raw: &[u8]) -> Option<FaultTarget> {
    let msg = Message::decode(raw, raw.len().max(1400), Default::default()).ok()?;
    let pkt = Packet::decode(&msg, 256, 256).ok()?;
    for e in &pkt.entries {
        if e.ttl == 0 {
            continue;
        }
        match e.kind {
            entry_type::SUBSCRIBE_EVENTGROUP_ACK => return Some(FaultTarget::SdSubscribeAck),
            entry_type::SUBSCRIBE_EVENTGROUP => return Some(FaultTarget::SdSubscribe),
            entry_type::OFFER_SERVICE => return Some(FaultTarget::SdOffer),
            _ => {}
        }
    }
    None
}
