//! Canonical plain-text replay serialization and parser (`SOMEIPX_SIM_REPLAY_FILE`).

use super::{
    BudgetLimits, ConsumerSlot, DirectGrantMode, EventKind, FaultKind, FaultRule, FaultTarget,
    NodeId, ScenarioStep, SimAction, SimScenario, SimTransport, TopologySpec,
};
use crate::{TieOrder, parse_seed};
use std::fmt::Write as _;

impl SimScenario {
    /// Serialize to canonical plain-text format suitable for `SOMEIPX_SIM_REPLAY_FILE`.
    pub fn to_replay_text(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(&mut out, "SOMEIPX_SIM_SCENARIO_V1");
        let _ = writeln!(&mut out, "name {}", self.name);
        let _ = writeln!(&mut out, "seed 0x{:016x}", self.seed);
        let _ = writeln!(&mut out, "tie_order {}", self.tie_order.label());
        let _ = writeln!(
            &mut out,
            "topology offer_ttl={} cyclic_ms={} sub_ttl={} retry_ms={} retry_max={} direct={} dtls={}",
            self.topology.offer_ttl_secs,
            self.topology.cyclic_offer_ms,
            self.topology.sub_ttl_secs,
            self.topology.retry_delay_ms,
            self.topology.retry_max,
            self.topology.allow_local_direct,
            self.topology.dtls_enabled,
        );
        let _ = writeln!(
            &mut out,
            "budgets events={} inflight={} queue={} zero_steps={} trace={} tp_bytes={} tp_sess={} tp_ms={} tcp_bytes={} dtls_budget={}",
            self.budgets.max_events,
            self.budgets.max_in_flight_bytes,
            self.budgets.max_queue_len,
            self.budgets.max_zero_time_steps,
            self.budgets.max_trace_entries,
            self.budgets.tp_reassembly_bytes,
            self.budgets.tp_max_sessions,
            self.budgets.tp_timeout_ms,
            self.budgets.tcp_decoder_bytes,
            self.budgets.dtls_datagram_budget,
        );
        let delays = self
            .delay_samples_ms
            .iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let _ = writeln!(&mut out, "delays {delays}");
        for f in &self.faults {
            let _ = writeln!(
                &mut out,
                "fault id={} target={} occ={} max_hits={} kind={}",
                f.id,
                f.target.as_str(),
                f.occurrence,
                f.max_hits,
                f.kind.encode()
            );
        }
        for step in &self.steps {
            let _ = write!(&mut out, "step id={} ", step.action_id);
            write_action(&mut out, &step.action);
        }
        out
    }

    /// Parse a concrete scenario from canonical replay text, rejecting syntax errors
    /// and dangling relative references.
    pub fn from_replay_text(text: &str) -> Result<Self, String> {
        let mut lines = text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'));
        let header = lines
            .next()
            .ok_or_else(|| "empty replay scenario file".to_owned())?;
        if header != "SOMEIPX_SIM_SCENARIO_V1" {
            return Err(format!("invalid scenario header '{header}'"));
        }

        let mut scenario = Self {
            name: "replay".to_owned(),
            seed: 0,
            tie_order: TieOrder::Fifo,
            topology: TopologySpec::default(),
            budgets: BudgetLimits::default(),
            delay_samples_ms: vec![10],
            faults: Vec::new(),
            steps: Vec::new(),
        };

        for (line_idx, line) in lines.enumerate() {
            let line_no = line_idx + 2;
            let tokens: Vec<&str> = line.split_whitespace().collect();
            if tokens.is_empty() {
                continue;
            }
            parse_directive(&mut scenario, &tokens, line_no)?;
        }
        scenario.validate_references()?;
        Ok(scenario)
    }
}

fn write_action(out: &mut String, action: &SimAction) {
    match action {
        SimAction::AdvanceUs { delta_us } => {
            let _ = writeln!(out, "advance_us {delta_us}");
        }
        SimAction::StartProviders { with_p2 } => {
            let _ = writeln!(out, "start_providers with_p2={with_p2}");
        }
        SimAction::WithdrawP2 => {
            let _ = writeln!(out, "withdraw_p2");
        }
        SimAction::RestoreP2 => {
            let _ = writeln!(out, "restore_p2");
        }
        SimAction::SetDomainPaused { node, paused } => {
            let _ = writeln!(
                out,
                "set_domain_paused node={} paused={paused}",
                node.as_str()
            );
        }
        SimAction::SetLinkReadiness {
            node,
            tcp_ready,
            udp_ready,
            sec_ready,
        } => {
            let _ = writeln!(
                out,
                "set_link_readiness node={} tcp={tcp_ready} udp={udp_ready} sec={sec_ready}",
                node.as_str()
            );
        }
        SimAction::Subscribe {
            label,
            consumer,
            events,
        } => {
            let _ = writeln!(
                out,
                "subscribe label={label} consumer={} events={}",
                consumer.as_str(),
                EventKind::format_set(events)
            );
        }
        SimAction::Unsubscribe { label } => {
            let _ = writeln!(out, "unsubscribe label={label}");
        }
        SimAction::PublishEvent {
            event,
            payload_len,
            tag,
            extra_delay_us,
        } => {
            let _ = writeln!(
                out,
                "publish event={} len={payload_len} tag={tag} delay_us={extra_delay_us}",
                event.as_str()
            );
        }
        SimAction::FieldSetter {
            op_label,
            consumer,
            tag,
            succeed,
            complete_after_us,
        } => {
            let _ = writeln!(
                out,
                "field_setter op={op_label} consumer={} tag={tag} ok={succeed} after_us={complete_after_us}",
                consumer.as_str()
            );
        }
        SimAction::CallMethod {
            op_label,
            consumer,
            transport,
            fire_and_forget,
            payload_len,
            timeout_ms,
            use_direct,
            reply_rc,
            fine_shift_ns,
        } => {
            let _ = writeln!(
                out,
                "call op={op_label} consumer={} transport={} ff={fire_and_forget} len={payload_len} timeout_ms={timeout_ms} direct={use_direct} rc={reply_rc} fine_shift={fine_shift_ns}",
                consumer.as_str(),
                transport.as_str()
            );
        }
        SimAction::CancelCall { op_label } => {
            let _ = writeln!(out, "cancel_call op={op_label}");
        }
        SimAction::RestartNode { node } => {
            let _ = writeln!(out, "restart node={}", node.as_str());
        }
        SimAction::IsolatedDomainPulse { payload_len } => {
            let _ = writeln!(out, "isolated_pulse len={payload_len}");
        }
        SimAction::SimultaneousRace {
            op_label,
            timeout_ms,
        } => {
            let _ = writeln!(
                out,
                "simultaneous_race op={op_label} timeout_ms={timeout_ms}"
            );
        }
        SimAction::UpdateEffectiveGroups {
            mode,
            reject_budget,
        } => {
            let _ = writeln!(
                out,
                "update_effective_groups mode={mode} reject={reject_budget}"
            );
        }
        SimAction::FieldGet {
            op_label,
            consumer,
            timeout_ms,
        } => {
            let _ = writeln!(
                out,
                "field_get op={op_label} consumer={} timeout_ms={timeout_ms}",
                consumer.as_str()
            );
        }
        SimAction::StartDirectProvider { mode } => {
            let _ = writeln!(out, "start_direct_provider mode={}", mode.as_str());
        }
        SimAction::CallDirect {
            op_label,
            fire_and_forget,
            payload_len,
            timeout_ms,
            reply_rc,
        } => {
            let _ = writeln!(
                out,
                "call_direct op={op_label} ff={fire_and_forget} len={payload_len} timeout_ms={timeout_ms} rc={reply_rc}"
            );
        }
        SimAction::AddDirectCoProvider => {
            let _ = writeln!(out, "add_direct_coprovider");
        }
        SimAction::DirectControl { hard_revoke } => {
            let _ = writeln!(out, "direct_control hard={hard_revoke}");
        }
        SimAction::NoopNoise { tag } => {
            let _ = writeln!(out, "noop tag={tag}");
        }
    }
}

fn parse_directive(
    scenario: &mut SimScenario,
    tokens: &[&str],
    line_no: usize,
) -> Result<(), String> {
    match tokens[0] {
        "name" => {
            scenario.name = tokens
                .get(1)
                .ok_or_else(|| format!("line {line_no}: missing name"))?
                .to_string();
        }
        "seed" => {
            let raw = tokens
                .get(1)
                .ok_or_else(|| format!("line {line_no}: missing seed"))?;
            scenario.seed = parse_seed(raw)?;
        }
        "tie_order" => {
            let raw = tokens
                .get(1)
                .ok_or_else(|| format!("line {line_no}: missing tie_order"))?;
            scenario.tie_order = TieOrder::parse(raw)?;
        }
        "topology" => parse_topology_tokens(&mut scenario.topology, &tokens[1..], line_no)?,
        "budgets" => parse_budget_tokens(&mut scenario.budgets, &tokens[1..], line_no)?,
        "delays" => {
            scenario.delay_samples_ms.clear();
            if let Some(raw) = tokens.get(1) {
                for part in raw.split(',').filter(|p| !p.is_empty()) {
                    scenario
                        .delay_samples_ms
                        .push(parse_num(part, "delay_sample")?);
                }
            }
            if scenario.delay_samples_ms.is_empty() {
                scenario.delay_samples_ms.push(10);
            }
        }
        "fault" => scenario
            .faults
            .push(parse_fault_tokens(&tokens[1..], line_no)?),
        "step" => {
            if tokens.len() < 3 {
                return Err(format!("line {line_no}: truncated step"));
            }
            let (id_k, id_v) = split_kv(tokens[1], line_no)?;
            if id_k != "id" {
                return Err(format!("line {line_no}: expected id=..."));
            }
            let action_id: u64 = parse_num(id_v, "id")?;
            let action = parse_action(tokens[2], &tokens[3..], line_no)?;
            scenario.steps.push(ScenarioStep { action_id, action });
        }
        other => return Err(format!("line {line_no}: unknown directive '{other}'")),
    }
    Ok(())
}

fn parse_topology_tokens(
    topology: &mut TopologySpec,
    tokens: &[&str],
    line_no: usize,
) -> Result<(), String> {
    for kv in tokens {
        let (k, v) = split_kv(kv, line_no)?;
        match k {
            "offer_ttl" => topology.offer_ttl_secs = parse_num(v, k)?,
            "cyclic_ms" => topology.cyclic_offer_ms = parse_num(v, k)?,
            "sub_ttl" => topology.sub_ttl_secs = parse_num(v, k)?,
            "retry_ms" => topology.retry_delay_ms = parse_num(v, k)?,
            "retry_max" => topology.retry_max = parse_num(v, k)?,
            "direct" => topology.allow_local_direct = parse_bool(v, k)?,
            "dtls" => topology.dtls_enabled = parse_bool(v, k)?,
            _ => return Err(format!("line {line_no}: unknown topology key '{k}'")),
        }
    }
    Ok(())
}

fn parse_budget_tokens(
    budgets: &mut BudgetLimits,
    tokens: &[&str],
    line_no: usize,
) -> Result<(), String> {
    for kv in tokens {
        let (k, v) = split_kv(kv, line_no)?;
        match k {
            "events" => budgets.max_events = parse_num(v, k)?,
            "inflight" => budgets.max_in_flight_bytes = parse_num(v, k)?,
            "queue" => budgets.max_queue_len = parse_num(v, k)?,
            "zero_steps" => budgets.max_zero_time_steps = parse_num(v, k)?,
            "trace" => budgets.max_trace_entries = parse_num(v, k)?,
            "tp_bytes" => budgets.tp_reassembly_bytes = parse_num(v, k)?,
            "tp_sess" => budgets.tp_max_sessions = parse_num(v, k)?,
            "tp_ms" => budgets.tp_timeout_ms = parse_num(v, k)?,
            "tcp_bytes" => budgets.tcp_decoder_bytes = parse_num(v, k)?,
            "dtls_budget" => budgets.dtls_datagram_budget = parse_num(v, k)?,
            _ => return Err(format!("line {line_no}: unknown budget key '{k}'")),
        }
    }
    Ok(())
}

fn parse_fault_tokens(tokens: &[&str], line_no: usize) -> Result<FaultRule, String> {
    let mut id = 0u32;
    let mut target = None;
    let mut occurrence = 1u32;
    let mut max_hits = 1u32;
    let mut kind = None;
    for kv in tokens {
        let (k, v) = split_kv(kv, line_no)?;
        match k {
            "id" => id = parse_num(v, k)?,
            "target" => target = Some(FaultTarget::parse(v)?),
            "occ" => occurrence = parse_num(v, k)?,
            "max_hits" => max_hits = parse_num(v, k)?,
            "kind" => kind = Some(FaultKind::parse(v)?),
            _ => return Err(format!("line {line_no}: unknown fault key '{k}'")),
        }
    }
    Ok(FaultRule {
        id,
        target: target.ok_or_else(|| format!("line {line_no}: missing fault target"))?,
        occurrence,
        max_hits,
        kind: kind.ok_or_else(|| format!("line {line_no}: missing fault kind"))?,
    })
}

fn split_kv(token: &str, line_no: usize) -> Result<(&str, &str), String> {
    token
        .split_once('=')
        .ok_or_else(|| format!("line {line_no}: expected key=value, got '{token}'"))
}

fn parse_num<T: std::str::FromStr>(v: &str, name: &str) -> Result<T, String>
where
    T::Err: std::fmt::Display,
{
    v.parse::<T>()
        .map_err(|e| format!("invalid {name} '{v}': {e}"))
}

fn parse_bool(v: &str, name: &str) -> Result<bool, String> {
    match v {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(format!("invalid bool {name}='{v}'")),
    }
}

fn parse_single_kv<'a>(
    args: &'a [&'a str],
    expected_key: &str,
    action_name: &str,
    line_no: usize,
) -> Result<&'a str, String> {
    let (k, v) = split_kv(
        args.first()
            .ok_or_else(|| format!("line {line_no}: missing {action_name} {expected_key}"))?,
        line_no,
    )?;
    if k != expected_key {
        return Err(format!("line {line_no}: expected {expected_key}=..."));
    }
    Ok(v)
}

fn parse_action(kind: &str, args: &[&str], line_no: usize) -> Result<SimAction, String> {
    match kind {
        "advance_us" => {
            let v = args
                .first()
                .ok_or_else(|| format!("line {line_no}: missing advance_us delta"))?;
            Ok(SimAction::AdvanceUs {
                delta_us: parse_num(v, "delta_us")?,
            })
        }
        "start_providers" => {
            let mut with_p2 = true;
            for kv in args {
                let (k, v) = split_kv(kv, line_no)?;
                if k == "with_p2" {
                    with_p2 = parse_bool(v, k)?;
                } else {
                    return Err(format!("line {line_no}: unknown start_providers key '{k}'"));
                }
            }
            Ok(SimAction::StartProviders { with_p2 })
        }
        "withdraw_p2" => Ok(SimAction::WithdrawP2),
        "restore_p2" => Ok(SimAction::RestoreP2),
        "set_domain_paused" => parse_set_domain_paused(args, line_no),
        "set_link_readiness" => parse_set_link_readiness(args, line_no),
        "subscribe" => parse_subscribe_action(args, line_no),
        "unsubscribe" => Ok(SimAction::Unsubscribe {
            label: parse_num(
                parse_single_kv(args, "label", "unsubscribe", line_no)?,
                "label",
            )?,
        }),
        "publish" => parse_publish_action(args, line_no),
        "field_setter" => parse_field_setter_action(args, line_no),
        "call" => parse_call_action(args, line_no),
        "cancel_call" => Ok(SimAction::CancelCall {
            op_label: parse_num(parse_single_kv(args, "op", "cancel_call", line_no)?, "op")?,
        }),
        "restart" => Ok(SimAction::RestartNode {
            node: NodeId::parse(parse_single_kv(args, "node", "restart", line_no)?)?,
        }),
        "isolated_pulse" => Ok(SimAction::IsolatedDomainPulse {
            payload_len: parse_num(
                parse_single_kv(args, "len", "isolated_pulse", line_no)?,
                "len",
            )?,
        }),
        "simultaneous_race" => parse_simultaneous_race_action(args, line_no),
        "update_effective_groups" => parse_update_effective_groups_action(args, line_no),
        "field_get" => parse_field_get_action(args, line_no),
        "start_direct_provider" => {
            let mut mode = DirectGrantMode::Mixed;
            for kv in args {
                let (k, v) = split_kv(kv, line_no)?;
                if k == "mode" {
                    mode = DirectGrantMode::parse(v)?;
                } else {
                    return Err(format!(
                        "line {line_no}: unknown start_direct_provider key '{k}'"
                    ));
                }
            }
            Ok(SimAction::StartDirectProvider { mode })
        }
        "call_direct" => parse_call_direct_action(args, line_no),
        "add_direct_coprovider" => Ok(SimAction::AddDirectCoProvider),
        "direct_control" => {
            let mut hard_revoke = false;
            for kv in args {
                let (k, v) = split_kv(kv, line_no)?;
                if k == "hard" {
                    hard_revoke = parse_bool(v, k)?;
                } else {
                    return Err(format!("line {line_no}: unknown key '{k}'"));
                }
            }
            Ok(SimAction::DirectControl { hard_revoke })
        }
        "noop" => Ok(SimAction::NoopNoise {
            tag: parse_num(parse_single_kv(args, "tag", "noop", line_no)?, "tag")?,
        }),
        other => Err(format!("line {line_no}: unknown step action '{other}'")),
    }
}

fn parse_set_domain_paused(args: &[&str], line_no: usize) -> Result<SimAction, String> {
    let mut node = NodeId::EcuA;
    let mut paused = false;
    for kv in args {
        let (k, v) = split_kv(kv, line_no)?;
        match k {
            "node" => node = NodeId::parse(v)?,
            "paused" => paused = parse_bool(v, k)?,
            _ => return Err(format!("line {line_no}: unknown key '{k}'")),
        }
    }
    Ok(SimAction::SetDomainPaused { node, paused })
}

fn parse_set_link_readiness(args: &[&str], line_no: usize) -> Result<SimAction, String> {
    let mut node = NodeId::EcuB;
    let mut tcp_ready = true;
    let mut udp_ready = true;
    let mut sec_ready = true;
    for kv in args {
        let (k, v) = split_kv(kv, line_no)?;
        match k {
            "node" => node = NodeId::parse(v)?,
            "tcp" => tcp_ready = parse_bool(v, k)?,
            "udp" => udp_ready = parse_bool(v, k)?,
            "sec" => sec_ready = parse_bool(v, k)?,
            _ => return Err(format!("line {line_no}: unknown key '{k}'")),
        }
    }
    Ok(SimAction::SetLinkReadiness {
        node,
        tcp_ready,
        udp_ready,
        sec_ready,
    })
}

fn parse_subscribe_action(args: &[&str], line_no: usize) -> Result<SimAction, String> {
    let mut label = None;
    let mut consumer = None;
    let mut events = Vec::new();
    for kv in args {
        let (k, v) = split_kv(kv, line_no)?;
        match k {
            "label" => label = Some(parse_num(v, k)?),
            "consumer" => consumer = Some(ConsumerSlot::parse(v)?),
            "events" => events = EventKind::parse_set(v)?,
            _ => return Err(format!("line {line_no}: unknown subscribe key '{k}'")),
        }
    }
    Ok(SimAction::Subscribe {
        label: label.ok_or_else(|| format!("line {line_no}: missing label"))?,
        consumer: consumer.ok_or_else(|| format!("line {line_no}: missing consumer"))?,
        events,
    })
}

fn parse_publish_action(args: &[&str], line_no: usize) -> Result<SimAction, String> {
    let mut event = None;
    let mut payload_len = 0usize;
    let mut tag = 0u8;
    let mut extra_delay_us = 0u64;
    for kv in args {
        let (k, v) = split_kv(kv, line_no)?;
        match k {
            "event" => event = Some(EventKind::parse(v)?),
            "len" => payload_len = parse_num(v, k)?,
            "tag" => tag = parse_num(v, k)?,
            "delay_us" => extra_delay_us = parse_num(v, k)?,
            _ => return Err(format!("line {line_no}: unknown publish key '{k}'")),
        }
    }
    Ok(SimAction::PublishEvent {
        event: event.ok_or_else(|| format!("line {line_no}: missing event"))?,
        payload_len,
        tag,
        extra_delay_us,
    })
}

fn parse_field_setter_action(args: &[&str], line_no: usize) -> Result<SimAction, String> {
    let mut op_label = None;
    let mut consumer = None;
    let mut tag = 0u8;
    let mut succeed = true;
    let mut complete_after_us = 0u64;
    for kv in args {
        let (k, v) = split_kv(kv, line_no)?;
        match k {
            "op" => op_label = Some(parse_num(v, k)?),
            "consumer" => consumer = Some(ConsumerSlot::parse(v)?),
            "tag" => tag = parse_num(v, k)?,
            "ok" => succeed = parse_bool(v, k)?,
            "after_us" => complete_after_us = parse_num(v, k)?,
            _ => return Err(format!("line {line_no}: unknown field_setter key '{k}'")),
        }
    }
    Ok(SimAction::FieldSetter {
        op_label: op_label.ok_or_else(|| format!("line {line_no}: missing op"))?,
        consumer: consumer.ok_or_else(|| format!("line {line_no}: missing consumer"))?,
        tag,
        succeed,
        complete_after_us,
    })
}

fn parse_call_action(args: &[&str], line_no: usize) -> Result<SimAction, String> {
    let mut op_label = None;
    let mut consumer = None;
    let mut transport = SimTransport::Udp;
    let mut fire_and_forget = false;
    let mut payload_len = 0usize;
    let mut timeout_ms = 500u64;
    let mut use_direct = false;
    let mut reply_rc = 0u8;
    let mut fine_shift_ns = 0i32;
    for kv in args {
        let (k, v) = split_kv(kv, line_no)?;
        match k {
            "op" => op_label = Some(parse_num(v, k)?),
            "consumer" => consumer = Some(ConsumerSlot::parse(v)?),
            "transport" => transport = SimTransport::parse(v)?,
            "ff" => fire_and_forget = parse_bool(v, k)?,
            "len" => payload_len = parse_num(v, k)?,
            "timeout_ms" => timeout_ms = parse_num(v, k)?,
            "direct" => use_direct = parse_bool(v, k)?,
            "rc" => reply_rc = parse_num(v, k)?,
            "fine_shift" => fine_shift_ns = parse_num(v, k)?,
            _ => return Err(format!("line {line_no}: unknown call key '{k}'")),
        }
    }
    Ok(SimAction::CallMethod {
        op_label: op_label.ok_or_else(|| format!("line {line_no}: missing op"))?,
        consumer: consumer.ok_or_else(|| format!("line {line_no}: missing consumer"))?,
        transport,
        fire_and_forget,
        payload_len,
        timeout_ms,
        use_direct,
        reply_rc,
        fine_shift_ns,
    })
}

fn parse_simultaneous_race_action(args: &[&str], line_no: usize) -> Result<SimAction, String> {
    let mut op_label = None;
    let mut timeout_ms = 50u64;
    for kv in args {
        let (k, v) = split_kv(kv, line_no)?;
        match k {
            "op" => op_label = Some(parse_num(v, k)?),
            "timeout_ms" => timeout_ms = parse_num(v, k)?,
            _ => return Err(format!("line {line_no}: unknown key '{k}'")),
        }
    }
    Ok(SimAction::SimultaneousRace {
        op_label: op_label.ok_or_else(|| format!("line {line_no}: missing op"))?,
        timeout_ms,
    })
}

fn parse_update_effective_groups_action(
    args: &[&str],
    line_no: usize,
) -> Result<SimAction, String> {
    let mut mode = 0u8;
    let mut reject_budget = false;
    for kv in args {
        let (k, v) = split_kv(kv, line_no)?;
        match k {
            "mode" => mode = parse_num(v, k)?,
            "reject" => reject_budget = parse_bool(v, k)?,
            _ => return Err(format!("line {line_no}: unknown key '{k}'")),
        }
    }
    Ok(SimAction::UpdateEffectiveGroups {
        mode,
        reject_budget,
    })
}

fn parse_field_get_action(args: &[&str], line_no: usize) -> Result<SimAction, String> {
    let mut op_label = None;
    let mut consumer = None;
    let mut timeout_ms = 500u64;
    for kv in args {
        let (k, v) = split_kv(kv, line_no)?;
        match k {
            "op" => op_label = Some(parse_num(v, k)?),
            "consumer" => consumer = Some(ConsumerSlot::parse(v)?),
            "timeout_ms" => timeout_ms = parse_num(v, k)?,
            _ => return Err(format!("line {line_no}: unknown field_get key '{k}'")),
        }
    }
    Ok(SimAction::FieldGet {
        op_label: op_label.ok_or_else(|| format!("line {line_no}: missing op"))?,
        consumer: consumer.ok_or_else(|| format!("line {line_no}: missing consumer"))?,
        timeout_ms,
    })
}

fn parse_call_direct_action(args: &[&str], line_no: usize) -> Result<SimAction, String> {
    let mut op_label = None;
    let mut fire_and_forget = false;
    let mut payload_len = 0usize;
    let mut timeout_ms = 500u64;
    let mut reply_rc = 0u8;
    for kv in args {
        let (k, v) = split_kv(kv, line_no)?;
        match k {
            "op" => op_label = Some(parse_num(v, k)?),
            "ff" => fire_and_forget = parse_bool(v, k)?,
            "len" => payload_len = parse_num(v, k)?,
            "timeout_ms" => timeout_ms = parse_num(v, k)?,
            "rc" => reply_rc = parse_num(v, k)?,
            _ => return Err(format!("line {line_no}: unknown call_direct key '{k}'")),
        }
    }
    Ok(SimAction::CallDirect {
        op_label: op_label.ok_or_else(|| format!("line {line_no}: missing op"))?,
        fire_and_forget,
        payload_len,
        timeout_ms,
        reply_rc,
    })
}
