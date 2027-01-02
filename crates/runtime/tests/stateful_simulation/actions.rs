use super::*;

impl SimWorld {
    pub(super) fn attach_app_with_kind(
        &mut self,
        kind: AppKind,
        with_peer_identity: bool,
        rng: &mut Prng,
    ) {
        if self.apps.len() >= 14 {
            return;
        }
        let seq = self.next_app_seq;
        self.next_app_seq += 1;
        let (tx, rx) = runtime_channel(256);
        let name = format!("sim-app-{seq}");
        let attached = match kind {
            AppKind::SoleProvider { domain_idx } => self.runtime.attach_configured(
                name,
                tx,
                &self.contracts.sole_provider_docs[domain_idx],
            ),
            AppKind::CollabProviderA { domain_idx } => {
                self.runtime
                    .attach_configured(name, tx, &self.contracts.collab_a_docs[domain_idx])
            }
            AppKind::CollabProviderB { domain_idx } => {
                self.runtime
                    .attach_configured(name, tx, &self.contracts.collab_b_docs[domain_idx])
            }
            AppKind::Consumer => {
                self.runtime
                    .attach_configured(name, tx, &self.contracts.consumer_doc)
            }
            AppKind::DynamicLocal => self.runtime.attach(name, tx),
        };
        if let Ok(handle) = attached {
            if with_peer_identity {
                self.runtime
                    .set_peer_identity(&handle, Self::peer_identity(seq));
            }
            let mut app = AppState {
                handle,
                rx,
                kind,
                next_op_id: 1,
                provide_handles: Vec::new(),
                method_handles: Vec::new(),
                event_handles: Vec::new(),
                field_handles: Vec::new(),
                find_handles: Vec::new(),
                use_handles: Vec::new(),
                token_handles: Vec::new(),
                sub_handles: Vec::new(),
                direct_grants: HashMap::new(),
                invocations: Vec::new(),
                in_flight_calls: BTreeSet::new(),
                notifications_received: 0,
            };
            if matches!(kind, AppKind::Consumer) && rng.bool_pct(30) {
                let _ = Self::exec_sync(
                    &self.runtime,
                    &mut app,
                    &mut self.ledger,
                    Command::RequireServiceTokens,
                );
            }
            self.apps.push(app);
        }
    }

    pub(super) fn attach_random_app(&mut self, rng: &mut Prng) {
        let dom_idx = rng.range(self.contracts.domains.len());
        let kind = match rng.range(5) {
            0 => AppKind::SoleProvider {
                domain_idx: dom_idx,
            },
            1 => AppKind::CollabProviderA {
                domain_idx: dom_idx,
            },
            2 => AppKind::CollabProviderB {
                domain_idx: dom_idx,
            },
            3 => AppKind::Consumer,
            _ => AppKind::DynamicLocal,
        };
        let with_identity = rng.bool_pct(90);
        self.attach_app_with_kind(kind, with_identity, rng);
    }

    pub(super) fn disconnect_random_app(&mut self, rng: &mut Prng) {
        if self.apps.is_empty() {
            return;
        }
        let idx = rng.range(self.apps.len());
        let mut removed = self.apps.swap_remove(idx);
        let sid = removed.handle.id();
        if rng.bool_pct(25) {
            // Graceful Command::Close via control plane.
            let op = removed.next_op();
            Self::send_command(&self.runtime, &removed.handle, op, Command::Close);
        } else {
            let reason = if rng.bool_pct(50) {
                TerminationReason::ControlDisconnect
            } else {
                TerminationReason::GracefulShutdown
            };
            self.runtime.disconnect_with_reason(&removed.handle, reason);
        }
        while let Ok(msg) = removed.rx.try_recv() {
            if let ServerMessage::Result { id, result } = msg {
                self.ledger.record_result(sid, id, result);
            }
        }
        self.ledger.mark_caller_disconnected(sid);
    }

    pub(super) fn provider_step(&mut self, rng: &mut Prng) {
        if self.apps.is_empty() {
            self.attach_random_app(rng);
            return;
        }
        let idx = rng.range(self.apps.len());
        let kind = self.apps[idx].kind;
        match kind {
            AppKind::SoleProvider { domain_idx } => {
                let svc = self.contracts.sole_services[domain_idx].clone();
                match rng.range(7) {
                    0 => {
                        // Complete all required sole-provider capabilities in one turn so
                        // local DirectAttach grants are regularly established and stressed.
                        for method in [METHOD_RR_1, METHOD_FF_2] {
                            if let Some(Ok(Reply::Handle { handle })) = Self::exec_sync(
                                &self.runtime,
                                &mut self.apps[idx],
                                &mut self.ledger,
                                Command::RegisterMethod {
                                    service: svc.clone(),
                                    method,
                                },
                            ) {
                                self.apps[idx]
                                    .method_handles
                                    .push((svc.clone(), method, handle));
                            }
                        }
                        if let Some(Ok(Reply::Handle { handle })) = Self::exec_sync(
                            &self.runtime,
                            &mut self.apps[idx],
                            &mut self.ledger,
                            Command::RegisterEvent {
                                service: svc.clone(),
                                event: EVENT_1,
                            },
                        ) {
                            self.apps[idx]
                                .event_handles
                                .push((svc.clone(), EVENT_1, handle));
                        }
                        if let Some(Ok(Reply::Handle { handle })) = Self::exec_sync(
                            &self.runtime,
                            &mut self.apps[idx],
                            &mut self.ledger,
                            Command::RegisterField {
                                service: svc.clone(),
                                field: FIELD_ID_1,
                                getter: Some(FIELD_GETTER),
                                setter: Some(FIELD_SETTER),
                                notifier: Some(FIELD_NOTIFIER),
                                initial: Some(Payload::from(vec![0x42, 0x11])),
                                initial_wire_prefix: None,
                            },
                        ) {
                            self.apps[idx]
                                .field_handles
                                .push((svc.clone(), FIELD_ID_1, handle));
                        }
                        if let Some(Ok(Reply::Handle { handle })) = Self::exec_sync(
                            &self.runtime,
                            &mut self.apps[idx],
                            &mut self.ledger,
                            Command::Provide {
                                service: svc.clone(),
                            },
                        ) {
                            self.apps[idx].provide_handles.push((svc, handle));
                        }
                    }
                    1 => {
                        let method = if rng.bool_pct(65) {
                            METHOD_RR_1
                        } else {
                            METHOD_FF_2
                        };
                        if let Some(Ok(Reply::Handle { handle })) = Self::exec_sync(
                            &self.runtime,
                            &mut self.apps[idx],
                            &mut self.ledger,
                            Command::RegisterMethod {
                                service: svc.clone(),
                                method,
                            },
                        ) {
                            self.apps[idx].method_handles.push((svc, method, handle));
                        }
                    }
                    2 => {
                        if let Some(Ok(Reply::Handle { handle })) = Self::exec_sync(
                            &self.runtime,
                            &mut self.apps[idx],
                            &mut self.ledger,
                            Command::RegisterEvent {
                                service: svc.clone(),
                                event: EVENT_1,
                            },
                        ) {
                            self.apps[idx].event_handles.push((svc, EVENT_1, handle));
                        }
                    }
                    3 => {
                        let initial = rng.bool_pct(85).then(|| Payload::from(vec![0x42, 0x11]));
                        if let Some(Ok(Reply::Handle { handle })) = Self::exec_sync(
                            &self.runtime,
                            &mut self.apps[idx],
                            &mut self.ledger,
                            Command::RegisterField {
                                service: svc.clone(),
                                field: FIELD_ID_1,
                                getter: Some(FIELD_GETTER),
                                setter: Some(FIELD_SETTER),
                                notifier: Some(FIELD_NOTIFIER),
                                initial,
                                initial_wire_prefix: None,
                            },
                        ) {
                            self.apps[idx].field_handles.push((svc, FIELD_ID_1, handle));
                        }
                    }
                    4 => {
                        if let Some(Ok(Reply::Handle { handle })) = Self::exec_sync(
                            &self.runtime,
                            &mut self.apps[idx],
                            &mut self.ledger,
                            Command::Provide {
                                service: svc.clone(),
                            },
                        ) {
                            self.apps[idx].provide_handles.push((svc, handle));
                        }
                    }
                    5 => {
                        if !self.apps[idx].field_handles.is_empty() {
                            let f_idx = rng.range(self.apps[idx].field_handles.len());
                            let handle = self.apps[idx].field_handles[f_idx].2;
                            let notify = rng.bool_pct(70);
                            let byte = (rng.next_u64() & 0xff) as u8;
                            let _ = Self::exec_sync(
                                &self.runtime,
                                &mut self.apps[idx],
                                &mut self.ledger,
                                Command::UpdateField {
                                    handle,
                                    payload: Payload::from(vec![byte; 4]),
                                    notify,
                                    wire_prefix: None,
                                },
                            );
                        }
                    }
                    _ => self.release_provider_capability(idx, rng),
                }
            }
            AppKind::CollabProviderA { domain_idx } => {
                let svc = self.contracts.collab_services[domain_idx].clone();
                match rng.range(4) {
                    0 => {
                        if let Some(Ok(Reply::Handle { handle })) = Self::exec_sync(
                            &self.runtime,
                            &mut self.apps[idx],
                            &mut self.ledger,
                            Command::RegisterMethod {
                                service: svc.clone(),
                                method: METHOD_RR_1,
                            },
                        ) {
                            self.apps[idx]
                                .method_handles
                                .push((svc, METHOD_RR_1, handle));
                        }
                    }
                    1 => {
                        if let Some(Ok(Reply::Handle { handle })) = Self::exec_sync(
                            &self.runtime,
                            &mut self.apps[idx],
                            &mut self.ledger,
                            Command::RegisterEvent {
                                service: svc.clone(),
                                event: EVENT_1,
                            },
                        ) {
                            self.apps[idx].event_handles.push((svc, EVENT_1, handle));
                        }
                    }
                    2 => {
                        if let Some(Ok(Reply::Handle { handle })) = Self::exec_sync(
                            &self.runtime,
                            &mut self.apps[idx],
                            &mut self.ledger,
                            Command::Provide {
                                service: svc.clone(),
                            },
                        ) {
                            self.apps[idx].provide_handles.push((svc, handle));
                        }
                    }
                    _ => self.release_provider_capability(idx, rng),
                }
            }
            AppKind::CollabProviderB { domain_idx } => {
                let svc = self.contracts.collab_services[domain_idx].clone();
                match rng.range(5) {
                    0 => {
                        if let Some(Ok(Reply::Handle { handle })) = Self::exec_sync(
                            &self.runtime,
                            &mut self.apps[idx],
                            &mut self.ledger,
                            Command::RegisterMethod {
                                service: svc.clone(),
                                method: METHOD_RR_3,
                            },
                        ) {
                            self.apps[idx]
                                .method_handles
                                .push((svc, METHOD_RR_3, handle));
                        }
                    }
                    1 => {
                        let initial = rng.bool_pct(70).then(|| Payload::from(vec![0x99, 0x77]));
                        if let Some(Ok(Reply::Handle { handle })) = Self::exec_sync(
                            &self.runtime,
                            &mut self.apps[idx],
                            &mut self.ledger,
                            Command::RegisterField {
                                service: svc.clone(),
                                field: FIELD_ID_1,
                                getter: Some(FIELD_GETTER),
                                setter: Some(FIELD_SETTER),
                                notifier: Some(FIELD_NOTIFIER),
                                initial,
                                initial_wire_prefix: None,
                            },
                        ) {
                            self.apps[idx].field_handles.push((svc, FIELD_ID_1, handle));
                        }
                    }
                    2 => {
                        if let Some(Ok(Reply::Handle { handle })) = Self::exec_sync(
                            &self.runtime,
                            &mut self.apps[idx],
                            &mut self.ledger,
                            Command::Provide {
                                service: svc.clone(),
                            },
                        ) {
                            self.apps[idx].provide_handles.push((svc, handle));
                        }
                    }
                    3 => {
                        if !self.apps[idx].field_handles.is_empty() {
                            let f_idx = rng.range(self.apps[idx].field_handles.len());
                            let handle = self.apps[idx].field_handles[f_idx].2;
                            let _ = Self::exec_sync(
                                &self.runtime,
                                &mut self.apps[idx],
                                &mut self.ledger,
                                Command::UpdateField {
                                    handle,
                                    payload: Payload::from(vec![0x55; 3]),
                                    notify: rng.bool_pct(80),
                                    wire_prefix: None,
                                },
                            );
                        }
                    }
                    _ => self.release_provider_capability(idx, rng),
                }
            }
            AppKind::DynamicLocal => {
                let dom_idx = rng.range(self.contracts.domains.len());
                // Occasionally join a sole service to force automatic collaborative revocation
                // of active DirectGrants; primarily target collaborative services.
                let svc = if rng.bool_pct(15) {
                    self.contracts.sole_services[dom_idx].clone()
                } else {
                    self.contracts.collab_services[dom_idx].clone()
                };
                match rng.range(3) {
                    0 => {
                        if let Some(Ok(Reply::Handle { handle })) = Self::exec_sync(
                            &self.runtime,
                            &mut self.apps[idx],
                            &mut self.ledger,
                            Command::Provide {
                                service: svc.clone(),
                            },
                        ) {
                            self.apps[idx].provide_handles.push((svc, handle));
                        }
                    }
                    1 => {
                        let m = [METHOD_RR_1, METHOD_FF_2, METHOD_RR_3][rng.range(3)];
                        if let Some(Ok(Reply::Handle { handle })) = Self::exec_sync(
                            &self.runtime,
                            &mut self.apps[idx],
                            &mut self.ledger,
                            Command::RegisterMethod {
                                service: svc.clone(),
                                method: m,
                            },
                        ) {
                            self.apps[idx].method_handles.push((svc, m, handle));
                        }
                    }
                    _ => self.release_provider_capability(idx, rng),
                }
            }
            AppKind::Consumer => self.consumer_step(rng),
        }
    }

    pub(super) fn release_provider_capability(&mut self, idx: usize, rng: &mut Prng) {
        let app = &mut self.apps[idx];
        let handle = match rng.range(4) {
            0 if !app.provide_handles.is_empty() => {
                let i = rng.range(app.provide_handles.len());
                Some(app.provide_handles.swap_remove(i).1)
            }
            1 if !app.method_handles.is_empty() => {
                let i = rng.range(app.method_handles.len());
                Some(app.method_handles.swap_remove(i).2)
            }
            2 if !app.event_handles.is_empty() => {
                let i = rng.range(app.event_handles.len());
                Some(app.event_handles.swap_remove(i).2)
            }
            3 if !app.field_handles.is_empty() => {
                let i = rng.range(app.field_handles.len());
                Some(app.field_handles.swap_remove(i).2)
            }
            _ => None,
        };
        if let Some(handle) = handle {
            let _ = Self::exec_sync(
                &self.runtime,
                &mut self.apps[idx],
                &mut self.ledger,
                Command::Release { handle },
            );
        }
    }

    pub(super) fn pick_any_service(&self, rng: &mut Prng) -> (ServiceKey, u32) {
        let dom_idx = rng.range(self.contracts.domains.len());
        match rng.range(3) {
            0 => (self.contracts.sole_services[dom_idx].clone(), 2),
            1 => (self.contracts.collab_services[dom_idx].clone(), 1),
            _ => (self.contracts.remote_services[dom_idx].clone(), 3),
        }
    }

    pub(super) fn consumer_step(&mut self, rng: &mut Prng) {
        if self.apps.is_empty() {
            return;
        }
        // Prefer Consumer/DynamicLocal sessions for consumer actions so declared interfaces match.
        let mut idx = rng.range(self.apps.len());
        if !matches!(
            self.apps[idx].kind,
            AppKind::Consumer | AppKind::DynamicLocal
        ) && let Some(c_idx) = self
            .apps
            .iter()
            .position(|a| matches!(a.kind, AppKind::Consumer))
        {
            idx = c_idx;
        }
        let (svc, minor) = self.pick_any_service(rng);
        match rng.range(6) {
            0 => {
                if let Some(Ok(Reply::Handle { handle })) = Self::exec_sync(
                    &self.runtime,
                    &mut self.apps[idx],
                    &mut self.ledger,
                    Command::Find {
                        domain: svc.domain.clone(),
                        service_id: svc.service_id,
                        instance_id: rng.bool_pct(75).then_some(svc.instance_id),
                        major: rng.bool_pct(75).then_some(svc.major),
                        minor: None,
                    },
                ) {
                    self.apps[idx].find_handles.push(handle);
                }
            }
            1 => {
                if let Some(Ok(Reply::Handle { handle })) = Self::exec_sync(
                    &self.runtime,
                    &mut self.apps[idx],
                    &mut self.ledger,
                    Command::Use {
                        service: svc.clone(),
                    },
                ) {
                    self.apps[idx].use_handles.push((svc, handle));
                }
            }
            2 => {
                if let Some(Ok(Reply::Handle { handle })) = Self::exec_sync(
                    &self.runtime,
                    &mut self.apps[idx],
                    &mut self.ledger,
                    Command::AcquireService {
                        service: svc.clone(),
                        minor,
                    },
                ) {
                    self.apps[idx].token_handles.push((svc, handle));
                }
            }
            3 => {
                let events = match rng.range(3) {
                    0 => vec![EVENT_1],
                    1 => vec![FIELD_NOTIFIER],
                    _ => vec![EVENT_1, FIELD_NOTIFIER],
                };
                if !self.apps[idx].token_handles.is_empty() && rng.bool_pct(65) {
                    let t_idx = rng.range(self.apps[idx].token_handles.len());
                    let (tok_svc, tok_handle) = self.apps[idx].token_handles[t_idx].clone();
                    let evs = if self.contracts.remote_services.contains(&tok_svc) {
                        vec![EVENT_1]
                    } else {
                        events
                    };
                    if let Some(Ok(Reply::Handle { handle })) = Self::exec_sync(
                        &self.runtime,
                        &mut self.apps[idx],
                        &mut self.ledger,
                        Command::SubscribeWithToken {
                            handle: tok_handle,
                            events: evs,
                        },
                    ) {
                        self.apps[idx].sub_handles.push((tok_svc, handle));
                    }
                } else {
                    let evs = if self.contracts.remote_services.contains(&svc) {
                        vec![EVENT_1]
                    } else {
                        events
                    };
                    if let Some(Ok(Reply::Handle { handle })) = Self::exec_sync(
                        &self.runtime,
                        &mut self.apps[idx],
                        &mut self.ledger,
                        Command::Subscribe {
                            service: svc.clone(),
                            events: evs,
                        },
                    ) {
                        self.apps[idx].sub_handles.push((svc, handle));
                    }
                }
            }
            4 => {
                let app = &mut self.apps[idx];
                let handle = match rng.range(4) {
                    0 if !app.sub_handles.is_empty() => {
                        let i = rng.range(app.sub_handles.len());
                        Some(app.sub_handles.swap_remove(i).1)
                    }
                    1 if !app.token_handles.is_empty() => {
                        let i = rng.range(app.token_handles.len());
                        Some(app.token_handles.swap_remove(i).1)
                    }
                    2 if !app.use_handles.is_empty() => {
                        let i = rng.range(app.use_handles.len());
                        Some(app.use_handles.swap_remove(i).1)
                    }
                    3 if !app.find_handles.is_empty() => {
                        let i = rng.range(app.find_handles.len());
                        Some(app.find_handles.swap_remove(i))
                    }
                    _ => None,
                };
                if let Some(handle) = handle {
                    let _ = Self::exec_sync(
                        &self.runtime,
                        &mut self.apps[idx],
                        &mut self.ledger,
                        Command::Release { handle },
                    );
                }
            }
            _ => {
                // Publish an event from any app holding an event handle, and drain network publications.
                for app in &mut self.apps {
                    if !app.event_handles.is_empty() {
                        let e_idx = rng.range(app.event_handles.len());
                        let handle = app.event_handles[e_idx].2;
                        let cmd = if rng.bool_pct(80) {
                            Command::Publish {
                                handle,
                                payload: Payload::from(vec![0xab; 8]),
                                wire_prefix: None,
                            }
                        } else {
                            Command::PublishRemaining {
                                handle,
                                payload: Payload::from(vec![0xcd; 8]),
                                wire_prefix: None,
                                delivered: Vec::new(),
                            }
                        };
                        let op = app.next_op();
                        Self::send_command(&self.runtime, &app.handle, op, cmd);
                        break;
                    }
                }
                let dom = &self.contracts.domains[rng.range(self.contracts.domains.len())];
                let _ = self.runtime.take_network_publications(dom, 8, usize::MAX);
                let _ = self
                    .runtime
                    .field_initial_values(&svc, &[EVENT_1, FIELD_NOTIFIER]);
            }
        }
    }

    pub(super) fn call_step(&mut self, rng: &mut Prng) {
        if self.apps.is_empty() {
            return;
        }
        let idx = rng.range(self.apps.len());
        let timeout_ms = [15u64, 40, 120, 400][rng.range(4)];
        let use_token = !self.apps[idx].token_handles.is_empty() && rng.bool_pct(55);

        let command = if use_token {
            let t_idx = rng.range(self.apps[idx].token_handles.len());
            let (svc, handle) = self.apps[idx].token_handles[t_idx].clone();
            let method = if self.contracts.sole_services.contains(&svc) {
                [METHOD_RR_1, METHOD_FF_2, FIELD_GETTER, FIELD_SETTER][rng.range(4)]
            } else if self.contracts.collab_services.contains(&svc) {
                [METHOD_RR_1, METHOD_RR_3, FIELD_GETTER, FIELD_SETTER][rng.range(4)]
            } else {
                [METHOD_RR_1, METHOD_FF_2][rng.range(2)]
            };
            let payload = if method == FIELD_GETTER {
                Payload::new()
            } else {
                Payload::from(vec![(rng.next_u64() & 0xff) as u8; 6])
            };
            Command::CallWithToken {
                handle,
                method,
                payload,
                timeout_ms,
                wire_prefix: None,
            }
        } else {
            let (svc, _) = self.pick_any_service(rng);
            let (method, fire_and_forget) = if self.contracts.sole_services.contains(&svc) {
                match rng.range(4) {
                    0 => (METHOD_RR_1, false),
                    1 => (METHOD_FF_2, true),
                    2 => (FIELD_GETTER, false),
                    _ => (FIELD_SETTER, false),
                }
            } else if self.contracts.collab_services.contains(&svc) {
                match rng.range(4) {
                    0 => (METHOD_RR_1, false),
                    1 => (METHOD_RR_3, false),
                    2 => (FIELD_GETTER, false),
                    _ => (FIELD_SETTER, false),
                }
            } else if rng.bool_pct(65) {
                (METHOD_RR_1, false)
            } else {
                (METHOD_FF_2, true)
            };
            let payload = if method == FIELD_GETTER {
                Payload::new()
            } else {
                Payload::from(vec![(rng.next_u64() & 0xff) as u8; 6])
            };
            Command::Call {
                service: svc,
                method,
                payload,
                timeout_ms,
                fire_and_forget,
                wire_prefix: None,
            }
        };

        let op = self.apps[idx].next_op();
        let sid = self.apps[idx].handle.id();
        self.ledger.record_call_submitted(sid, op);
        self.apps[idx].in_flight_calls.insert(op);
        Self::send_command(&self.runtime, &self.apps[idx].handle, op, command);
    }
}
