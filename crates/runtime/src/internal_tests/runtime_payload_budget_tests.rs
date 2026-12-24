use super::*;
fn service() -> ServiceKey {
    ServiceKey {
        domain: "d".into(),
        service_id: 1,
        instance_id: 1,
        major: 1,
    }
}
#[test]
fn field_storage_is_aggregate_and_failed_replacement_preserves_old_value() {
    let runtime = Runtime::new(1);
    let (tx, _rx) = runtime_channel(16);
    let app = runtime.attach("fields".into(), tx).unwrap();
    let field = |id, event, size| Command::RegisterField {
        service: service(),
        field: id,
        getter: None,
        setter: None,
        notifier: Some(event),
        initial: Some(vec![9; size].into()),
        initial_wire_prefix: None,
    };
    let Reply::Handle { handle: first } = runtime
        .execute(app.id, 1, field(1, 32769, 5 * 1024 * 1024))
        .unwrap()
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(
        runtime
            .execute(app.id, 2, field(2, 32770, 4 * 1024 * 1024))
            .unwrap_err()
            .code,
        ErrorCode::ResourceExhausted
    );
    assert_eq!(runtime.test_sole_shard().resources.len(), 1);
    assert_eq!(
        runtime
            .execute(
                app.id,
                3,
                Command::UpdateField {
                    handle: first,
                    payload: vec![8; 4 * 1024 * 1024].into(),
                    notify: false,
                    wire_prefix: None,
                }
            )
            .unwrap_err()
            .code,
        ErrorCode::ResourceExhausted
    );
    {
        let shard = runtime.test_sole_shard();
        let Resource::Field {
            value: Some(value), ..
        } = &shard.resources[&first].resource
        else {
            panic!()
        };
        assert_eq!(value.len(), 5 * 1024 * 1024);
        assert_eq!(value.as_slice()[0], 9);
    }
    runtime
        .execute(
            app.id,
            4,
            Command::UpdateField {
                handle: first,
                payload: vec![7; 1024 * 1024].into(),
                notify: false,
                wire_prefix: None,
            },
        )
        .unwrap();
    let Reply::Handle { handle: second } = runtime
        .execute(app.id, 5, field(2, 32770, 4 * 1024 * 1024))
        .unwrap()
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(app.0.retained_payloads.used(), 5 * 1024 * 1024 + 256);
    runtime
        .execute(app.id, 6, Command::Release { handle: first })
        .unwrap();
    runtime
        .execute(app.id, 7, Command::Release { handle: second })
        .unwrap();
    assert_eq!(app.0.retained_payloads.used(), 0);
    assert!(
        runtime
            .execute(app.id, 8, field(3, 32771, 5 * 1024 * 1024))
            .is_ok()
    );
    let budget = app.0.retained_payloads.clone();
    runtime.disconnect(&app);
    assert_eq!(budget.used(), 0);
}
#[test]
fn exhausted_response_data_queue_returns_terminal_resource_error_on_control_lane() {
    let runtime = Runtime::new(1);
    let (tx, mut rx) = runtime_channel(16);
    let app = runtime.attach("results".into(), tx.clone()).unwrap();
    let held = tx
        .data
        .budget
        .clone()
        .try_acquire_many_owned(7 * 1024 * 1024)
        .unwrap();
    runtime.result(
        &app,
        1,
        Ok(Reply::Response {
            message_type: message_type::RESPONSE,
            return_code: return_code::OK,
            payload: vec![3; 2 * 1024 * 1024].into(),
            wire_prefix: None,
        }),
    );
    assert!(matches!(
        rx.try_recv().unwrap(),
        ServerMessage::Result {
            id: 1,
            result: Err(Error {
                code: ErrorCode::ResourceExhausted,
                ..
            })
        }
    ));
    assert!(
        !runtime
            .global
            .failed_sessions
            .lock()
            .iter()
            .any(|s| s.id() == app.id)
    );
    let before = runtime.snapshot();
    assert!(before["metrics"].get("call_success").is_none());
    assert_eq!(before["metrics"]["operation_error"], 1);
    assert_eq!(before["metrics"]["session_queue_failure"], 1);
    drop(held);
    runtime.result(
        &app,
        2,
        Ok(Reply::Response {
            message_type: message_type::RESPONSE,
            return_code: return_code::OK,
            payload: vec![4; 2 * 1024 * 1024].into(),
            wire_prefix: None,
        }),
    );
    assert!(
        matches!(rx.try_recv().unwrap(), ServerMessage::Result { id: 2, result: Ok(Reply::Response { payload, .. }) } if payload.len() == 2 * 1024 * 1024)
    );
    assert_eq!(runtime.snapshot()["metrics"]["call_success"], 1);
    assert_eq!(tx.queued_bytes(), 0);
}
