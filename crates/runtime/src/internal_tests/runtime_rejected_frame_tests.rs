use super::*;
#[test]
fn rejected_reply_reports_resource_failure_to_both_sides_without_dispatch_or_replay() {
    let runtime = Runtime::new(1);
    let (ptx, _provider_rx) = runtime_channel(16);
    let provider = runtime.attach("provider".into(), ptx).unwrap();
    let (ctx, mut consumer_rx) = runtime_channel(16);
    let consumer = runtime.attach("consumer".into(), ctx).unwrap();
    let service = ServiceKey {
        domain: "d".into(),
        service_id: 1,
        instance_id: 1,
        major: 1,
    };
    runtime
        .execute(
            provider.id,
            1,
            Command::RegisterMethod {
                service: service.clone(),
                method: 1,
            },
        )
        .unwrap();
    runtime
        .execute(
            provider.id,
            2,
            Command::Provide {
                service: service.clone(),
            },
        )
        .unwrap();
    runtime
        .execute(
            consumer.id,
            10,
            Command::Call {
                service,
                method: 1,
                payload: Payload::new(),
                timeout_ms: 5000,
                fire_and_forget: false,
                wire_prefix: None,
            },
        )
        .unwrap();
    let token = *runtime.test_sole_shard().calls.iter().next().unwrap().0;
    let rejected = Request {
        id: 20,
        session: Some(provider.session()),
        command: Command::Reply {
            confirm: true,
            sdk_failure: None,
            timing: None,
            token,
            message_type: message_type::RESPONSE,
            return_code: return_code::OK,
            payload: Payload::new(),
            wire_prefix: None,
        },
    };
    runtime.reject_request(
        &provider,
        rejected.clone(),
        Error::new(ErrorCode::ResourceExhausted, "receive bytes"),
    );
    assert!(runtime.test_sole_shard().calls.get(token).is_none());
    assert!(provider.0.admission.lock().highest_seen() >= 20);
    loop {
        if let ServerMessage::Result { id: 10, result } = consumer_rx.try_recv().unwrap() {
            assert_eq!(result.unwrap_err().code, ErrorCode::ResourceExhausted);
            break;
        }
    }
    runtime.reject_request(
        &provider,
        rejected,
        Error::new(ErrorCode::ResourceExhausted, "receive bytes"),
    );
    assert!(consumer_rx.try_recv().is_err());
}
