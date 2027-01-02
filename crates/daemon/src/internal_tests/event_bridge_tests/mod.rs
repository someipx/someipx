use super::*;
fn command(
    state: &std::sync::Arc<someipx_runtime::Runtime>,
    session: &someipx_runtime::SessionHandle,
    rx: &mut someipx_runtime::RuntimeReceiver,
    id: u64,
    command: someipx_ipc::Command,
) -> someipx_ipc::Reply {
    state.handle(
        session,
        someipx_ipc::Request {
            id,
            session: Some(**session),
            command,
        },
    );
    loop {
        match rx.try_recv().unwrap() {
            someipx_ipc::ServerMessage::Result { id: actual, result } if actual == id => {
                return result.unwrap();
            }
            _ => {}
        }
    }
}

mod interest_and_selection;
mod mixed_transport_isolation;
mod mixed_transport_loss;
mod mixed_transport_pending_writes;
mod mixed_transport_takeover;
mod resubscribe_isolation;
mod takeover_rotation;
