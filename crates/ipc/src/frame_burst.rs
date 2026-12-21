use std::{future::Future, task::Poll};

/// Yield between bursts of immediately available IPC frames. Waiting for a new
/// frame already releases the worker; isolated requests must not also incur a
/// synthetic wake every eighth message.
#[derive(Default)]
pub struct FrameBurst(u8);

impl FrameBurst {
    pub async fn receive<F: Future>(&mut self, next: F) -> F::Output {
        let mut next = std::pin::pin!(next);
        std::future::poll_fn(|cx| {
            if self.0 == 8 {
                self.0 = 0;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            let result = next.as_mut().poll(cx);
            self.0 = if result.is_ready() { self.0 + 1 } else { 0 };
            result
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::task::{Context, Waker};

    #[test]
    fn only_continuously_ready_frames_yield() {
        let mut burst = FrameBurst::default();
        let mut cx = Context::from_waker(Waker::noop());
        for i in 0..32 {
            let mut data = Some(i);
            let read = std::future::poll_fn(move |_| {
                if data.take().is_some() {
                    Poll::Pending
                } else {
                    Poll::Ready(i)
                }
            });
            let mut frame = std::pin::pin!(burst.receive(read));
            assert!(frame.as_mut().poll(&mut cx).is_pending());
            assert_eq!(frame.poll(&mut cx), Poll::Ready(i));
        }
        for i in 1..=24 {
            let mut frame = std::pin::pin!(burst.receive(std::future::ready(i)));
            if i % 8 == 0 {
                assert!(frame.as_mut().poll(&mut cx).is_pending());
            }
            assert_eq!(frame.poll(&mut cx), Poll::Ready(i));
        }
    }
}
