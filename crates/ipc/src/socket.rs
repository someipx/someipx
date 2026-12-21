use socket2::SockRef;
use std::{io, os::fd::AsFd};

// A 64 KiB payload also carries framing and metadata. Small Unix stream
// defaults force repeated short writes and readiness notifications.
const DATA_BUFFER: usize = 512 * 1024;

/// Best effort. The kernel may clamp either request. Keep larger OS defaults
/// and leave the independent control channel and byte limits untouched.
pub fn tune_data_socket(stream: &impl AsFd) -> io::Result<()> {
    let socket = SockRef::from(stream);
    if socket.send_buffer_size()? < DATA_BUFFER {
        socket.set_send_buffer_size(DATA_BUFFER)?;
    }
    if socket.recv_buffer_size()? < DATA_BUFFER {
        socket.set_recv_buffer_size(DATA_BUFFER)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn data_buffers_grow_without_shrinking_larger_defaults() {
        let (stream, _peer) = std::os::unix::net::UnixStream::pair().unwrap();
        let socket = SockRef::from(&stream);
        socket.set_send_buffer_size(4096).unwrap();
        socket.set_recv_buffer_size(4096).unwrap();
        let sizes = || {
            (
                socket.send_buffer_size().unwrap(),
                socket.recv_buffer_size().unwrap(),
            )
        };
        let small = sizes();
        tune_data_socket(&stream).unwrap();
        let raised = sizes();
        assert!(raised.0 > small.0 && raised.1 > small.1);
        tune_data_socket(&stream).unwrap();
        assert_eq!(sizes(), raised);
    }
}
