//! Memory for datagrams of the proxy, which is only needed until they have been passed on.

use std::{
    cell::Cell,
    ops::{Deref, DerefMut},
};

/// Enough for the largest datagram, and for as many smaller ones as Linux joins.
pub(crate) const BUFFER_LEN: usize = 64 * 1024;

thread_local! {
    /// The one that this thread has used last. A flow gives it back before others get their turn, so one is enough.
    static UNUSED_BUFFER: Cell<Option<Box<[u8]>>> = const { Cell::new(None) };
}

/// [`BUFFER_LEN`] bytes. The next user of the same thread gets them as they are, so nobody has to clear them.
#[derive(Debug)]
pub(crate) struct Buffer(Box<[u8]>);

impl Buffer {
    pub(crate) fn new() -> Self {
        Self(UNUSED_BUFFER.take().unwrap_or_else(|| vec![0; BUFFER_LEN].into_boxed_slice()))
    }
}

impl Drop for Buffer {
    fn drop(&mut self) {
        let storage = std::mem::take(&mut self.0);
        // This fails while the thread ends, and then nobody needs the buffer any more.
        _ = UNUSED_BUFFER.try_with(|unused| unused.set(Some(storage)));
    }
}

impl Deref for Buffer {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl DerefMut for Buffer {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_buffer_is_used_again() {
        let mut buffer = Buffer::new();
        (buffer[0], buffer[BUFFER_LEN - 1]) = (1, 2);
        let address = buffer.as_ptr();
        drop(buffer);
        let buffer = Buffer::new();
        assert_eq!((buffer.as_ptr(), buffer[0], buffer[BUFFER_LEN - 1]), (address, 1, 2));
        // Another one at the same time has memory of its own.
        assert_ne!(Buffer::new().as_ptr(), address);
    }
}
