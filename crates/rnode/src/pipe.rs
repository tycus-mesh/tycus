//! An in-memory byte stream, one direction, for an RNode whose bytes the
//! embedding application carries (BLE, USB-OTG) and for tests that play
//! the device.
//!
//! The reader keeps [`Rnode::open_stream`]'s contract: it returns
//! `TimedOut` after [`READ_POLL`] without data, and end of stream once the
//! writer is dropped. Writing after the reader is dropped is `BrokenPipe`.
//! Writes never wait for the reader. Incoming device bytes use [`input_pipe`],
//! which ends the stream on overflow so a partial frame cannot be spliced
//! together with bytes from a later write.
//!
//! A device needs two: one from the device to the [`Rnode`], one back.
//!
//! Because the host-to-device pipe is unbounded, the [`Rnode`]'s writes
//! fail only once that pipe's reader is dropped: a device that stops
//! taking bytes is invisible to it. So when the application's link to the
//! radio drops or stalls, it must drop both of its ends: its writer, so
//! the [`Rnode`] reads end of stream, and its reader, so writes fail.
//!
//! [`Rnode`]: crate::Rnode
//! [`Rnode::open_stream`]: crate::Rnode::open_stream
//! [`READ_POLL`]: crate::device::READ_POLL

use std::io::{self, ErrorKind, Read, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};

use crate::device::READ_POLL;

/// Bytes a device can queue before the node reads them.
const INPUT_BYTES: usize = 64 * 1024;

/// A connected writer and reader with an unbounded buffer (host to device).
pub fn pipe() -> (PipeWriter, PipeReader) {
    channel(None)
}

/// A device-to-host pipe with a 64 KiB input budget. An overflowing write
/// fails atomically and ends the stream after the previously accepted bytes.
pub fn input_pipe() -> (PipeWriter, PipeReader) {
    channel(Some(Arc::new(AtomicUsize::new(0))))
}

fn channel(buffered: Option<Arc<AtomicUsize>>) -> (PipeWriter, PipeReader) {
    let (tx, rx) = mpsc::channel();
    (
        PipeWriter {
            tx: Some(tx),
            buffered: buffered.clone(),
        },
        PipeReader {
            rx,
            chunk: Vec::new(),
            pos: 0,
            buffered,
        },
    )
}

pub struct PipeWriter {
    tx: Option<Sender<Vec<u8>>>,
    buffered: Option<Arc<AtomicUsize>>,
}

impl Write for PipeWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let tx = self.tx.as_ref().ok_or(ErrorKind::BrokenPipe)?;
        if let Some(buffered) = &self.buffered {
            // There is one writer. The reader can only release space between
            // this check and the reservation. Charge before copying.
            if buf.len() > INPUT_BYTES - buffered.load(Ordering::Relaxed) {
                self.tx.take();
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    "radio input buffer full",
                ));
            }
            buffered.fetch_add(buf.len(), Ordering::Relaxed);
        }
        if tx.send(buf.to_vec()).is_err() {
            self.tx.take();
            return Err(io::Error::new(ErrorKind::BrokenPipe, "the reader is gone"));
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub struct PipeReader {
    rx: Receiver<Vec<u8>>,
    /// What's left of the last chunk received.
    chunk: Vec<u8>,
    pos: usize,
    buffered: Option<Arc<AtomicUsize>>,
}

impl Read for PipeReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.pos == self.chunk.len() {
            self.chunk = match self.rx.recv_timeout(READ_POLL) {
                Ok(chunk) => chunk,
                Err(RecvTimeoutError::Timeout) => {
                    return Err(io::Error::new(ErrorKind::TimedOut, "no data"));
                }
                Err(RecvTimeoutError::Disconnected) => return Ok(0),
            };
            self.pos = 0;
        }
        let n = buf.len().min(self.chunk.len() - self.pos);
        buf[..n].copy_from_slice(&self.chunk[self.pos..self.pos + n]);
        self.pos += n;
        if self.pos == self.chunk.len()
            && let Some(buffered) = &self.buffered
        {
            // The entire allocation is live until its last byte is consumed.
            let bytes = self.chunk.len();
            self.chunk = Vec::new();
            self.pos = 0;
            buffered.fetch_sub(bytes, Ordering::Relaxed);
        }
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bytes_arrive_in_order_across_small_reads() {
        let (mut w, mut r) = pipe();
        w.write_all(b"abc").unwrap();
        w.write_all(b"de").unwrap();
        let mut got = Vec::new();
        let mut buf = [0u8; 2];
        while got.len() < 5 {
            let n = r.read(&mut buf).unwrap();
            got.extend_from_slice(&buf[..n]);
        }
        assert_eq!(got, b"abcde");
    }

    #[test]
    fn idle_times_out_then_writer_drop_is_end_of_stream() {
        let (mut w, mut r) = pipe();
        let mut buf = [0u8; 8];
        assert_eq!(r.read(&mut buf).unwrap_err().kind(), ErrorKind::TimedOut);
        w.write_all(b"x").unwrap();
        drop(w);
        // Data written before the drop is still delivered.
        assert_eq!(r.read(&mut buf).unwrap(), 1);
        assert_eq!(r.read(&mut buf).unwrap(), 0);
    }

    #[test]
    fn input_overflow_ends_the_stream_after_the_accepted_prefix() {
        let (mut w, mut r) = input_pipe();
        w.write_all(b"ab").unwrap();
        let mut buf = [0u8; 2];
        r.read_exact(&mut buf[..1]).unwrap();
        // A partially consumed allocation still counts in full.
        assert_eq!(
            w.write(&vec![0; INPUT_BYTES - 1]).unwrap_err().kind(),
            ErrorKind::InvalidData
        );
        assert_eq!(w.write(b"c").unwrap_err().kind(), ErrorKind::BrokenPipe);
        r.read_exact(&mut buf[1..]).unwrap();
        assert_eq!(&buf, b"ab");
        assert_eq!(r.read(&mut buf).unwrap(), 0);
    }

    #[test]
    fn reading_frees_the_input_budget_for_the_next_chunk() {
        let (mut w, mut r) = input_pipe();
        for byte in [1, 2] {
            let chunk = vec![byte; INPUT_BYTES];
            w.write_all(&chunk).unwrap();
            let mut read = vec![0; INPUT_BYTES];
            r.read_exact(&mut read).unwrap();
            assert_eq!(read, chunk);
        }
    }

    #[test]
    fn writing_to_a_dropped_reader_is_broken_pipe() {
        let (mut w, r) = pipe();
        drop(r);
        assert_eq!(w.write(b"x").unwrap_err().kind(), ErrorKind::BrokenPipe);
    }
}
