//! Collects a command's output without letting it use unlimited memory.

use std::{collections::VecDeque, io};

use tokio::io::{AsyncRead, AsyncReadExt};

/// How much of the start, and of the end, of each stream is kept.
const KEEP: usize = 32 * 1024;

/// How much of each stream is kept altogether.
pub const KEEP_OUTPUT: usize = KEEP * 2;

/// What a command wrote to one stream.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StreamOutput {
    /// Invalid UTF-8 is replaced. If something was omitted, a note says so
    /// where it was.
    pub text: String,
    /// How many bytes were omitted.
    pub omitted: u64,
}

/// Keeps the first and last part of a stream.
#[derive(Debug, Default)]
pub(super) struct Capture {
    head: Vec<u8>,
    tail: VecDeque<u8>,
    total: u64,
}

impl Capture {
    /// Reads until the end of the stream. What was read is kept if this is
    /// dropped before that.
    pub(super) async fn fill(&mut self, mut stream: impl AsyncRead + Unpin) -> io::Result<()> {
        let mut buffer = Vec::with_capacity(16 * 1024);
        while stream.read_buf(&mut buffer).await? > 0 {
            self.push(&buffer);
            buffer.clear();
        }
        Ok(())
    }

    fn push(&mut self, data: &[u8]) {
        self.total = self.total.saturating_add(data.len() as u64);
        let room = KEEP.saturating_sub(self.head.len());
        let (head, tail) = data.split_at(room.min(data.len()));
        self.head.extend_from_slice(head);
        self.tail.extend(tail);
        self.tail.drain(..self.tail.len().saturating_sub(KEEP));
    }

    pub(super) fn finish(mut self) -> StreamOutput {
        if self.omitted() == 0 {
            self.head.extend(self.tail);
            return StreamOutput {
                text: String::from_utf8_lossy(&self.head).into_owned(),
                omitted: 0,
            };
        }

        // Leave out characters that were cut in half.
        let complete = self
            .head
            .len()
            .saturating_sub(partial_character(&self.head));
        self.head.truncate(complete);
        let continuation = |byte: &&u8| (0x80..0xc0).contains(*byte);
        let partial = self.tail.iter().take(3).take_while(continuation).count();
        self.tail.drain(..partial);

        let omitted = self.omitted();
        StreamOutput {
            text: format!(
                "{}\n[{omitted} bytes omitted]\n{}",
                String::from_utf8_lossy(&self.head),
                String::from_utf8_lossy(self.tail.make_contiguous())
            ),
            omitted,
        }
    }

    fn omitted(&self) -> u64 {
        self.total
            .saturating_sub(self.head.len() as u64)
            .saturating_sub(self.tail.len() as u64)
    }
}

/// Returns the length of the incomplete character at the end, if there is one.
fn partial_character(bytes: &[u8]) -> usize {
    (1..=3)
        .zip(bytes.iter().rev())
        .find(|&(length, byte)| {
            let needed = match byte {
                0xc2..=0xdf => 2,
                0xe0..=0xef => 3,
                0xf0..=0xf4 => 4,
                _ => 0,
            };
            length < needed
        })
        .map_or(0, |(length, _)| length)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn capture(chunks: &[&[u8]]) -> StreamOutput {
        let mut capture = Capture::default();
        for chunk in chunks {
            capture.push(chunk);
        }
        capture.finish()
    }

    #[test]
    fn short_output_is_complete() {
        assert_eq!(capture(&[]), StreamOutput::default());
        assert_eq!(capture(&[b"one ", b"two"]).text, "one two");

        let full = [b'x'; 2 * KEEP];
        let output = capture(&[&full]);
        assert_eq!((output.text.len(), output.omitted), (2 * KEEP, 0));
    }

    #[test]
    fn long_output_loses_its_middle() {
        let mut data = vec![b'-'; 1_000_000];
        data[..5].copy_from_slice(b"first");
        data[999_996..].copy_from_slice(b"last");
        let expected = capture(&[&data]);
        assert_eq!(expected.omitted, 1_000_000 - 2 * KEEP as u64);
        assert!(expected.text.starts_with("first-"));
        assert!(expected.text.ends_with("-last"));
        assert!(expected.text.contains("-\n[934464 bytes omitted]\n-"));

        // The size of the pieces makes no difference.
        for size in [1, 1000, KEEP, KEEP + 1, 3 * KEEP] {
            let chunks: Vec<_> = data.chunks(size).collect();
            assert_eq!(capture(&chunks), expected, "{size}");
        }
    }

    #[test]
    fn one_byte_too_many_is_omitted() {
        assert_eq!(capture(&[&[b'x'; 2 * KEEP + 1]]).omitted, 1);
    }

    #[test]
    fn invalid_utf8_is_replaced() {
        assert_eq!(capture(&[b"a\xffb"]).text, "a\u{fffd}b");
        // A character that arrives in pieces is fine.
        assert_eq!(capture(&[b"\xe2\x82", b"\xac"]).text, "€");
        assert_eq!(capture(&[b"\xe2\x82"]).text, "\u{fffd}");
    }

    #[test]
    fn cuts_fall_between_characters() {
        for character in ["é", "€", "🦀"] {
            for offset in 0..character.len() {
                let data = "x".repeat(offset) + &character.repeat(KEEP + 10);
                let output = capture(&[data.as_bytes()]);
                assert!(!output.text.contains('\u{fffd}'), "{character} {offset}");
                let note = format!("\n[{} bytes omitted]\n", output.omitted);
                let kept = output.text.len() - note.len();
                assert_eq!(kept as u64 + output.omitted, data.len() as u64);
            }
        }
    }
}
