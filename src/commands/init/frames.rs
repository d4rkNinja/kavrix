//! Bounded protected stdin-frame reading for `kavrix init`.
//!
//! This parser implements only the documented interface frame shape: strict
//! UTF-8 lines, CRLF normalization, exact frame count, and explicit byte/count
//! bounds. Passphrase and MongoDB URI validation remains owned by the
//! onboarding service.

use std::io::Read;

use zeroize::{Zeroize, Zeroizing};

use crate::security::secrets::SecretString;

/// Maximum bytes in one protected stdin frame.
pub(crate) const MAX_FRAME_BYTES: usize = 1_048_576;
/// Maximum number of onboarding frames (MongoDB URL plus four passphrase frames).
pub(crate) const MAX_ONBOARDING_FRAMES: usize = 5;

/// Deterministic protected-frame input failure. Messages intentionally never
/// include frame bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FrameError {
    /// The number of newline-delimited frames did not match the command contract.
    WrongCount { expected: usize, actual: usize },
    /// A frame or the bounded input stream exceeded the documented size.
    Oversized,
    /// Input was not well-formed UTF-8.
    InvalidUtf8,
    /// A frame contained carriage-return content after CRLF normalization.
    EmbeddedCarriageReturn,
    /// The input stream could not be read.
    ReadFailed,
}

impl FrameError {
    /// Stable operator-safe message. Counts are interface metadata, not secret content.
    pub(crate) fn message(self) -> String {
        match self {
            Self::WrongCount { expected, actual } => format!(
                "Protected stdin contains the wrong number of onboarding frames: expected {expected}, received {actual}."
            ),
            Self::Oversized => {
                "Protected stdin exceeds the documented onboarding frame size bound.".to_owned()
            }
            Self::InvalidUtf8 => {
                "Protected stdin frames must be strict UTF-8 lines.".to_owned()
            }
            Self::EmbeddedCarriageReturn => {
                "Protected stdin frames must be single lines; carriage return is only accepted as part of CRLF.".to_owned()
            }
            Self::ReadFailed => {
                "Protected stdin frames could not be read.".to_owned()
            }
        }
    }
}

/// Reads exactly `expected_frame_count` protected frames from a bounded reader.
///
/// The final frame may be terminated either by LF or by end of input, matching
/// the legacy stdin-frame behavior. The input buffer and temporary chunks are
/// zeroized before return. Returned strings are independently zeroizing.
pub(crate) fn read_secret_frames(
    reader: &mut impl Read,
    expected_frame_count: usize,
) -> Result<Vec<SecretString>, FrameError> {
    if !(1..=MAX_ONBOARDING_FRAMES).contains(&expected_frame_count) {
        return Err(FrameError::WrongCount {
            expected: MAX_ONBOARDING_FRAMES,
            actual: expected_frame_count,
        });
    }

    let input = read_bounded(reader, expected_frame_count)?;
    split_frames(&input, expected_frame_count)
}

fn read_bounded(
    reader: &mut impl Read,
    expected_frame_count: usize,
) -> Result<Zeroizing<Vec<u8>>, FrameError> {
    // One delimiter byte per frame is part of the transport. Reading one byte
    // beyond the cap lets us distinguish exactly-sized input from overflow.
    let input_cap = expected_frame_count
        .saturating_mul(MAX_FRAME_BYTES)
        .saturating_add(expected_frame_count);
    let mut input = Zeroizing::new(Vec::with_capacity(input_cap.min(65_536)));
    let mut chunk = [0_u8; 8192];

    loop {
        if input.len() > input_cap {
            chunk.zeroize();
            return Err(FrameError::Oversized);
        }
        let remaining = input_cap.saturating_add(1).saturating_sub(input.len());
        if remaining == 0 {
            chunk.zeroize();
            return Err(FrameError::Oversized);
        }
        let read_cap = remaining.min(chunk.len());
        let read_result = reader.read(&mut chunk[..read_cap]);
        let Ok(count) = read_result else {
            chunk.zeroize();
            return Err(FrameError::ReadFailed);
        };
        if count == 0 {
            chunk.zeroize();
            break;
        }
        input.extend_from_slice(&chunk[..count]);
        chunk[..count].zeroize();
    }

    if input.len() > input_cap {
        return Err(FrameError::Oversized);
    }
    Ok(input)
}

fn split_frames(
    input: &[u8],
    expected_frame_count: usize,
) -> Result<Vec<SecretString>, FrameError> {
    let mut ranges = Vec::with_capacity(expected_frame_count);
    let mut start = 0_usize;
    for (index, byte) in input.iter().enumerate() {
        if *byte == b'\n' {
            let mut end = index;
            if end > start && input[end - 1] == b'\r' {
                end -= 1;
            }
            ranges.push((start, end));
            if ranges.len() > MAX_ONBOARDING_FRAMES {
                return Err(FrameError::WrongCount {
                    expected: expected_frame_count,
                    actual: ranges.len(),
                });
            }
            start = index + 1;
        }
    }
    if start < input.len() {
        let mut end = input.len();
        if end > start && input[end - 1] == b'\r' {
            end -= 1;
        }
        ranges.push((start, end));
    }

    if ranges.len() != expected_frame_count {
        return Err(FrameError::WrongCount {
            expected: expected_frame_count,
            actual: ranges.len(),
        });
    }

    let mut frames = Vec::with_capacity(expected_frame_count);
    for (start, end) in ranges {
        if end.saturating_sub(start) > MAX_FRAME_BYTES {
            return Err(FrameError::Oversized);
        }
        let bytes = &input[start..end];
        let text = std::str::from_utf8(bytes).map_err(|_| FrameError::InvalidUtf8)?;
        if text.contains('\r') {
            return Err(FrameError::EmbeddedCarriageReturn);
        }
        frames.push(SecretString::new(text.to_owned()));
    }
    Ok(frames)
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::{FrameError, MAX_FRAME_BYTES, read_secret_frames};

    fn read(bytes: &[u8], expected: usize) -> Result<Vec<String>, FrameError> {
        let mut cursor = Cursor::new(bytes.to_vec());
        let frames = read_secret_frames(&mut cursor, expected)?;
        // Tests use synthetic non-secret text and expose it only at the test boundary.
        Ok(frames
            .iter()
            .map(|frame| frame.expose_secret().to_owned())
            .collect())
    }

    #[test]
    fn reads_exact_lf_frames() {
        let frames = read(b"one\ntwo\nthree\nfour\n", 4).expect("valid frames");
        assert_eq!(frames, ["one", "two", "three", "four"]);
    }

    #[test]
    fn normalizes_crlf_and_accepts_unterminated_final_frame() {
        let frames = read(b"one\r\ntwo\r\nthree\r\nfour", 4).expect("valid frames");
        assert_eq!(frames, ["one", "two", "three", "four"]);
    }

    #[test]
    fn counts_empty_frames_without_choosing_business_validity() {
        let frames = read(b"\n\nc\n", 3).expect("shape is exact");
        assert_eq!(frames, ["", "", "c"]);
    }

    #[test]
    fn rejects_wrong_frame_count_without_echoing_input() {
        let error = read(b"canary-one\ncanary-two\n", 4).expect_err("wrong count");
        let message = error.message();
        assert!(matches!(
            error,
            FrameError::WrongCount {
                expected: 4,
                actual: 2
            }
        ));
        assert!(!message.contains("canary"));
    }

    #[test]
    fn rejects_extra_frames() {
        let error = read(b"one\ntwo\nthree\nfour\nfive\n", 4).expect_err("extra frame");
        assert!(matches!(
            error,
            FrameError::WrongCount {
                expected: 4,
                actual: 5
            }
        ));
    }

    #[test]
    fn rejects_invalid_utf8_without_echoing_bytes() {
        let error = read(&[0xff, b'\n', b'b', b'\n'], 2).expect_err("invalid utf8");
        assert_eq!(error, FrameError::InvalidUtf8);
        assert!(!error.message().contains('\u{fffd}'));
    }

    #[test]
    fn rejects_embedded_carriage_return() {
        let error = read(b"one\rtwo\nthree\n", 2).expect_err("embedded CR");
        assert_eq!(error, FrameError::EmbeddedCarriageReturn);
    }

    #[test]
    fn rejects_oversized_single_frame() {
        let mut input = vec![b'a'; MAX_FRAME_BYTES + 1];
        input.push(b'\n');
        let error = read(&input, 1).expect_err("oversized frame");
        assert_eq!(error, FrameError::Oversized);
    }

    #[test]
    fn rejects_stream_larger_than_expected_frame_capacity() {
        let frame = vec![b'a'; MAX_FRAME_BYTES];
        let mut input = Vec::new();
        for _ in 0..2 {
            input.extend_from_slice(&frame);
            input.push(b'\n');
        }
        let error = read(&input, 1).expect_err("too much input");
        assert!(matches!(
            error,
            FrameError::Oversized | FrameError::WrongCount { .. }
        ));
    }
}
