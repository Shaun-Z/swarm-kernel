//! Sans-io framing (SPEC §3): a 4-byte unsigned big-endian length `L`, then `L` bytes.
//!
//! `L = 0` is a protocol error. Before authentication `L ≤ 16384`; afterwards
//! `L ≤ max_frame` (at most 1 MiB). An oversized `L` is rejected as soon as its header
//! is seen, before the payload is buffered, and the decoder stays failed: the
//! connection must be closed. Callers feed bytes in bounded chunks (the transport reads
//! at most [`READ_CHUNK`] at a time), so buffering is bounded by `4 + L + READ_CHUNK`.

/// Pre-authentication frame limit.
pub const PRE_AUTH_MAX_FRAME: u32 = 16_384;
/// Default and maximum post-authentication frame limit.
pub const MAX_FRAME: u32 = 1_048_576;
/// Largest chunk a transport should push at once.
pub const READ_CHUNK: usize = 65_536;

const HEADER: usize = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum FrameError {
    #[error("zero-length frame")]
    Empty,
    #[error("frame length {len} exceeds the limit {limit}")]
    TooLarge { len: u32, limit: u32 },
    #[error("frame limit must be between 16384 and 1048576")]
    BadLimit,
}

/// Incremental frame decoder for one connection.
#[derive(Debug)]
pub struct FrameDecoder {
    buf: Vec<u8>,
    limit: u32,
    failed: Option<FrameError>,
}

impl Default for FrameDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl FrameDecoder {
    /// A decoder in the pre-authentication state.
    pub fn new() -> Self {
        Self {
            buf: Vec::new(),
            limit: PRE_AUTH_MAX_FRAME,
            failed: None,
        }
    }

    pub fn limit(&self) -> u32 {
        self.limit
    }

    /// Switches to the negotiated post-authentication limit. Applies to every frame
    /// whose payload has not yet been returned.
    pub fn set_limit(&mut self, limit: u32) -> Result<(), FrameError> {
        if !(PRE_AUTH_MAX_FRAME..=MAX_FRAME).contains(&limit) {
            return Err(FrameError::BadLimit);
        }
        self.limit = limit;
        Ok(())
    }

    /// Buffers received bytes. Fails as soon as a header announces an invalid length.
    pub fn push(&mut self, bytes: &[u8]) -> Result<(), FrameError> {
        if let Some(error) = self.failed {
            return Err(error);
        }
        self.buf.extend_from_slice(bytes);
        self.check_header().map(|_| ())
    }

    /// Returns the next complete payload, if any.
    pub fn next_frame(&mut self) -> Result<Option<Vec<u8>>, FrameError> {
        if let Some(error) = self.failed {
            return Err(error);
        }
        let Some(len) = self.check_header()? else {
            return Ok(None);
        };
        let total = HEADER.checked_add(len).ok_or(FrameError::TooLarge {
            len: u32::MAX,
            limit: self.limit,
        })?;
        if self.buf.len() < total {
            return Ok(None);
        }
        let payload = self
            .buf
            .get(HEADER..total)
            .map(<[u8]>::to_vec)
            .unwrap_or_default();
        self.buf.drain(..total);
        Ok(Some(payload))
    }

    /// Bytes buffered but not yet returned.
    pub fn buffered(&self) -> usize {
        self.buf.len()
    }

    fn check_header(&mut self) -> Result<Option<usize>, FrameError> {
        let Some(header) = self.buf.get(..HEADER) else {
            return Ok(None);
        };
        let mut bytes = [0u8; HEADER];
        bytes.copy_from_slice(header);
        let len = u32::from_be_bytes(bytes);
        let error = if len == 0 {
            Some(FrameError::Empty)
        } else if len > self.limit {
            Some(FrameError::TooLarge {
                len,
                limit: self.limit,
            })
        } else {
            None
        };
        if let Some(error) = error {
            self.failed = Some(error);
            self.buf = Vec::new();
            return Err(error);
        }
        Ok(Some(usize::try_from(len).unwrap_or(usize::MAX)))
    }
}

/// Encodes one frame, refusing payloads the receiver would reject. Clients use this to
/// fail locally before sending (SPEC §3 rule 5).
pub fn encode_frame(payload: &[u8], limit: u32) -> Result<Vec<u8>, FrameError> {
    let len = u32::try_from(payload.len()).map_err(|_| FrameError::TooLarge {
        len: u32::MAX,
        limit,
    })?;
    if len == 0 {
        return Err(FrameError::Empty);
    }
    if len > limit {
        return Err(FrameError::TooLarge { len, limit });
    }
    let mut out = Vec::with_capacity(payload.len().saturating_add(HEADER));
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(len: u32) -> [u8; 4] {
        len.to_be_bytes()
    }

    #[test]
    fn decodes_split_and_pipelined_frames() {
        let mut d = FrameDecoder::new();
        let mut wire = encode_frame(b"{}", PRE_AUTH_MAX_FRAME).unwrap();
        wire.extend(encode_frame(b"{\"a\":1}", PRE_AUTH_MAX_FRAME).unwrap());
        for byte in &wire[..3] {
            d.push(&[*byte]).unwrap();
            assert_eq!(d.next_frame(), Ok(None));
        }
        d.push(&wire[3..]).unwrap();
        assert_eq!(d.next_frame(), Ok(Some(b"{}".to_vec())));
        assert_eq!(d.next_frame(), Ok(Some(b"{\"a\":1}".to_vec())));
        assert_eq!(d.next_frame(), Ok(None));
        assert_eq!(d.buffered(), 0);
    }

    #[test]
    fn zero_length_is_an_error_and_poisons() {
        let mut d = FrameDecoder::new();
        assert_eq!(d.push(&header(0)), Err(FrameError::Empty));
        assert_eq!(d.push(b"{}"), Err(FrameError::Empty));
        assert_eq!(d.next_frame(), Err(FrameError::Empty));
    }

    #[test]
    fn pre_auth_boundary() {
        let mut ok = FrameDecoder::new();
        ok.push(&header(16_384)).unwrap();
        assert_eq!(ok.next_frame(), Ok(None));
        let mut bad = FrameDecoder::new();
        assert_eq!(
            bad.push(&header(16_385)),
            Err(FrameError::TooLarge {
                len: 16_385,
                limit: 16_384
            })
        );
        assert_eq!(bad.buffered(), 0, "nothing is kept after rejection");
    }

    #[test]
    fn post_auth_boundary_and_limit_bounds() {
        let mut d = FrameDecoder::new();
        d.set_limit(MAX_FRAME).unwrap();
        d.push(&header(MAX_FRAME)).unwrap();
        let mut over = FrameDecoder::new();
        over.set_limit(MAX_FRAME).unwrap();
        assert_eq!(
            over.push(&header(1_048_577)),
            Err(FrameError::TooLarge {
                len: 1_048_577,
                limit: MAX_FRAME
            })
        );
        let mut huge = FrameDecoder::new();
        huge.set_limit(MAX_FRAME).unwrap();
        assert!(huge.push(&header(u32::MAX)).is_err());
        assert_eq!(
            FrameDecoder::new().set_limit(1_048_577),
            Err(FrameError::BadLimit)
        );
        assert_eq!(
            FrameDecoder::new().set_limit(16_383),
            Err(FrameError::BadLimit)
        );
    }

    #[test]
    fn negotiated_lower_limit_applies() {
        let mut d = FrameDecoder::new();
        d.set_limit(20_000).unwrap();
        assert!(d.push(&header(20_001)).is_err());
    }

    #[test]
    fn encoder_refuses_what_the_decoder_rejects() {
        assert_eq!(encode_frame(b"", MAX_FRAME), Err(FrameError::Empty));
        let big = vec![b' '; 16_385];
        assert_eq!(
            encode_frame(&big, PRE_AUTH_MAX_FRAME),
            Err(FrameError::TooLarge {
                len: 16_385,
                limit: 16_384
            })
        );
        assert!(encode_frame(&big, MAX_FRAME).is_ok());
    }
}
