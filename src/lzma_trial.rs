//! A bounded LZMA_Alone decoder for the private-key gate (round 106a S-H2).
//!
//! LZMA_Alone (`.lzma`, `xz --format=lzma`, the LZMA SDK's `lzma e`) has no
//! magic number. Round 104a recognised it by the shape of its 13-byte header,
//! and a header field at a value the shape rule did not take (an uncompressed
//! size of exactly 2^38, which `xz --format=lzma` decodes) let a key through,
//! while ordinary files whose first bytes fit the shape (MATLAB v4 `.mat`
//! data) were refused. The stream is now recognised by decoding it: what
//! decodes is judged, and a file that does not decode is not LZMA.
//!
//! The decoder follows the LZMA specification's reference decoder (Igor
//! Pavlov's `LzmaSpec.cpp`, public domain). It is more permissive than `xz`
//! and the LZMA SDK on purpose: the header's dictionary size and uncompressed
//! size are not judged (the size only ends the stream, and an end marker ends
//! it as well), and a match distance is checked only against what has been
//! decoded, not against the dictionary size. Whatever a strict decoder
//! prints before it stops is therefore a prefix of what this one returns, so
//! judging this one's output judges every decoder's.

use std::io::Read;

/// How a trial decode ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum End {
    /// The stream ended: its end marker, or its stated uncompressed size.
    Clean,
    /// The bytes are not (or are no longer) a valid LZMA stream.
    DataError,
    /// The input ended before the stream did (a truncated stream, or a
    /// caller that gave only a prefix of it).
    Truncated,
    /// The output reached the caller's bound with the stream still going.
    Limit,
    /// The run's deadline passed during the decode.
    Deadline,
}

/// The bytes a trial decoded, and how it ended.
pub(crate) struct Decoded {
    pub out: Vec<u8>,
    pub end: End,
}

/// The header and range-coder bytes every LZMA decoder requires before it
/// decodes a symbol: 13 header bytes whose first (the properties
/// `(pb * 5 + lp) * 9 + lc`) is below 225, then the range coder's first byte,
/// which is always 0. Only a decode says whether the rest is LZMA.
pub(crate) fn header_candidate(head: &[u8]) -> bool {
    head.len() >= 18 && head[0] < 225 && head[13] == 0
}

const BIT_MODEL_TOTAL: u32 = 1 << 11;
const PROB_INIT: u16 = (BIT_MODEL_TOTAL / 2) as u16;
const MOVE_BITS: u32 = 5;
const TOP: u32 = 1 << 24;
const NUM_STATES: usize = 12;
const POS_STATES_MAX: usize = 16;
const END_POS_MODEL_INDEX: u32 = 14;
const NUM_FULL_DISTANCES: usize = 128;
const MATCH_MIN_LEN: usize = 2;

struct Input<R: Read> {
    inner: R,
    buf: Box<[u8; 8192]>,
    pos: usize,
    len: usize,
}

impl<R: Read> Input<R> {
    /// Whether every byte has been read (a read error counts as the end).
    fn at_end(&mut self) -> bool {
        if self.pos < self.len {
            return false;
        }
        loop {
            match self.inner.read(&mut self.buf[..]) {
                Ok(0) => return true,
                Ok(n) => {
                    self.len = n;
                    self.pos = 0;
                    return false;
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return true,
            }
        }
    }

    fn byte(&mut self) -> Option<u8> {
        if self.pos == self.len {
            loop {
                match self.inner.read(&mut self.buf[..]) {
                    Ok(0) => return None,
                    Ok(n) => {
                        self.len = n;
                        self.pos = 0;
                        break;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => return None,
                }
            }
        }
        let b = self.buf[self.pos];
        self.pos += 1;
        Some(b)
    }
}

/// Why a symbol could not be decoded.
enum Stop {
    Data,
    Input,
}

struct RangeDecoder<R: Read> {
    input: Input<R>,
    range: u32,
    code: u32,
}

impl<R: Read> RangeDecoder<R> {
    fn next(&mut self) -> Result<u32, Stop> {
        self.input.byte().map(u32::from).ok_or(Stop::Input)
    }

    fn init(&mut self) -> Result<(), Stop> {
        self.range = 0xFFFF_FFFF;
        self.code = 0;
        let first = self.next()?;
        for _ in 0..4 {
            self.code = (self.code << 8) | self.next()?;
        }
        if first != 0 || self.code == self.range {
            return Err(Stop::Data);
        }
        Ok(())
    }

    fn normalize(&mut self) -> Result<(), Stop> {
        if self.range < TOP {
            self.range <<= 8;
            self.code = (self.code << 8) | self.next()?;
        }
        Ok(())
    }

    fn direct_bits(&mut self, num: u32) -> Result<u32, Stop> {
        let mut res = 0u32;
        for _ in 0..num {
            self.range >>= 1;
            self.code = self.code.wrapping_sub(self.range);
            let t = 0u32.wrapping_sub(self.code >> 31);
            self.code = self.code.wrapping_add(self.range & t);
            self.normalize()?;
            res = (res << 1).wrapping_add(t.wrapping_add(1));
        }
        Ok(res)
    }

    fn bit(&mut self, prob: &mut u16) -> Result<u32, Stop> {
        let v = u32::from(*prob);
        let bound = (self.range >> 11).wrapping_mul(v);
        let symbol = if self.code < bound {
            *prob = (v + ((BIT_MODEL_TOTAL - v) >> MOVE_BITS)) as u16;
            self.range = bound;
            0
        } else {
            *prob = (v - (v >> MOVE_BITS)) as u16;
            self.code -= bound;
            self.range -= bound;
            1
        };
        self.normalize()?;
        Ok(symbol)
    }

    fn bit_tree(&mut self, probs: &mut [u16], num_bits: u32) -> Result<u32, Stop> {
        let mut m = 1usize;
        for _ in 0..num_bits {
            m = (m << 1) + self.bit(&mut probs[m])? as usize;
        }
        Ok((m - (1 << num_bits)) as u32)
    }

    fn bit_tree_reverse(&mut self, probs: &mut [u16], num_bits: u32) -> Result<u32, Stop> {
        let mut m = 1usize;
        let mut symbol = 0u32;
        for i in 0..num_bits {
            let bit = self.bit(&mut probs[m])?;
            m = (m << 1) + bit as usize;
            symbol |= bit << i;
        }
        Ok(symbol)
    }
}

struct LenDecoder {
    choice: u16,
    choice2: u16,
    low: [[u16; 8]; POS_STATES_MAX],
    mid: [[u16; 8]; POS_STATES_MAX],
    high: [u16; 256],
}

impl LenDecoder {
    fn new() -> Self {
        LenDecoder {
            choice: PROB_INIT,
            choice2: PROB_INIT,
            low: [[PROB_INIT; 8]; POS_STATES_MAX],
            mid: [[PROB_INIT; 8]; POS_STATES_MAX],
            high: [PROB_INIT; 256],
        }
    }

    fn decode<R: Read>(
        &mut self,
        rc: &mut RangeDecoder<R>,
        pos_state: usize,
    ) -> Result<usize, Stop> {
        if rc.bit(&mut self.choice)? == 0 {
            return Ok(rc.bit_tree(&mut self.low[pos_state], 3)? as usize);
        }
        if rc.bit(&mut self.choice2)? == 0 {
            return Ok(8 + rc.bit_tree(&mut self.mid[pos_state], 3)? as usize);
        }
        Ok(16 + rc.bit_tree(&mut self.high, 8)? as usize)
    }
}

/// Decode the LZMA_Alone stream that `input` holds, up to `max_out` bytes of
/// output (a stream still going at that point ends with [`End::Limit`]).
/// What decoded before an error is returned with it: `xz -dc` prints it too.
///
/// Streams written one after another are all decoded, as 7-Zip and the LZMA
/// SDK decode them (round 107 S-H1: the first stream ended the decode, so an
/// empty or harmless stream in front of a key hid the key). Each stream
/// starts afresh (its own header, probabilities and positions), and its output
/// follows the one before. A stream that ends cleanly with more bytes after it
/// is followed by the next; bytes after it that are no stream end the decode
/// as [`End::DataError`], with everything decoded before them.
pub(crate) fn decode<R: Read>(input: R, max_out: usize) -> Decoded {
    let mut input = Input {
        inner: input,
        buf: Box::new([0u8; 8192]),
        pos: 0,
        len: 0,
    };
    let mut all = Vec::new();
    loop {
        let (out, end, rest) = decode_one(input, max_out.saturating_sub(all.len()));
        input = rest;
        all.extend_from_slice(&out);
        if end != End::Clean {
            all.truncate(max_out);
            return Decoded { out: all, end };
        }
        if input.at_end() {
            return Decoded {
                out: all,
                end: End::Clean,
            };
        }
        if all.len() >= max_out {
            all.truncate(max_out);
            return Decoded {
                out: all,
                end: End::Limit,
            };
        }
    }
}

/// One stream of [`decode`]: its output, how it ended, and the input after it.
fn decode_one<R: Read>(mut input: Input<R>, max_out: usize) -> (Vec<u8>, End, Input<R>) {
    let mut out = Vec::new();
    let mut header = [0u8; 13];
    for slot in header.iter_mut() {
        match input.byte() {
            Some(b) => *slot = b,
            None => return (out, End::Truncated, input),
        }
    }
    let props = header[0];
    if props >= 225 {
        return (out, End::DataError, input);
    }
    let lc = u32::from(props % 9);
    let lp = u32::from((props / 9) % 5);
    let pb = u32::from(props / 45);
    let size = u64::from_le_bytes([
        header[5], header[6], header[7], header[8], header[9], header[10], header[11], header[12],
    ]);
    let known_size = (size != u64::MAX).then_some(size);
    let mut rc = RangeDecoder {
        input,
        range: 0,
        code: 0,
    };
    let end = match rc.init() {
        Ok(()) => run(&mut rc, &mut out, lc, lp, pb, known_size, max_out),
        Err(Stop::Data) => End::DataError,
        Err(Stop::Input) => End::Truncated,
    };
    out.truncate(max_out);
    (out, end, rc.input)
}

fn run<R: Read>(
    rc: &mut RangeDecoder<R>,
    out: &mut Vec<u8>,
    lc: u32,
    lp: u32,
    pb: u32,
    known_size: Option<u64>,
    max_out: usize,
) -> End {
    match symbols(rc, out, lc, lp, pb, known_size, max_out) {
        Ok(end) => end,
        Err(Stop::Data) => End::DataError,
        Err(Stop::Input) => End::Truncated,
    }
}

#[allow(clippy::too_many_arguments)]
fn symbols<R: Read>(
    rc: &mut RangeDecoder<R>,
    out: &mut Vec<u8>,
    lc: u32,
    lp: u32,
    pb: u32,
    known_size: Option<u64>,
    max_out: usize,
) -> Result<End, Stop> {
    let mut literal_probs = vec![PROB_INIT; 0x300usize << (lc + lp)];
    let mut pos_slot = [[PROB_INIT; 64]; 4];
    let mut pos_decoders = [PROB_INIT; 1 + NUM_FULL_DISTANCES - END_POS_MODEL_INDEX as usize];
    let mut align = [PROB_INIT; 16];
    let mut is_match = [PROB_INIT; NUM_STATES << 4];
    let mut is_rep = [PROB_INIT; NUM_STATES];
    let mut is_rep_g0 = [PROB_INIT; NUM_STATES];
    let mut is_rep_g1 = [PROB_INIT; NUM_STATES];
    let mut is_rep_g2 = [PROB_INIT; NUM_STATES];
    let mut is_rep0_long = [PROB_INIT; NUM_STATES << 4];
    let mut len_decoder = LenDecoder::new();
    let mut rep_len_decoder = LenDecoder::new();
    let (mut rep0, mut rep1, mut rep2, mut rep3) = (0usize, 0usize, 0usize, 0usize);
    let mut state = 0usize;
    let pb_mask = (1usize << pb) - 1;
    let lp_mask = (1usize << lp) - 1;
    let mut next_deadline_check = 1usize << 20;
    loop {
        if let Some(size) = known_size {
            if out.len() as u64 >= size {
                return Ok(End::Clean);
            }
        }
        if out.len() >= max_out {
            return Ok(End::Limit);
        }
        if out.len() >= next_deadline_check {
            next_deadline_check += 1 << 20;
            if crate::safety::deadline_passed() {
                return Ok(End::Deadline);
            }
        }
        let pos = out.len();
        let pos_state = pos & pb_mask;
        if rc.bit(&mut is_match[(state << 4) + pos_state])? == 0 {
            let prev = out.last().copied().map_or(0u32, u32::from);
            let lit_state = ((pos & lp_mask) << lc) + (prev >> (8 - lc)) as usize;
            let probs = &mut literal_probs[0x300 * lit_state..0x300 * (lit_state + 1)];
            let mut symbol = 1usize;
            if state >= 7 {
                let mut match_byte = u32::from(out[pos - rep0 - 1]);
                while symbol < 0x100 {
                    let match_bit = ((match_byte >> 7) & 1) as usize;
                    match_byte <<= 1;
                    let bit = rc.bit(&mut probs[((1 + match_bit) << 8) + symbol])? as usize;
                    symbol = (symbol << 1) | bit;
                    if match_bit != bit {
                        break;
                    }
                }
            }
            while symbol < 0x100 {
                symbol = (symbol << 1) | rc.bit(&mut probs[symbol])? as usize;
            }
            out.push((symbol - 0x100) as u8);
            state = if state < 4 {
                0
            } else if state < 10 {
                state - 3
            } else {
                state - 6
            };
            continue;
        }
        let mut len;
        if rc.bit(&mut is_rep[state])? != 0 {
            if out.is_empty() {
                return Err(Stop::Data);
            }
            if rc.bit(&mut is_rep_g0[state])? == 0 {
                if rc.bit(&mut is_rep0_long[(state << 4) + pos_state])? == 0 {
                    state = if state < 7 { 9 } else { 11 };
                    let b = out[out.len() - rep0 - 1];
                    out.push(b);
                    continue;
                }
            } else {
                let dist;
                if rc.bit(&mut is_rep_g1[state])? == 0 {
                    dist = rep1;
                } else {
                    if rc.bit(&mut is_rep_g2[state])? == 0 {
                        dist = rep2;
                    } else {
                        dist = rep3;
                        rep3 = rep2;
                    }
                    rep2 = rep1;
                }
                rep1 = rep0;
                rep0 = dist;
            }
            len = rep_len_decoder.decode(rc, pos_state)?;
            state = if state < 7 { 8 } else { 11 };
        } else {
            rep3 = rep2;
            rep2 = rep1;
            rep1 = rep0;
            len = len_decoder.decode(rc, pos_state)?;
            state = if state < 7 { 7 } else { 10 };
            let dist = decode_distance(rc, &mut pos_slot, &mut pos_decoders, &mut align, len)?;
            if dist == 0xFFFF_FFFF {
                // The end marker.
                return Ok(End::Clean);
            }
            rep0 = dist as usize;
            if rep0 >= out.len() {
                return Err(Stop::Data);
            }
        }
        len += MATCH_MIN_LEN;
        let mut truncated = false;
        if let Some(size) = known_size {
            let left = size.saturating_sub(out.len() as u64);
            if (len as u64) > left {
                len = left as usize;
                truncated = true;
            }
        }
        for _ in 0..len {
            let b = out[out.len() - rep0 - 1];
            out.push(b);
        }
        if truncated {
            return Ok(End::DataError);
        }
    }
}

fn decode_distance<R: Read>(
    rc: &mut RangeDecoder<R>,
    pos_slot: &mut [[u16; 64]; 4],
    pos_decoders: &mut [u16],
    align: &mut [u16; 16],
    len: usize,
) -> Result<u32, Stop> {
    let len_state = len.min(3);
    let slot = rc.bit_tree(&mut pos_slot[len_state], 6)?;
    if slot < 4 {
        return Ok(slot);
    }
    let num_direct_bits = (slot >> 1) - 1;
    let mut dist = (2 | (slot & 1)) << num_direct_bits;
    if slot < END_POS_MODEL_INDEX {
        let base = (dist - slot) as usize;
        dist = dist.wrapping_add(rc.bit_tree_reverse(&mut pos_decoders[base..], num_direct_bits)?);
    } else {
        dist = dist.wrapping_add(rc.direct_bits(num_direct_bits - 4)? << 4);
        dist = dist.wrapping_add(rc.bit_tree_reverse(&mut align[..], 4)?);
    }
    Ok(dist)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `lzma.compress(b"hello hello hello hello\n", format=lzma.FORMAT_ALONE)`
    /// (Python's liblzma binding; the same bytes as `xz --format=lzma`).
    const HELLO: &[u8] = &[
        0x5d, 0x00, 0x00, 0x80, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x34,
        0x19, 0x49, 0xee, 0x8d, 0xe9, 0x56, 0x0a, 0xc1, 0xb6, 0x20, 0xb7, 0xff, 0xff, 0xba, 0x34,
        0x00, 0x00,
    ];

    #[test]
    fn decodes_a_stream_xz_wrote() {
        let d = decode(HELLO, 1 << 20);
        assert_eq!(d.end, End::Clean);
        assert_eq!(d.out, b"hello hello hello hello\n");
    }

    #[test]
    fn a_limit_and_a_truncated_stream() {
        let d = decode(HELLO, 5);
        assert_eq!(d.end, End::Limit);
        assert_eq!(d.out, b"hello");
        let d = decode(&HELLO[..20], 1 << 20);
        assert_eq!(d.end, End::Truncated);
    }

    /// Round 107 S-H1: a stream after the first is decoded too, after an
    /// empty stream as after a harmless one; a decode bound reached between
    /// streams is a limit, and bytes after a stream that are no stream end it.
    #[test]
    fn concatenated_streams_are_all_decoded() {
        // An empty stream: a stated size of 0 and the range coder's 5 bytes.
        let mut empty = vec![0x5d, 0x00, 0x00, 0x80, 0x00];
        empty.extend_from_slice(&[0u8; 8]);
        empty.extend_from_slice(&[0u8; 5]);
        let mut two = empty.clone();
        two.extend_from_slice(HELLO);
        let d = decode(&two[..], 1 << 20);
        assert_eq!(d.end, End::Clean);
        assert_eq!(d.out, b"hello hello hello hello\n");
        let mut three = HELLO.to_vec();
        three.extend_from_slice(HELLO);
        three.extend_from_slice(&empty);
        let d = decode(&three[..], 1 << 20);
        assert_eq!(d.end, End::Clean);
        assert_eq!(d.out, b"hello hello hello hello\nhello hello hello hello\n");
        let d = decode(&three[..], 24);
        assert_eq!(d.end, End::Limit);
        assert_eq!(d.out.len(), 24);
        let mut junk = HELLO.to_vec();
        junk.extend_from_slice(&[0xffu8; 32]);
        let d = decode(&junk[..], 1 << 20);
        assert_eq!(d.end, End::DataError);
        assert_eq!(d.out, b"hello hello hello hello\n");
    }

    #[test]
    fn text_and_zeros_do_not_decode() {
        assert!(!header_candidate(b"sqsh -S prod -U sa -i q.sql\n"));
        // Zeros are a header with a stated size of 0: a stream of nothing,
        // as `xz` reads it.
        let d = decode(&[0u8; 4096][..], 1 << 20);
        assert!(d.out.is_empty());
    }
}
