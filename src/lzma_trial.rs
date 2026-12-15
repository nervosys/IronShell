//! A bounded LZMA_Alone decoder for the private-key gate (round 106a S-H2,
//! round 108 D-M1).
//!
//! LZMA_Alone (`.lzma`, `xz --format=lzma`, the LZMA SDK's `lzma e`) has no
//! magic number. Round 104a recognised it by the shape of its 13-byte header,
//! and a header field at a value the shape rule did not take (an uncompressed
//! size of exactly 2^38, which `xz --format=lzma` decodes) let a key through,
//! while ordinary files whose first bytes fit the shape (MATLAB v4 `.mat`
//! data) were refused. The stream is recognised by decoding it: what decodes
//! is judged, and a file that does not decode is not LZMA.
//!
//! The decoder follows the LZMA specification's reference decoder (Igor
//! Pavlov's `LzmaSpec.cpp`, public domain), and accepts every stream any of
//! the real decoders accepts, so that whatever one of them prints before it
//! stops is a prefix of what this one returns, and judging this one's output
//! judges every decoder's:
//!
//! - the properties byte is taken below 225 with any `lc` and `lp` (the LZMA
//!   SDK, 7-Zip and xz-java take `lc + lp > 4`; liblzma, and so `xz` and
//!   Python's `lzma`, refuse it);
//! - the dictionary size is any value (liblzma, the SDK and xz-java raise one
//!   below 4 KiB to 4 KiB; 7-Zip's `.lzma` reader also wants `2^n` or
//!   `3 * 2^n`, and `xz` without `--format=lzma` wants `2^n` or `2^n + 2^(n-1)`);
//! - the uncompressed size only ends the stream (an end marker ends it too);
//!   no size is refused (7-Zip refuses one of 2^56 or more, `xz` without
//!   `--format=lzma` one of 2^38 or more, xz-java one of 2^63 or more);
//! - streams written one after another are all decoded, as 7-Zip does
//!   (round 107 S-H1).
//!
//! What every real decoder does check is checked here too, as they check it
//! (round 108 D-M1, where ordinary sparse arrays were decoded as endless
//! streams of zeros and refused as LZMA data past 64 MiB): a match distance
//! must reach no further back than what was decoded and than the dictionary
//! (the SDK and 7-Zip check it against the header's size raised to 4 KiB,
//! liblzma and xz-java against that size rounded up to 16 bytes plus a few
//! hundred bytes of their buffer; this decoder takes the header's size
//! raised to 4 KiB, rounded up to 16, plus 4 KiB, so it never refuses a
//! distance one of them takes). The history is kept in a window of that
//! size, bounded at [`WINDOW_MAX`]; a distance past what the window holds
//! that a decoder would take ends the decode as a limit (it cannot be
//! judged), unless every byte that left the window was 0.
//!
//! A run of zero literals is decoded in time proportional to the input it
//! reads, not to the output: while the range coder's code is 0 and the next
//! input bytes are 0, every bit decodes as 0, so every decoder emits literal
//! 0 bytes, and once the probabilities of that path are at their bound the
//! range coder's range follows a fixed map, which this decoder steps through
//! and, once it repeats, skips whole cycles of (a raw dump of a sparse
//! numeric array, whose header fields fit LZMA_Alone's, is such a run). The
//! output keeps [`ZERO_RUN_KEPT`] bytes of such a run, so its bound counts
//! what can hold a key: no private key holds a run of 4 KiB of zero bytes,
//! and a rule that reads zeros (DER padding, text with NUL bytes) reads 4 KiB
//! of them as it reads more.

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
    /// The output reached the caller's bound with the stream still going, or
    /// a match reached further back than the window holds.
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

/// The most history the decoder keeps (a dictionary larger than this is
/// read up to it).
const WINDOW_MAX: usize = 64 << 20;
/// The smallest dictionary every decoder uses, whatever the header says.
const DICT_MIN: u64 = 4096;
/// What is added to the header's dictionary size before a distance is
/// refused: liblzma and xz-java may take a few hundred bytes past it.
const DICT_SLACK: u64 = 4096;
/// The zero bytes of a fast-decoded run that the output keeps.
pub(crate) const ZERO_RUN_KEPT: usize = 4096;
/// The most literals the zero-run decoder steps through looking for the
/// range coder's cycle before it gives up looking (it still decodes).
const CYCLE_SEARCH_MAX: u64 = 1 << 22;

const BIT_MODEL_TOTAL: u32 = 1 << 11;
const PROB_INIT: u16 = (BIT_MODEL_TOTAL / 2) as u16;
/// The largest a probability gets: `(2048 - 2017) >> 5` is 0.
const PROB_MAX: u16 = 2017;
const MOVE_BITS: u32 = 5;
const TOP: u32 = 1 << 24;
const NUM_STATES: usize = 12;
const POS_STATES_MAX: usize = 16;
const END_POS_MODEL_INDEX: u32 = 14;
const NUM_FULL_DISTANCES: usize = 128;
const MATCH_MIN_LEN: usize = 2;
const INPUT_BUF: usize = 64 * 1024;

struct Input<R: Read> {
    inner: R,
    buf: Box<[u8]>,
    pos: usize,
    len: usize,
    eof: bool,
}

impl<R: Read> Input<R> {
    fn refill(&mut self) -> bool {
        if self.eof {
            return false;
        }
        loop {
            match self.inner.read(&mut self.buf[..]) {
                Ok(0) => {
                    self.eof = true;
                    return false;
                }
                Ok(n) => {
                    self.len = n;
                    self.pos = 0;
                    return true;
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => {
                    self.eof = true;
                    return false;
                }
            }
        }
    }

    /// Whether every byte has been read (a read error counts as the end).
    fn at_end(&mut self) -> bool {
        self.pos >= self.len && !self.refill()
    }

    fn byte(&mut self) -> Option<u8> {
        if self.pos == self.len && !self.refill() {
            return None;
        }
        let b = self.buf[self.pos];
        self.pos += 1;
        Some(b)
    }

    /// How many zero bytes come next, as far as the buffer holds them (the
    /// unread bytes are moved to its start and more are read while every
    /// byte buffered is 0). Nothing is consumed.
    fn zeros_ahead(&mut self) -> usize {
        loop {
            let unread = &self.buf[self.pos..self.len];
            let zeros = unread.iter().position(|&b| b != 0).unwrap_or(unread.len());
            if zeros < unread.len() || self.eof {
                return zeros;
            }
            if self.pos > 0 {
                self.buf.copy_within(self.pos..self.len, 0);
                self.len -= self.pos;
                self.pos = 0;
            }
            if self.len == self.buf.len() {
                return zeros;
            }
            match self.inner.read(&mut self.buf[self.len..]) {
                Ok(0) => self.eof = true,
                Ok(n) => self.len += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => self.eof = true,
            }
        }
    }
}

/// Why a symbol could not be decoded.
enum Stop {
    Data,
    Input,
    /// A match reached past the window, or the deadline passed.
    Bound(End),
}

struct RangeDecoder<'a, R: Read> {
    input: &'a mut Input<R>,
    range: u32,
    code: u32,
}

impl<R: Read> RangeDecoder<'_, R> {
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
            self.normalize()?;
            self.range >>= 1;
            self.code = self.code.wrapping_sub(self.range);
            let t = 0u32.wrapping_sub(self.code >> 31);
            self.code = self.code.wrapping_add(self.range & t);
            res = (res << 1).wrapping_add(t.wrapping_add(1));
        }
        Ok(res)
    }

    /// One bit. The range is brought back above [`TOP`] before the bit,
    /// not after it, as liblzma and the LZMA SDK do: the last symbol of a
    /// truncated input then decodes without the byte that would follow it,
    /// as theirs does (round 108: the reference decoder's order stopped one
    /// byte short of what `xz -dc` printed for such an input).
    fn bit(&mut self, prob: &mut u16) -> Result<u32, Stop> {
        self.normalize()?;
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

/// The decoded history a match copies from: the last `cap` bytes, and
/// whether every byte older than them was 0.
struct Window {
    buf: Vec<u8>,
    cap: usize,
    /// Where the next byte goes once the window is full (its oldest byte).
    pos: usize,
    older_zero: bool,
}

impl Window {
    fn new(cap: usize) -> Self {
        Window {
            buf: Vec::new(),
            cap,
            pos: 0,
            older_zero: true,
        }
    }

    #[inline]
    fn push(&mut self, b: u8) {
        if self.buf.len() < self.cap {
            self.buf.push(b);
        } else {
            let old = std::mem::replace(&mut self.buf[self.pos], b);
            if old != 0 {
                self.older_zero = false;
            }
            self.pos += 1;
            if self.pos == self.cap {
                self.pos = 0;
            }
        }
    }

    /// The byte `dist` bytes back (0 is the last one), when it is known: in
    /// the window, or older and every older byte was 0. The caller has
    /// checked that it was decoded.
    #[inline]
    fn get(&self, dist: usize) -> Option<u8> {
        let n = self.buf.len();
        if dist < n {
            let end = if n < self.cap { n } else { self.pos };
            let i = if dist < end {
                end - dist - 1
            } else {
                end + n - dist - 1
            };
            Some(self.buf[i])
        } else if self.older_zero {
            Some(0)
        } else {
            None
        }
    }

    fn push_zeros(&mut self, mut k: u64) {
        let room = (self.cap - self.buf.len()) as u64;
        if room > 0 {
            let take = k.min(room) as usize;
            self.buf.resize(self.buf.len() + take, 0);
            k -= take as u64;
        }
        if k == 0 {
            return;
        }
        if k >= self.cap as u64 {
            if self.buf.iter().any(|&b| b != 0) {
                self.older_zero = false;
            }
            self.buf.fill(0);
            self.pos = ((self.pos as u64 + k) % self.cap as u64) as usize;
            return;
        }
        let k = k as usize;
        let first = k.min(self.cap - self.pos);
        let second = k - first;
        let a = &mut self.buf[self.pos..self.pos + first];
        if a.iter().any(|&x| x != 0) {
            self.older_zero = false;
        }
        a.fill(0);
        if second > 0 {
            let w = &mut self.buf[..second];
            if w.iter().any(|&x| x != 0) {
                self.older_zero = false;
            }
            w.fill(0);
        }
        self.pos = (self.pos + k) % self.cap;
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
        rc: &mut RangeDecoder<'_, R>,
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
/// starts afresh (its own header, probabilities, positions and history), and
/// its output follows the one before. A stream that ends cleanly with more
/// bytes after it is followed by the next; bytes after it that are no stream
/// end the decode as [`End::DataError`], with everything decoded before them.
///
/// A run of zero literals keeps [`ZERO_RUN_KEPT`] bytes in the output (see
/// the module's notes), so `max_out` bounds the rest.
pub(crate) fn decode<R: Read>(input: R, max_out: usize) -> Decoded {
    decode_with(input, max_out, Some(ZERO_RUN_KEPT))
}

/// [`decode`], keeping `zero_run_kept` bytes of a run of zero literals, or
/// with every literal decoded one by one (`None`, for tests that check the
/// two decode the same bytes).
pub(crate) fn decode_with<R: Read>(
    input: R,
    max_out: usize,
    zero_run_kept: Option<usize>,
) -> Decoded {
    let mut input = Input {
        inner: input,
        buf: vec![0u8; INPUT_BUF].into_boxed_slice(),
        pos: 0,
        len: 0,
        eof: false,
    };
    let mut out = Vec::new();
    loop {
        let end = decode_one(&mut input, &mut out, max_out, zero_run_kept);
        if end != End::Clean {
            out.truncate(max_out);
            return Decoded { out, end };
        }
        if input.at_end() {
            return Decoded {
                out,
                end: End::Clean,
            };
        }
        if out.len() >= max_out {
            out.truncate(max_out);
            return Decoded {
                out,
                end: End::Limit,
            };
        }
    }
}

/// One stream of [`decode`], its output appended to `out`.
fn decode_one<R: Read>(
    input: &mut Input<R>,
    out: &mut Vec<u8>,
    max_out: usize,
    zero_run_kept: Option<usize>,
) -> End {
    let mut header = [0u8; 13];
    for slot in header.iter_mut() {
        match input.byte() {
            Some(b) => *slot = b,
            None => return End::Truncated,
        }
    }
    let props = header[0];
    if props >= 225 {
        return End::DataError;
    }
    let lc = u32::from(props % 9);
    let lp = u32::from((props / 9) % 5);
    let pb = u32::from(props / 45);
    let dict = u64::from(u32::from_le_bytes([
        header[1], header[2], header[3], header[4],
    ]));
    let dict_limit = ((dict.max(DICT_MIN) + 15) & !15) + DICT_SLACK;
    let size = u64::from_le_bytes([
        header[5], header[6], header[7], header[8], header[9], header[10], header[11], header[12],
    ]);
    let known_size = (size != u64::MAX).then_some(size);
    let mut rc = RangeDecoder {
        input,
        range: 0,
        code: 0,
    };
    if let Err(stop) = rc.init() {
        return stop_end(stop);
    }
    if known_size == Some(0) {
        return End::Clean;
    }
    let mut stream = Stream::new(lc, lp, pb, dict_limit, known_size);
    match stream.symbols(&mut rc, out, max_out, zero_run_kept) {
        Ok(End::Clean) => {
            // The range coder's last normalization belongs to this stream:
            // the LZMA SDK and 7-Zip read it before the next stream's header
            // (a missing byte at the input's end changes nothing decoded).
            let _ = rc.normalize();
            End::Clean
        }
        Ok(end) => end,
        Err(stop) => stop_end(stop),
    }
}

fn stop_end(stop: Stop) -> End {
    match stop {
        Stop::Data => End::DataError,
        Stop::Input => End::Truncated,
        Stop::Bound(end) => end,
    }
}

/// The decoder's state for one stream.
struct Stream {
    lc: u32,
    lp: u32,
    pb: u32,
    dict_limit: u64,
    known_size: Option<u64>,
    /// Bytes decoded in this stream (the output keeps fewer of a zero run).
    total: u64,
    window: Window,
    literal_probs: Vec<u16>,
    pos_slot: [[u16; 64]; 4],
    pos_decoders: [u16; 1 + NUM_FULL_DISTANCES - END_POS_MODEL_INDEX as usize],
    align: [u16; 16],
    is_match: [u16; NUM_STATES << 4],
    is_rep: [u16; NUM_STATES],
    is_rep_g0: [u16; NUM_STATES],
    is_rep_g1: [u16; NUM_STATES],
    is_rep_g2: [u16; NUM_STATES],
    is_rep0_long: [u16; NUM_STATES << 4],
    len_decoder: LenDecoder,
    rep_len_decoder: LenDecoder,
}

impl Stream {
    fn new(lc: u32, lp: u32, pb: u32, dict_limit: u64, known_size: Option<u64>) -> Self {
        Stream {
            lc,
            lp,
            pb,
            dict_limit,
            known_size,
            total: 0,
            window: Window::new(dict_limit.min(WINDOW_MAX as u64) as usize),
            literal_probs: vec![PROB_INIT; 0x300usize << (lc + lp)],
            pos_slot: [[PROB_INIT; 64]; 4],
            pos_decoders: [PROB_INIT; 1 + NUM_FULL_DISTANCES - END_POS_MODEL_INDEX as usize],
            align: [PROB_INIT; 16],
            is_match: [PROB_INIT; NUM_STATES << 4],
            is_rep: [PROB_INIT; NUM_STATES],
            is_rep_g0: [PROB_INIT; NUM_STATES],
            is_rep_g1: [PROB_INIT; NUM_STATES],
            is_rep_g2: [PROB_INIT; NUM_STATES],
            is_rep0_long: [PROB_INIT; NUM_STATES << 4],
            len_decoder: LenDecoder::new(),
            rep_len_decoder: LenDecoder::new(),
        }
    }

    #[inline]
    fn put(&mut self, out: &mut Vec<u8>, b: u8) {
        self.window.push(b);
        out.push(b);
        self.total += 1;
    }

    /// Whether a distance is one every decoder refuses: past what was
    /// decoded, or past the dictionary.
    #[inline]
    fn distance_invalid(&self, dist: usize) -> bool {
        dist as u64 >= self.total.min(self.dict_limit)
    }

    fn symbols<R: Read>(
        &mut self,
        rc: &mut RangeDecoder<'_, R>,
        out: &mut Vec<u8>,
        max_out: usize,
        zero_run_kept: Option<usize>,
    ) -> Result<End, Stop> {
        let (lc, pb_mask, lp_mask) = (self.lc, (1usize << self.pb) - 1, (1usize << self.lp) - 1);
        let (mut rep0, mut rep1, mut rep2, mut rep3) = (0usize, 0usize, 0usize, 0usize);
        let mut state = 0usize;
        let mut next_deadline_check = out.len() + (1 << 20);
        loop {
            if let Some(size) = self.known_size {
                if self.total >= size {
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
            if let Some(keep) = zero_run_kept {
                if rc.code == 0 && state == 0 && self.zero_literals_ready() {
                    let n = self.zero_literals(rc)?;
                    if n > 0 {
                        let kept = n.min(keep as u64).min((max_out - out.len()) as u64) as usize;
                        out.resize(out.len() + kept, 0);
                        continue;
                    }
                }
            }
            let pos = self.total as usize;
            let pos_state = pos & pb_mask;
            if rc.bit(&mut self.is_match[(state << 4) + pos_state])? == 0 {
                let prev = if self.total == 0 {
                    0
                } else {
                    u32::from(self.window.get(0).unwrap_or(0))
                };
                let lit_state = ((pos & lp_mask) << lc) + (prev >> (8 - lc)) as usize;
                let probs = &mut self.literal_probs[0x300 * lit_state..0x300 * (lit_state + 1)];
                let mut symbol = 1usize;
                if state >= 7 {
                    let mut match_byte = match self.window.get(rep0) {
                        Some(b) => u32::from(b),
                        None => return Ok(End::Limit),
                    };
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
                self.put(out, (symbol - 0x100) as u8);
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
            if rc.bit(&mut self.is_rep[state])? != 0 {
                if self.total == 0 {
                    return Err(Stop::Data);
                }
                if rc.bit(&mut self.is_rep_g0[state])? == 0 {
                    if rc.bit(&mut self.is_rep0_long[(state << 4) + pos_state])? == 0 {
                        state = if state < 7 { 9 } else { 11 };
                        let Some(b) = self.window.get(rep0) else {
                            return Ok(End::Limit);
                        };
                        self.put(out, b);
                        continue;
                    }
                } else {
                    let dist;
                    if rc.bit(&mut self.is_rep_g1[state])? == 0 {
                        dist = rep1;
                    } else {
                        if rc.bit(&mut self.is_rep_g2[state])? == 0 {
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
                len = self.rep_len_decoder.decode(rc, pos_state)?;
                state = if state < 7 { 8 } else { 11 };
            } else {
                rep3 = rep2;
                rep2 = rep1;
                rep1 = rep0;
                len = self.len_decoder.decode(rc, pos_state)?;
                state = if state < 7 { 7 } else { 10 };
                let dist = decode_distance(
                    rc,
                    &mut self.pos_slot,
                    &mut self.pos_decoders,
                    &mut self.align,
                    len,
                )?;
                if dist == 0xFFFF_FFFF {
                    // The end marker.
                    return Ok(End::Clean);
                }
                rep0 = dist as usize;
                if self.distance_invalid(rep0) {
                    return Err(Stop::Data);
                }
            }
            len += MATCH_MIN_LEN;
            let mut truncated = false;
            if let Some(size) = self.known_size {
                let left = size.saturating_sub(self.total);
                if (len as u64) > left {
                    len = left as usize;
                    truncated = true;
                }
            }
            for _ in 0..len {
                let Some(b) = self.window.get(rep0) else {
                    return Ok(End::Limit);
                };
                self.put(out, b);
            }
            if truncated {
                return Ok(End::DataError);
            }
        }
    }

    /// Whether the probabilities a zero literal decodes with (in state 0,
    /// after a 0 byte, at every position) are all at their bound, so that
    /// each of its bits moves the range coder the same way.
    fn zero_literals_ready(&self) -> bool {
        if self.total > 0 && self.window.get(0) != Some(0) {
            return false;
        }
        let pb_states = 1usize << self.pb;
        if self.is_match[..pb_states].iter().any(|&p| p != PROB_MAX) {
            return false;
        }
        (0..1usize << self.lp).all(|lp_state| {
            let base = 0x300 * (lp_state << self.lc);
            (0..8).all(|i| self.literal_probs[base + (1 << i)] == PROB_MAX)
        })
    }

    /// Decode a run of zero literals at once (see the module's notes): the
    /// code is 0, the state is 0 after a 0 byte and the probabilities are at
    /// their bound, so while the input bytes are 0 each literal is a 0 byte
    /// and moves only the range. Stops short of the input's next non-zero
    /// byte (the decode goes on from a symbol boundary), of the stated size,
    /// and at the deadline. Returns how many literals it decoded.
    fn zero_literals<R: Read>(&mut self, rc: &mut RangeDecoder<'_, R>) -> Result<u64, Stop> {
        // One literal reads at most one byte per bit.
        const MARGIN: usize = 9;
        let left = self
            .known_size
            .map_or(u64::MAX, |s| s.saturating_sub(self.total));
        let mut range = rc.range;
        let mut done = 0u64;
        // Brent's cycle search over the range after each literal.
        let mut power = 1u64;
        let mut lam = 0u64;
        let mut tortoise = range;
        let mut tortoise_read = 0u64;
        let mut read = 0u64;
        let mut cycle: Option<(u32, u64, u64)> = None;
        let mut next_deadline_check = 1u64 << 20;
        'outer: loop {
            let zeros = rc.input.zeros_ahead();
            if zeros < MARGIN {
                break;
            }
            let mut budget = zeros;
            loop {
                if done >= left {
                    break 'outer;
                }
                if done >= next_deadline_check {
                    next_deadline_check = done + (1 << 20);
                    if crate::safety::deadline_passed() {
                        rc.range = range;
                        self.total += done;
                        self.window.push_zeros(done);
                        return Err(Stop::Bound(End::Deadline));
                    }
                }
                if let Some((anchor, len, bytes)) = cycle {
                    if range == anchor && bytes > 0 {
                        let k = (budget as u64 / bytes).min((left - done) / len);
                        if k > 0 {
                            rc.input.pos += (k * bytes) as usize;
                            budget -= (k * bytes) as usize;
                            read += k * bytes;
                            done += k * len;
                            continue;
                        }
                    }
                }
                if budget < MARGIN {
                    // Read what the buffer held: look again.
                    continue 'outer;
                }
                let mut used = 0usize;
                for _ in 0..9 {
                    if range < TOP {
                        range <<= 8;
                        used += 1;
                    }
                    range = (range >> 11) * u32::from(PROB_MAX);
                }
                rc.input.pos += used;
                budget = budget.saturating_sub(used);
                read += used as u64;
                done += 1;
                if cycle.is_none() && done <= CYCLE_SEARCH_MAX {
                    lam += 1;
                    if range == tortoise {
                        cycle = Some((range, lam, read - tortoise_read));
                    } else if lam == power {
                        tortoise = range;
                        tortoise_read = read;
                        power *= 2;
                        lam = 0;
                    }
                }
            }
        }
        rc.range = range;
        self.total += done;
        self.window.push_zeros(done);
        Ok(done)
    }
}

fn decode_distance<R: Read>(
    rc: &mut RangeDecoder<'_, R>,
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

    /// `GET /index.html 200 OK\n` twelve times as LZMA_Alone (Python's `lzma`
    /// module wrote it, unknown size, an end marker).
    const LOG_HEX: &str = concat!(
        "5d00008000ffffffffffffffff00239146cb2b98489069e73814180d95e8a275",
        "1b1db58fd5c3ffa1b5167c8bfffff4af4000"
    );

    fn unhex(h: &str) -> Vec<u8> {
        (0..h.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
            .collect()
    }

    fn fnv(b: &[u8]) -> u64 {
        b.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, &x| {
            (h ^ u64::from(x)).wrapping_mul(0x0100_0000_01b3)
        })
    }

    fn log() -> Vec<u8> {
        b"GET /index.html 200 OK\n".repeat(12)
    }

    #[test]
    fn decodes_a_stream_and_ends_clean() {
        let d = decode(&unhex(LOG_HEX)[..], 1 << 20);
        assert_eq!(d.end, End::Clean);
        assert_eq!(d.out, log());
    }

    #[test]
    fn a_truncated_stream_gives_a_prefix() {
        let full = unhex(LOG_HEX);
        for cut in 14..full.len() {
            let d = decode(&full[..cut], 1 << 20);
            assert_eq!(d.end, End::Truncated, "cut {cut}");
            assert!(log().starts_with(&d.out), "cut {cut}");
        }
    }

    #[test]
    fn the_output_bound_is_a_limit() {
        let d = decode(&unhex(LOG_HEX)[..], 10);
        assert_eq!(d.end, End::Limit);
        assert_eq!(d.out, &log()[..10]);
    }

    #[test]
    fn streams_one_after_another_are_all_decoded() {
        let one = unhex(LOG_HEX);
        let two = [one.clone(), one.clone()].concat();
        let d = decode(&two[..], 1 << 20);
        assert_eq!(d.end, End::Clean);
        assert_eq!(d.out, log().repeat(2));
        // Bytes after a stream that are no stream end the decode with
        // everything before them.
        let junk = [one, vec![0xff; 40]].concat();
        let d = decode(&junk[..], 1 << 20);
        assert_eq!(d.end, End::DataError);
        assert_eq!(d.out, log());
    }

    /// The fixtures of the differential check: each input with the length and
    /// FNV-1a 64 hash of what `xz --format=lzma -dc` (liblzma 5.8.4, as
    /// Python's `lzma` decodes) and `7z e -so -tlzma` (7-Zip 26.06) printed for
    /// it: valid streams with every kind of properties, a known size, matches
    /// further back than a patched dictionary takes, concatenation,
    /// truncation, trailing junk, a sparse array and junk with a candidate
    /// header. What each decoder printed must be a prefix of what this one
    /// returns, decoding literal by literal and through the zero-run path.
    const DIFFERENTIAL: &[(&str, &str, usize, u64, usize, u64)] = &[
        (
            "text",
            concat!(
                "5d00000100ffffffffffffffff00239146cb2b98489069e73814180d95e8a275",
                "1b1db58fd5c3ffa901f74cc8a2f224715261c60d0144837d6a3a399534d521b0",
                "a184ec3c2bfffff7d24000",
            ),
            1430,
            0x8d8801d346afc903,
            1430,
            0x8d8801d346afc903,
        ),
        (
            "text_lc0_lp4_pb4",
            concat!(
                "d800000100ffffffffffffffff00239146820179a4dc64329e05c683a1b4d820",
                "19ce7c708abe07351deaa46ad7a8f8d8edd400287bcb3b5cf269b8b10469f4db",
                "df282205b3a44afffffad5a000",
            ),
            1430,
            0x8d8801d346afc903,
            1430,
            0x8d8801d346afc903,
        ),
        (
            "text_lc4_lp0_pb0",
            concat!(
                "0400000100ffffffffffffffff002391d1d1094c9fbdf9fa79a5b7bd815fd6f9",
                "319ece5a73cbc88880a3e82fe008b14d8e79abde64186f28b53a04eced23ae5d",
                "3844bd0a5bdffff02b3000",
            ),
            1430,
            0x8d8801d346afc903,
            1430,
            0x8d8801d346afc903,
        ),
        (
            "text_preset0",
            concat!(
                "5d00000100ffffffffffffffff00239146cb2b98489069e73814180d95e8a275",
                "1b19b457ab2bf25c1a25dbe5238ea13c86aae256bf1c95c8133acb4c2e31a0aa",
                "727b6ea7b163fffecc2000",
            ),
            1430,
            0x8d8801d346afc903,
            1430,
            0x8d8801d346afc903,
        ),
        (
            "text_known_size",
            concat!(
                "5d00000100960500000000000000239146cb2b98489069e73814180d95e8a275",
                "1b1db58fd5c3ffa901f74cc8a2f224715261c60d0144837d6a3a399534d521b0",
                "a184ec3c2bfffff7d24000",
            ),
            1430,
            0x8d8801d346afc903,
            1430,
            0x8d8801d346afc903,
        ),
        (
            "far",
            concat!(
                "5d00000100ffffffffffffffff0022080c43c82b1986f2b20523bf4f9994720c",
                "430b102a7d3188d56d51376b94e73a0e7de797b34a7bb882bdbcf25524a5a87f",
                "3f60fe5ccde08daa1fffda38a3ac4d86e306a0bccb5de49c70869a8944ed9e8d",
                "8fa3d2fac62ac3724e15e3dd41214b5a92038194f97448ab7eeff6deaa38b858",
                "e78bb030bd7b3503a2d9a73f1a5b60e5132e3e631a5c58b47ddf2525f9ed7a24",
                "9e884f3169c5b2957f2099ad8736b221433f64c91c39058fdd78c607e33a8203",
                "ab967d5b52978764106cb6e78c54ee65b602818ca6ec3e2c972b4f9f9a0e59c9",
                "56fb069d7f28d57aaff3cdf2faab653d6668f715d391d0cecdf8c15f0481e620",
                "4690ac60dc0797f16a8e06d5e30dd3a006b9b0bf81b1a445b8b04b62d9637bb1",
                "2ac8d54a26a17f8b5eb4cbefebea71ac59b3db2b18c5ca2fbb6ddbbe8e85d752",
                "2f41e3202694fc8b8a1da705281f3bdd751f25599d791c8edbc23d8e1aedc628",
                "ecfd6d6a6757d3c136fc9bc4bef5b99aff6b43dcad99627c0398853ffe26e880",
            ),
            9604,
            0xadd2de7bb467bfb7,
            9604,
            0xadd2de7bb467bfb7,
        ),
        (
            "far_dict_4096",
            concat!(
                "5d00100000ffffffffffffffff0022080c43c82b1986f2b20523bf4f9994720c",
                "430b102a7d3188d56d51376b94e73a0e7de797b34a7bb882bdbcf25524a5a87f",
                "3f60fe5ccde08daa1fffda38a3ac4d86e306a0bccb5de49c70869a8944ed9e8d",
                "8fa3d2fac62ac3724e15e3dd41214b5a92038194f97448ab7eeff6deaa38b858",
                "e78bb030bd7b3503a2d9a73f1a5b60e5132e3e631a5c58b47ddf2525f9ed7a24",
                "9e884f3169c5b2957f2099ad8736b221433f64c91c39058fdd78c607e33a8203",
                "ab967d5b52978764106cb6e78c54ee65b602818ca6ec3e2c972b4f9f9a0e59c9",
                "56fb069d7f28d57aaff3cdf2faab653d6668f715d391d0cecdf8c15f0481e620",
                "4690ac60dc0797f16a8e06d5e30dd3a006b9b0bf81b1a445b8b04b62d9637bb1",
                "2ac8d54a26a17f8b5eb4cbefebea71ac59b3db2b18c5ca2fbb6ddbbe8e85d752",
                "2f41e3202694fc8b8a1da705281f3bdd751f25599d791c8edbc23d8e1aedc628",
                "ecfd6d6a6757d3c136fc9bc4bef5b99aff6b43dcad99627c0398853ffe26e880",
            ),
            9300,
            0xe2cd2afa1e7b3467,
            9300,
            0xe2cd2afa1e7b3467,
        ),
        (
            "far_dict_0",
            concat!(
                "5d00000000ffffffffffffffff0022080c43c82b1986f2b20523bf4f9994720c",
                "430b102a7d3188d56d51376b94e73a0e7de797b34a7bb882bdbcf25524a5a87f",
                "3f60fe5ccde08daa1fffda38a3ac4d86e306a0bccb5de49c70869a8944ed9e8d",
                "8fa3d2fac62ac3724e15e3dd41214b5a92038194f97448ab7eeff6deaa38b858",
                "e78bb030bd7b3503a2d9a73f1a5b60e5132e3e631a5c58b47ddf2525f9ed7a24",
                "9e884f3169c5b2957f2099ad8736b221433f64c91c39058fdd78c607e33a8203",
                "ab967d5b52978764106cb6e78c54ee65b602818ca6ec3e2c972b4f9f9a0e59c9",
                "56fb069d7f28d57aaff3cdf2faab653d6668f715d391d0cecdf8c15f0481e620",
                "4690ac60dc0797f16a8e06d5e30dd3a006b9b0bf81b1a445b8b04b62d9637bb1",
                "2ac8d54a26a17f8b5eb4cbefebea71ac59b3db2b18c5ca2fbb6ddbbe8e85d752",
                "2f41e3202694fc8b8a1da705281f3bdd751f25599d791c8edbc23d8e1aedc628",
                "ecfd6d6a6757d3c136fc9bc4bef5b99aff6b43dcad99627c0398853ffe26e880",
            ),
            0,
            0xcbf29ce484222325,
            0,
            0xcbf29ce484222325,
        ),
        (
            "far_dict_8192",
            concat!(
                "5d00200000ffffffffffffffff0022080c43c82b1986f2b20523bf4f9994720c",
                "430b102a7d3188d56d51376b94e73a0e7de797b34a7bb882bdbcf25524a5a87f",
                "3f60fe5ccde08daa1fffda38a3ac4d86e306a0bccb5de49c70869a8944ed9e8d",
                "8fa3d2fac62ac3724e15e3dd41214b5a92038194f97448ab7eeff6deaa38b858",
                "e78bb030bd7b3503a2d9a73f1a5b60e5132e3e631a5c58b47ddf2525f9ed7a24",
                "9e884f3169c5b2957f2099ad8736b221433f64c91c39058fdd78c607e33a8203",
                "ab967d5b52978764106cb6e78c54ee65b602818ca6ec3e2c972b4f9f9a0e59c9",
                "56fb069d7f28d57aaff3cdf2faab653d6668f715d391d0cecdf8c15f0481e620",
                "4690ac60dc0797f16a8e06d5e30dd3a006b9b0bf81b1a445b8b04b62d9637bb1",
                "2ac8d54a26a17f8b5eb4cbefebea71ac59b3db2b18c5ca2fbb6ddbbe8e85d752",
                "2f41e3202694fc8b8a1da705281f3bdd751f25599d791c8edbc23d8e1aedc628",
                "ecfd6d6a6757d3c136fc9bc4bef5b99aff6b43dcad99627c0398853ffe26e880",
            ),
            9300,
            0xe2cd2afa1e7b3467,
            9300,
            0xe2cd2afa1e7b3467,
        ),
        (
            "concat",
            concat!(
                "5d00000100ffffffffffffffff00239146cb2b98489069e73814180d95e8a275",
                "1b1db58fd5c3ffa901f74cc8a2f224715261c60d0144837d6a3a399534d521b0",
                "a184ec3c2bfffff7d240005d00000100ffffffffffffffff0022080c43c82b19",
                "86f2b20523bf4f9994720c430b102a7d3188d56d51376b94e73a0e7de797b34a",
                "7bb882bdbcf25524a5a87f3f60fe5ccde08daa1fffda38a3ac4d86e306a0bccb",
                "5de49c70869a8944ed9e8d8fa3d2fac62ac3724e15e3dd41214b5a92038194f9",
                "7448ab7eeff6deaa38b858e78bb030bd7b3503a2d9a73f1a5b60e5132e3e631a",
                "5c58b47ddf2525f9ed7a249e884f3169c5b2957f2099ad8736b221433f64c91c",
                "39058fdd78c607e33a8203ab967d5b52978764106cb6e78c54ee65b602818ca6",
                "ec3e2c972b4f9f9a0e59c956fb069d7f28d57aaff3cdf2faab653d6668f715d3",
                "91d0cecdf8c15f0481e6204690ac60dc0797f16a8e06d5e30dd3a006b9b0bf81",
                "b1a445b8b04b62d9637bb12ac8d54a26a17f8b5eb4cbefebea71ac59b3db2b18",
                "c5ca2fbb6ddbbe8e85d7522f41e3202694fc8b8a1da705281f3bdd751f25599d",
                "791c8edbc23d8e1aedc628ecfd6d6a6757d3c136fc9bc4bef5b99aff6b43dcad",
                "99627c0398853ffe26e880",
            ),
            1430,
            0x8d8801d346afc903,
            11034,
            0xb4c25690b70063ed,
        ),
        (
            "trunc_14",
            "5d00000100ffffffffffffffff00",
            0,
            0xcbf29ce484222325,
            0,
            0xcbf29ce484222325,
        ),
        (
            "trunc_20",
            "5d00000100ffffffffffffffff00239146cb2b98",
            2,
            0x09021307b59bf859,
            2,
            0x09021307b59bf859,
        ),
        (
            "trunc_37",
            concat!(
                "5d00000100ffffffffffffffff00239146cb2b98489069e73814180d95e8a275",
                "1b1db58fd5",
            ),
            18,
            0xa8873dc83ed6bbd9,
            18,
            0xa8873dc83ed6bbd9,
        ),
        (
            "trunc_69",
            concat!(
                "5d00000100ffffffffffffffff00239146cb2b98489069e73814180d95e8a275",
                "1b1db58fd5c3ffa901f74cc8a2f224715261c60d0144837d6a3a399534d521b0",
                "a184ec3c2b",
            ),
            1209,
            0x71f0db0cc5ffea4c,
            1209,
            0x71f0db0cc5ffea4c,
        ),
        (
            "trunc_74",
            concat!(
                "5d00000100ffffffffffffffff00239146cb2b98489069e73814180d95e8a275",
                "1b1db58fd5c3ffa901f74cc8a2f224715261c60d0144837d6a3a399534d521b0",
                "a184ec3c2bfffff7d240",
            ),
            1430,
            0x8d8801d346afc903,
            1430,
            0x8d8801d346afc903,
        ),
        (
            "trailing_junk",
            concat!(
                "5d00000100ffffffffffffffff00239146cb2b98489069e73814180d95e8a275",
                "1b1db58fd5c3ffa901f74cc8a2f224715261c60d0144837d6a3a399534d521b0",
                "a184ec3c2bfffff7d240001c2e2bb8569d806c1251dcc9bee389120e",
            ),
            1430,
            0x8d8801d346afc903,
            1430,
            0x8d8801d346afc903,
        ),
        (
            "empty",
            "5d00000100ffffffffffffffff0083fffbffffc0000000",
            0,
            0xcbf29ce484222325,
            0,
            0xcbf29ce484222325,
        ),
        (
            "sparse",
            concat!(
                "5d00000100ffffffffffffffff00000000000000000000000000000000000000",
                "0000000000000000000000000000000000000000000000000000000000000000",
                "0000000000000000000000000000000000000000000000000000000000000000",
                "0000000000000000000000000000000000000000000000000000000000000000",
                "0000000000000000000000000000000000000000000000000000000000000000",
                "0000000000000000000000000000000000000000000000000000000000000000",
                "0000000000000000000000000000000000000000000000000000000000000000",
                "0000000000000000000000000000000000000000000000000000000000000000",
                "0000000000000000000000000000000000000000000000000000000000000000",
                "0000000000000000000000000000000000000000000000000000000000000000",
                "0000000000000000000000000000000000000000000000000000000000000000",
                "0000000000000000000000000000000000000000000000000000000000000000",
                "0000000000000000000000000000000000000000000000000000000000000000",
                "0000000000000000000000000000000000000000000000000000000000000000",
                "0000000000000000000000000000000000000000000000000000000000000000",
                "0000000000000000000000000000000000000000000000000000000000000000",
                "0000000000000000000000000000000000000000000000000000000000000000",
                "0000000000000000000000000000000000000000000000000000000000000000",
                "0000000000000000000000000000000000000000000000000700000000000000",
                "0000000000000000000000000000000000000000000000000000000000000000",
                "0000000000000000000000000000000000000000000000000000000000000000",
                "0000000000000000000000000000000000000000000000000000000000000000",
                "0000000000000000000000000000000000000000000000000000000000000000",
                "0000000000000000000000000000000000000000000000000000000000000000",
                "0000000000000000000000000000000000000000000000000000000000000000",
                "0000000000000000000000000000000000000000000000000000000000000000",
                "0000000000000000000000000000000000000000000000000000000000000000",
                "0000000000000000000000000000000000000000000000000000000000000000",
                "0000000000000000000000000000000000000000000000000000000000000000",
                "0000000000000000000000000000000000000000000000000000000000000000",
                "0000000000000000000000000000000000000000000000000000000000000000",
                "0000000000000000000000000000000000000000000000000000000000000000",
                "0000000000000000000000000000000000000000000000000000000000000000",
                "0000000000000000000000000000000000000000000000000000000000000000",
                "0000000000000000000000000000000000000000000000000000000000000000",
                "0000000000000000000000000000000000000000000000000000000000000000",
                "0000000000000000000000000000000000000000000000000000000000000000",
                "00000000000000000000000000000000",
            ),
            22238,
            0xf877eb4c5b402222,
            22238,
            0xf877eb4c5b402222,
        ),
        (
            "junk",
            concat!(
                "5d42bdf22106f0847762f0f3cb00764dc7072051159a0f89f2c6dacae344bb31",
                "1245fd6f84df9ad7c5b3d076ac0e8f53a7356c88913f20f6f72db022d24d0a96",
                "dad43c1617c1a98e78129e0327371065d095864f15ada0b846c1c0ebc5348adc",
                "799adf849bad05d4a10ac0441eaaeeb4b48efa0b1f0abd80e998a35aba5ea0bd",
                "8799c1350d439e71897aa75fde3134a4aa72e05628ac6fe68a733d1161a15d8e",
                "ae2bb042d7958aedb1d594d6d112d34f6602f4de7110e993ae7422923d7d1711",
                "65dc1906f63d57997a0ad31b3aae4081f41fb471653e3d577a8c4103f9cc198a",
                "7f89d81af2a5001c40173f1923f7102cfaa150a124b3c5c79bb88761a8db3f41",
                "01c2285b15bfebc216dc1bbefea1d7d6eb097d6f8a24d972da420ea6bf863eed",
                "3fc037a33402f24978c7162f32c05b0cae3e0d3af691992d127a36331fa65c27",
                "7b5c7fe8c981bccbb3d62ac078d352d4f74fcd4c5331fef7e25f4588654ba176",
                "97d3886f9d0b89f5c36658b87aa4f749d6f569ef0ef625cc17ef7578236f827b",
                "6184465f12825617a05dd82e2b3c2f879512b6e7ac030faba9dfc2f8276bfac8",
                "40a33d8c27dd39e08031bfbce6978736ad3afcb41e965d4c5bbde83f3748a9d7",
                "995feaf69f5a23365cc8b733888ac41b4515f58a7eb5aacee523b4fe394d8a33",
                "39395e60d5c8414acb63575b6780bd960fe3d0c4a19efe99f70f61013777fb58",
                "eb65636c12e339914e45ef2d190db87727ff09ada5a8b044291128af692066df",
                "71f8a13715d1276652c8fef222d86afa9b0bedeacde05ce91383bbbde5b9cd72",
                "016b84bd49eb63516b0b57ce560e473856e2fb5e1e0bcee5",
            ),
            0,
            0xcbf29ce484222325,
            0,
            0xcbf29ce484222325,
        ),
    ];

    #[test]
    fn what_xz_and_7zip_print_is_a_prefix_of_what_decodes() {
        for (name, hex, xz_len, xz_hash, sz_len, sz_hash) in DIFFERENTIAL {
            let input = unhex(hex);
            let slow = decode_with(&input[..], 1 << 24, None);
            let all = decode_with(&input[..], 1 << 24, Some(usize::MAX));
            assert_eq!(slow.out, all.out, "{name}: the zero-run path differs");
            assert_eq!(slow.end, all.end, "{name}");
            for (who, len, hash) in [("xz", xz_len, xz_hash), ("7z", sz_len, sz_hash)] {
                assert!(slow.out.len() >= *len, "{name}: {who} printed more");
                assert_eq!(
                    fnv(&slow.out[..*len]),
                    *hash,
                    "{name}: {who} printed other bytes"
                );
            }
        }
    }

    /// A literal-only LZMA_Alone encoder (the range encoder of the LZMA
    /// specification) for `zeros` zero bytes and then `payload`, with the
    /// size in the header and no end marker; the zero run's coded bytes are
    /// all 0 once its range repeats, so whole cycles of it are written at
    /// once. xz and 7-Zip decode what it writes to the zeros and the payload.
    fn zeros_then(zeros: u64, payload: &[u8]) -> Vec<u8> {
        struct Enc {
            low: u64,
            range: u32,
            cache: u8,
            cache_size: u64,
            out: Vec<u8>,
        }
        impl Enc {
            fn shift_low(&mut self) {
                if self.low < 0xFF00_0000 || self.low >= 1 << 32 {
                    let carry = (self.low >> 32) as u8;
                    let mut temp = self.cache;
                    loop {
                        self.out.push(temp.wrapping_add(carry));
                        temp = 0xFF;
                        self.cache_size -= 1;
                        if self.cache_size == 0 {
                            break;
                        }
                    }
                    self.cache = (self.low >> 24) as u8;
                }
                self.cache_size += 1;
                self.low = (self.low & 0x00FF_FFFF) << 8;
            }
            fn bit(&mut self, p: &mut u16, b: u32) {
                let bound = (self.range >> 11) * u32::from(*p);
                if b == 0 {
                    self.range = bound;
                    *p += (2048 - *p) >> 5;
                } else {
                    self.low += u64::from(bound);
                    self.range -= bound;
                    *p -= *p >> 5;
                }
                while self.range < TOP {
                    self.range <<= 8;
                    self.shift_low();
                }
            }
        }
        let mut e = Enc {
            low: 0,
            range: u32::MAX,
            cache: 0,
            cache_size: 1,
            out: Vec::new(),
        };
        // lc 3, lp 0, pb 2: the defaults.
        let mut is_match = [1024u16; 4];
        let mut lit = vec![1024u16; 0x300 << 3];
        let mut pos = 0u64;
        let mut prev = 0u8;
        let mut literal = |e: &mut Enc, byte: u8, pos: &mut u64| {
            e.bit(&mut is_match[(*pos & 3) as usize], 0);
            let base = 0x300 * usize::from(prev >> 5);
            let mut sym = 1usize;
            for i in (0..8).rev() {
                let b = u32::from(byte >> i) & 1;
                e.bit(&mut lit[base + sym], b);
                sym = (sym << 1) | b as usize;
            }
            *pos += 1;
            prev = byte;
        };
        let mut done = 0u64;
        let (mut power, mut lam) = (1u64, 0u64);
        let mut tortoise: Option<(u32, usize)> = None;
        let mut cycle: Option<(u32, u64, usize)> = None;
        while done < zeros {
            if let Some((anchor, len, bytes)) = cycle {
                if e.range == anchor && e.low == 0 && e.cache == 0 {
                    let k = (zeros - done) / len;
                    if k > 0 {
                        e.out.resize(e.out.len() + k as usize * bytes, 0);
                        pos += k * len;
                        done += k * len;
                        continue;
                    }
                }
            }
            literal(&mut e, 0, &mut pos);
            done += 1;
            if cycle.is_none() && done > 5000 && e.low == 0 {
                match tortoise {
                    None => {
                        tortoise = Some((e.range, e.out.len()));
                        lam = 0;
                    }
                    Some((r, at)) => {
                        lam += 1;
                        if e.range == r {
                            cycle = Some((r, lam, e.out.len() - at));
                        } else if lam == power {
                            tortoise = Some((e.range, e.out.len()));
                            power *= 2;
                            lam = 0;
                        }
                    }
                }
            }
        }
        for &b in payload {
            literal(&mut e, b, &mut pos);
        }
        for _ in 0..5 {
            e.shift_low();
        }
        let mut blob = vec![0x5d];
        blob.extend_from_slice(&(1u32 << 20).to_le_bytes());
        blob.extend_from_slice(&(zeros + payload.len() as u64).to_le_bytes());
        blob.extend_from_slice(&e.out);
        blob
    }

    #[test]
    fn a_zero_run_decodes_as_literal_by_literal() {
        let payload = b"after the zeros: a payload\n".repeat(3);
        let blob = zeros_then(300_000, &payload);
        let slow = decode_with(&blob[..], 1 << 24, None);
        assert_eq!(slow.end, End::Clean);
        assert_eq!(slow.out.len(), 300_000 + payload.len());
        assert!(slow.out.ends_with(&payload));
        let all = decode_with(&blob[..], 1 << 24, Some(usize::MAX));
        assert_eq!((all.out, all.end), (slow.out, slow.end));
        let kept = decode(&blob[..], 1 << 24);
        assert_eq!(kept.end, End::Clean);
        // The zeros decoded before the path's probabilities reach their
        // bound, then the kept part of the run, then the payload.
        assert!(kept.out.len() < 4 * ZERO_RUN_KEPT, "{}", kept.out.len());
        assert!(kept.out.ends_with(&payload));
    }

    /// A payload after more zeros than the trial's output bound (64 MiB in
    /// the gate) is reached and returned, in time proportional to the input:
    /// a crafted prefix of filler cannot push a key past the judgement.
    #[test]
    fn a_payload_after_100_mib_of_zeros_is_reached() {
        let payload = b"the payload after the filler\n".repeat(4);
        let blob = zeros_then(100 << 20, &payload);
        let started = std::time::Instant::now();
        let d = decode(&blob[..], (64 << 20) + 1);
        assert_eq!(d.end, End::Clean);
        assert!(d.out.ends_with(&payload));
        assert!(d.out.len() < 4 * ZERO_RUN_KEPT, "{}", d.out.len());
        let limit = if cfg!(debug_assertions) { 30 } else { 4 };
        assert!(started.elapsed().as_secs() < limit);
    }

    /// A raw sparse array (its first bytes fit the header) stops within a
    /// few KiB: the zeros decode as zero literals, and the first nonzero
    /// value is no LZMA symbol a decoder takes, or it never ends.
    #[test]
    fn a_sparse_array_is_decoded_briefly() {
        let mut a = vec![0u8; 4 << 20];
        a[0] = 0x5d;
        a[5..13].fill(0xff);
        let mut x = 7u32;
        for _ in 0..40 {
            x = x.wrapping_mul(1_103_515_245).wrapping_add(12345);
            let at = 64 + (x as usize % (a.len() - 64));
            a[at] = (x >> 16) as u8 | 1;
        }
        let started = std::time::Instant::now();
        let d = decode(&a[..], (64 << 20) + 1);
        assert_ne!(d.end, End::Limit);
        assert!(d.out.len() < 1 << 20, "{}", d.out.len());
        let limit = if cfg!(debug_assertions) { 30 } else { 2 };
        assert!(started.elapsed().as_secs() < limit);
    }
}
