//! A bounded LZMA decoder for the private-key gate (round 106a S-H2, round
//! 108 D-M1, round 110a).
//!
//! LZMA_Alone (`.lzma`, `xz --format=lzma`, the LZMA SDK's `lzma e`) has no
//! magic number. Round 104a recognised it by the shape of its 13-byte header,
//! and a header field at a value the shape rule did not take (an uncompressed
//! size of exactly 2^38, which `xz --format=lzma` decodes) let a key through,
//! while ordinary files whose first bytes fit the shape (MATLAB v4 `.mat`
//! data) were refused. The stream is recognised by decoding it: what decodes
//! is judged, and a file that does not decode is not LZMA.
//!
//! Round 110a S-H4: the two other wrappers 7-Zip opens by content are decoded
//! the same way: `.lzma86` (a filter byte, 0 or 1 for the x86 BCJ filter,
//! before an LZMA_Alone header) and LZMA-compressed Flash (`ZWS`: a version,
//! the file's length, the packed length and five property bytes, then the
//! raw LZMA data), each as 7-Zip decodes it ([`Wrapper`]).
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
//! - an end marker after the stated size is read, as 7-Zip's `LzmaDec` (in
//!   its `LZMA_FINISH_END` mode) and liblzma 5.4 and later read it: at the
//!   stated size a range coder whose code is not 0 must be followed by the
//!   marker, and the next stream starts after it (round 110a S-H2: the
//!   marker's bytes were read as the next stream's header, which failed, and
//!   a key in that next stream was never judged);
//! - streams written one after another are all decoded, as 7-Zip and
//!   Python's `lzma.decompress` do (round 107 S-H1).
//!
//! What every real decoder does check is checked here too, as they check it
//! (round 108 D-M1, where ordinary sparse arrays were decoded as endless
//! streams of zeros and refused as LZMA data past 64 MiB): a match distance
//! must reach no further back than what was decoded and than the dictionary
//! (the header's size raised to 4 KiB and rounded up to 16 bytes: round
//! 110a measured xz 5.8.4, 7-Zip and Python's `lzma` with dictionaries of 0,
//! 1 KiB, 4 KiB and 5000 bytes, and each takes a distance below that limit
//! and refuses one at it; round 108 added 4 KiB to it, and so decoded a
//! sparse array past the point where they all stop, into bytes no decoder
//! gives). The history is kept in a window of that
//! size, bounded at [`WINDOW_MAX`]; a distance past what the window holds
//! that a decoder would take ends the decode as a limit (it cannot be
//! judged), unless every byte that left the window was 0.
//!
//! Every byte decoded is returned, up to the caller's bound (round 110a
//! S-H1: round 108 kept only 4 KiB of a run of zero bytes, so a PKCS#8 key
//! with an 8 KiB attribute of zeros was judged shorter than it is and was
//! not recognised). A run of zero literals is still decoded in time
//! proportional to the input it reads, not to the output: while the range
//! coder's code is 0 and the next input bytes are 0, every bit decodes as 0,
//! so every decoder emits literal 0 bytes, and once the probabilities of that
//! path are at their bound the range coder's range follows a fixed map,
//! which this decoder steps through and, once it repeats, skips whole cycles
//! of; the bytes it writes are the same as decoding each literal (a test
//! checks the two decode alike). A raw dump of a sparse numeric array, whose
//! first bytes fit an LZMA header, is such a run. When every byte decoded so
//! far is 0, a stream that goes on past the bound is decoded on, counting
//! the zero bytes it writes, to see whether every byte it decodes is 0
//! ([`Decoded::all_zero`]): bytes that are all 0 hold no key, and are judged
//! as such whatever their number. Any other byte past the bound ends the
//! decode as a limit.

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
    /// What decoded, up to the caller's bound.
    pub out: Vec<u8>,
    pub end: End,
    /// Whether every byte the streams decoded to was 0, those past the bound
    /// included (none is lost: a byte that is not 0 past the bound ends the
    /// decode as [`End::Limit`]). Bytes that are all 0 hold no key.
    pub all_zero: bool,
    /// How many zero bytes were decoded past the bound (counted, not kept).
    #[cfg(test)]
    pub zeros_past: u64,
    /// How many zero bytes before `out` were dropped (see [`Sink::push`]):
    /// what the decoders print is that many zero bytes, then `out`.
    #[cfg(test)]
    pub skipped: u64,
}

/// The LZMA wrappers the gate decodes, each as 7-Zip reads it (round 110a
/// S-H4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Wrapper {
    /// LZMA_Alone: 13 header bytes, then the stream; streams may follow one
    /// another.
    Alone,
    /// `.lzma86` (the LZMA SDK's `Lzma86Enc`, 7-Zip's `lzma86` format): a
    /// filter byte (0 none, 1 the x86 BCJ filter, whose decoding is applied
    /// to what decodes), then an LZMA_Alone header and stream; streams may
    /// follow one another, each with its filter byte.
    Lzma86,
    /// LZMA-compressed Flash (`ZWS`): `ZWS`, a version byte, the length of
    /// the uncompressed file (its 8-byte header included), the packed length,
    /// five property bytes, then raw LZMA data that decodes to the file's
    /// body. 7-Zip extracts it as an uncompressed `FWS` file: the 8 bytes
    /// `FWS`, the version and the length, then the body, and that is what is
    /// returned.
    Swf,
}

/// The header and range-coder bytes every LZMA decoder requires before it
/// decodes a symbol: 13 header bytes whose first (the properties
/// `(pb * 5 + lp) * 9 + lc`) is below 225, then the range coder's first byte,
/// which is always 0. Only a decode says whether the rest is LZMA.
pub(crate) fn header_candidate(head: &[u8]) -> bool {
    head.len() >= 18 && head[0] < 225 && head[13] == 0
}

/// The wrappers whose header `head` (the first bytes of a file or member,
/// at least 22 when it has them) fits. Only a decode says whether the rest is
/// LZMA, and each that fits is decoded and judged.
pub(crate) fn wrappers(head: &[u8]) -> Vec<Wrapper> {
    let mut found = Vec::new();
    if header_candidate(head) {
        found.push(Wrapper::Alone);
    }
    if head.first().is_some_and(|&f| f <= 1) && header_candidate(&head[1..]) {
        found.push(Wrapper::Lzma86);
    }
    if head.len() >= 22 && head.starts_with(b"ZWS") && head[12] < 225 && head[17] == 0 {
        found.push(Wrapper::Swf);
    }
    found
}

/// The most history the decoder keeps (a dictionary larger than this is
/// read up to it).
const WINDOW_MAX: usize = 64 << 20;
/// The smallest dictionary every decoder uses, whatever the header says.
const DICT_MIN: u64 = 4096;
/// The most literals the zero-run decoder steps through looking for the
/// range coder's cycle before it gives up looking (it still decodes).
const CYCLE_SEARCH_MAX: u64 = 1 << 22;
/// The most work done past the caller's bound while every byte is 0: each
/// symbol decoded (a match of zeros is one, whatever its length; each zero
/// literal of a run decoded bit by bit is one). The zero-run path that skips
/// whole cycles costs time in proportion to its input and is not counted.
/// Past it the decode ends as a limit (round 110a: a sparse array's 76 MB of
/// zeros past the bound, which Python's `lzma` prints, is about 2^26).
const PAST_WORK_MAX: u64 = 1 << 28;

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

    /// How many bytes are buffered after making sure, where the input has
    /// them, that at least `n` are (the unread bytes are moved to the
    /// buffer's start first). Nothing is consumed.
    fn ensure(&mut self, n: usize) -> usize {
        while self.len - self.pos < n && !self.eof {
            if self.pos > 0 {
                self.buf.copy_within(self.pos..self.len, 0);
                self.len -= self.pos;
                self.pos = 0;
            }
            if self.len == self.buf.len() {
                break;
            }
            match self.inner.read(&mut self.buf[self.len..]) {
                Ok(0) => self.eof = true,
                Ok(n) => self.len += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => self.eof = true,
            }
        }
        self.len - self.pos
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
/// output (a stream still going at that point ends with [`End::Limit`],
/// unless every byte it decoded is 0: see [`Decoded::all_zero`]). What
/// decoded before an error is returned with it: `xz -dc` prints it too.
///
/// Streams written one after another are all decoded, as 7-Zip and the LZMA
/// SDK decode them (round 107 S-H1: the first stream ended the decode, so an
/// empty or harmless stream in front of a key hid the key). Each stream
/// starts afresh (its own header, probabilities, positions and history), and
/// its output follows the one before. A stream that ends cleanly with more
/// bytes after it is followed by the next; bytes after it that are no stream
/// end the decode as [`End::DataError`], with everything decoded before them.
#[cfg(test)]
pub(crate) fn decode<R: Read>(input: R, max_out: usize) -> Decoded {
    decode_wrapped(Wrapper::Alone, input, max_out)
}

/// [`decode`] of the data `wrapper` holds (round 110a S-H4).
pub(crate) fn decode_wrapped<R: Read>(wrapper: Wrapper, input: R, max_out: usize) -> Decoded {
    decode_impl(wrapper, input, max_out, true)
}

/// [`decode_wrapped`]; `fast` takes the zero-run path (tests turn it off to
/// check that both decode the same bytes).
fn decode_impl<R: Read>(wrapper: Wrapper, input: R, max_out: usize, fast: bool) -> Decoded {
    let mut input = Input {
        inner: input,
        buf: vec![0u8; INPUT_BUF].into_boxed_slice(),
        pos: 0,
        len: 0,
        eof: false,
    };
    let mut out = Vec::new();
    let mut sink = Sink {
        out: &mut out,
        max: max_out,
        nonzero: false,
        zeros_past: 0,
        past_work: 0,
        reset_work: 0,
        skipped: 0,
    };
    let end = if wrapper == Wrapper::Swf {
        decode_swf(&mut input, &mut sink, fast)
    } else {
        loop {
            let filter = if wrapper == Wrapper::Lzma86 {
                match input.byte() {
                    Some(f) if f <= 1 => f,
                    Some(_) => break End::DataError,
                    None => break End::Truncated,
                }
            } else {
                0
            };
            let start = sink.total();
            let end = match read_header(&mut input) {
                Ok(header) => decode_stream(&mut input, &mut sink, header, fast),
                Err(end) => end,
            };
            if filter == 1 {
                // This stream's bytes that are kept, and where the first of
                // them lies in the stream (a zero prefix may have been
                // dropped, see [`Sink::push`]).
                let at = start
                    .saturating_sub(sink.skipped)
                    .min(sink.out.len() as u64);
                let pos = sink.skipped + at - start;
                x86_decode(&mut sink.out[at as usize..], pos as u32);
            }
            if end != End::Clean {
                break end;
            }
            if input.at_end() {
                break End::Clean;
            }
            if crate::safety::deadline_passed() {
                break End::Deadline;
            }
        }
    };
    let all_zero = !sink.nonzero;
    #[cfg(test)]
    let (zeros_past, skipped) = (sink.zeros_past, sink.skipped);
    Decoded {
        out,
        end,
        all_zero,
        #[cfg(test)]
        zeros_past,
        #[cfg(test)]
        skipped,
    }
}

/// An LZMA stream's header: the properties byte, the dictionary size and the
/// uncompressed size, when it is stated.
struct Header {
    props: u8,
    dict: u32,
    size: Option<u64>,
}

/// The 13 bytes of an LZMA_Alone header.
fn read_header<R: Read>(input: &mut Input<R>) -> Result<Header, End> {
    let mut h = [0u8; 13];
    for slot in h.iter_mut() {
        *slot = input.byte().ok_or(End::Truncated)?;
    }
    if h[0] >= 225 {
        return Err(End::DataError);
    }
    let size = u64::from_le_bytes([h[5], h[6], h[7], h[8], h[9], h[10], h[11], h[12]]);
    Ok(Header {
        props: h[0],
        dict: u32::from_le_bytes([h[1], h[2], h[3], h[4]]),
        size: (size != u64::MAX).then_some(size),
    })
}

/// The `ZWS` wrapper: its 17-byte header, the 8 bytes of the `FWS` header
/// 7-Zip writes in front of the body, then the body, whose size is the
/// stated file length less those 8 bytes.
fn decode_swf<R: Read>(input: &mut Input<R>, sink: &mut Sink<'_>, fast: bool) -> End {
    let mut h = [0u8; 17];
    for slot in h.iter_mut() {
        match input.byte() {
            Some(b) => *slot = b,
            None => return End::Truncated,
        }
    }
    if !h.starts_with(b"ZWS") || h[12] >= 225 {
        return End::DataError;
    }
    for b in [b'F', b'W', b'S', h[3], h[4], h[5], h[6], h[7]] {
        if let Err(stop) = sink.push(b) {
            return stop_end(stop);
        }
    }
    let length = u32::from_le_bytes([h[4], h[5], h[6], h[7]]);
    let header = Header {
        props: h[12],
        dict: u32::from_le_bytes([h[13], h[14], h[15], h[16]]),
        size: Some(u64::from(length).saturating_sub(8)),
    };
    decode_stream(input, sink, header, fast)
}

/// Where decoded bytes go: kept up to the caller's bound; past it, counted
/// while every byte decoded is 0.
struct Sink<'a> {
    out: &'a mut Vec<u8>,
    max: usize,
    /// Whether a byte that is not 0 was decoded.
    nonzero: bool,
    zeros_past: u64,
    /// The work done past the bound (see [`PAST_WORK_MAX`]).
    past_work: u64,
    /// The zero bytes dropped from the start of the output: when every byte
    /// so far is 0 and the bound is reached, the first byte that is not 0
    /// starts what is kept again.
    skipped: u64,
    /// The probabilities set up for the streams decoded so far (each stream
    /// starts with all of them reset, as in every decoder).
    reset_work: u64,
}

impl Sink<'_> {
    #[inline]
    fn push(&mut self, b: u8) -> Result<(), Stop> {
        if self.out.len() < self.max {
            self.out.push(b);
            self.nonzero |= b != 0;
            return Ok(());
        }
        if b != 0 && !self.nonzero && self.past_work < PAST_WORK_MAX {
            // Every byte so far is 0, and a key starts with a byte that is
            // not (a DER SEQUENCE, a PEM line, a JSON object): what is kept
            // starts again here, so a key behind any run of zeros is judged
            // (the zeros dropped are counted in `skipped`).
            self.skipped += self.out.len() as u64 + self.zeros_past;
            self.zeros_past = 0;
            self.out.clear();
            self.out.push(b);
            self.nonzero = true;
            return Ok(());
        }
        if b != 0 || self.nonzero || self.past_work >= PAST_WORK_MAX {
            // Not all zero, or not proven so.
            self.nonzero = true;
            return Err(Stop::Bound(End::Limit));
        }
        self.zeros_past += 1;
        self.past_work += 1;
        Ok(())
    }

    /// `n` zero bytes at once (a zero run, or a match while every byte is 0),
    /// at the cost of `work` past the bound.
    fn push_zeros(&mut self, n: u64, work: u64) -> Result<(), Stop> {
        let room = (self.max - self.out.len()) as u64;
        let take = n.min(room) as usize;
        self.out.resize(self.out.len() + take, 0);
        let rest = n - take as u64;
        if rest > 0 {
            if self.nonzero || self.past_work >= PAST_WORK_MAX {
                self.nonzero = true;
                return Err(Stop::Bound(End::Limit));
            }
            self.past_work += work;
            self.zeros_past += rest;
        }
        Ok(())
    }

    /// How many bytes were decoded, kept or not.
    fn total(&self) -> u64 {
        self.skipped + self.out.len() as u64 + self.zeros_past
    }

    /// Whether every byte so far is 0 and the bound is reached, so that a
    /// match copies zeros and nothing more is kept.
    fn zeros_past_bound(&self) -> bool {
        !self.nonzero && self.out.len() >= self.max
    }

    /// Whether the decode can go no further: the bound is reached and a byte
    /// that is not 0 was decoded.
    fn full(&self) -> bool {
        self.out.len() >= self.max && self.nonzero
    }
}

/// The most probabilities the streams of one input may reset between them
/// (a stream of `lc + lp = 12` has 3 Mi): an input of many tiny streams
/// costs no more than this before the decode ends as a limit.
const RESET_WORK_MAX: u64 = 1 << 28;

/// One stream, its header read, its output written to `sink`.
fn decode_stream<R: Read>(
    input: &mut Input<R>,
    sink: &mut Sink<'_>,
    header: Header,
    fast: bool,
) -> End {
    let props = header.props;
    let lc = u32::from(props % 9);
    let lp = u32::from((props / 9) % 5);
    let pb = u32::from(props / 45);
    let dict = u64::from(header.dict);
    // Round 110a: the limit xz 5.8, 7-Zip and Python's `lzma` apply,
    // measured: a distance below the dictionary raised to 4 KiB and rounded
    // up to 16 is taken, and one at it refused (round 108 added 4 KiB more,
    // and decoded past where every one of them stops).
    let dict_limit = (dict.max(DICT_MIN) + 15) & !15;
    let mut rc = RangeDecoder {
        input,
        range: 0,
        code: 0,
    };
    if let Err(stop) = rc.init() {
        return stop_end(stop);
    }
    // A stream of size 0 whose code is 0 is done before its first symbol
    // (an all-zero input reads as such streams one after another, 18 bytes
    // each), and sets up no probabilities.
    if header.size == Some(0) && rc.code == 0 {
        return End::Clean;
    }
    sink.reset_work += 0x300u64 << (lc + lp);
    if sink.reset_work > RESET_WORK_MAX {
        return End::Limit;
    }
    let mut stream = Stream::new(lc, lp, pb, dict_limit, header.size);
    match stream.symbols(&mut rc, sink, fast) {
        Ok(Ended::Marker) => {
            // The range coder's last normalization belongs to this stream:
            // the LZMA SDK and 7-Zip read it before the next stream's header
            // (a missing byte at the input's end changes nothing decoded).
            let _ = rc.normalize();
            End::Clean
        }
        Ok(Ended::Size) => {
            // At the stated size a decoder whose code is 0 is done. Any other
            // code must be followed by the end marker (round 110a S-H2: 7-Zip
            // in its LZMA_FINISH_END mode, and liblzma since 5.4, read it
            // there; without it, both stop with a data error).
            if rc.normalize().is_err() || rc.code == 0 {
                return End::Clean;
            }
            match stream.end_marker(&mut rc) {
                Ok(true) => {
                    let _ = rc.normalize();
                    End::Clean
                }
                Ok(false) => End::DataError,
                Err(stop) => stop_end(stop),
            }
        }
        Ok(Ended::Stopped(end)) => end,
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

/// How [`Stream::symbols`] ended.
enum Ended {
    /// The end marker.
    Marker,
    /// The stated uncompressed size was reached.
    Size,
    /// Anything else: a data error, the bound or the deadline.
    Stopped(End),
}

/// The x86 BCJ filter's decoding (liblzma's `simple/x86.c`, the LZMA SDK's
/// `Bra86.c`, which agree), applied to a whole stream's output from its first
/// byte, as 7-Zip applies it to an `.lzma86` stream whose filter byte is 1:
/// the operand of each `E8` (CALL) or `E9` (JMP) whose high byte is 00 or FF
/// is turned back from the absolute address the encoder wrote into the
/// relative one. The last four bytes, which hold no whole instruction, are
/// left as they are, as both leave them.
fn x86_decode(buf: &mut [u8], start: u32) {
    const ALLOWED: [bool; 8] = [true, true, true, false, true, false, false, false];
    const BIT_NUMBER: [u32; 8] = [0, 1, 2, 2, 3, 3, 3, 3];
    let ms_byte = |b: u8| b == 0 || b == 0xff;
    if buf.len() < 5 {
        return;
    }
    let mut prev_mask = 0u32;
    let mut prev_pos = start.wrapping_sub(5);
    let limit = buf.len() - 5;
    let mut i = 0usize;
    while i <= limit {
        if buf[i] != 0xe8 && buf[i] != 0xe9 {
            i += 1;
            continue;
        }
        let pos = start.wrapping_add(i as u32);
        let offset = pos.wrapping_sub(prev_pos);
        prev_pos = pos;
        if offset > 5 {
            prev_mask = 0;
        } else {
            for _ in 0..offset {
                prev_mask &= 0x77;
                prev_mask <<= 1;
            }
        }
        let b4 = buf[i + 4];
        let m = prev_mask >> 1;
        if ms_byte(b4) && m < 0x10 && ALLOWED[(m & 7) as usize] {
            let mut src = u32::from_le_bytes([buf[i + 1], buf[i + 2], buf[i + 3], b4]);
            let mut dest;
            loop {
                dest = src.wrapping_sub(pos.wrapping_add(5));
                if prev_mask == 0 {
                    break;
                }
                let n = BIT_NUMBER[((prev_mask >> 1) & 7) as usize];
                if !ms_byte((dest >> (24 - n * 8)) as u8) {
                    break;
                }
                src = dest ^ ((1u32 << (32 - n * 8)) - 1);
            }
            buf[i + 4] = !(((dest >> 24) & 1).wrapping_sub(1)) as u8;
            buf[i + 3] = (dest >> 16) as u8;
            buf[i + 2] = (dest >> 8) as u8;
            buf[i + 1] = dest as u8;
            i += 5;
            prev_mask = 0;
        } else {
            i += 1;
            prev_mask |= 1;
            if ms_byte(b4) {
                prev_mask |= 0x10;
            }
        }
    }
}

/// The decoder's state for one stream.
struct Stream {
    lc: u32,
    lp: u32,
    pb: u32,
    dict_limit: u64,
    known_size: Option<u64>,
    /// Bytes decoded in this stream.
    total: u64,
    state: usize,
    reps: [usize; 4],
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
            state: 0,
            reps: [0; 4],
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
    fn put(&mut self, sink: &mut Sink<'_>, b: u8) -> Result<(), Stop> {
        self.window.push(b);
        self.total += 1;
        sink.push(b)
    }

    /// Whether a distance is one every decoder refuses: past what was
    /// decoded, or past the dictionary.
    #[inline]
    fn distance_invalid(&self, dist: usize) -> bool {
        dist as u64 >= self.total.min(self.dict_limit)
    }

    /// Whether the next symbol is the end marker (a match whose distance is
    /// `0xFFFF_FFFF`), read after the stated size.
    fn end_marker<R: Read>(&mut self, rc: &mut RangeDecoder<'_, R>) -> Result<bool, Stop> {
        let pos_state = self.total as usize & ((1usize << self.pb) - 1);
        if rc.bit(&mut self.is_match[(self.state << 4) + pos_state])? == 0 {
            return Ok(false);
        }
        if rc.bit(&mut self.is_rep[self.state])? != 0 {
            return Ok(false);
        }
        let len = self.len_decoder.decode(rc, pos_state)?;
        let dist = decode_distance(
            rc,
            &mut self.pos_slot,
            &mut self.pos_decoders,
            &mut self.align,
            len,
        )?;
        Ok(dist == 0xFFFF_FFFF)
    }

    fn symbols<R: Read>(
        &mut self,
        rc: &mut RangeDecoder<'_, R>,
        sink: &mut Sink<'_>,
        fast: bool,
    ) -> Result<Ended, Stop> {
        let (lc, pb_mask, lp_mask) = (self.lc, (1usize << self.pb) - 1, (1usize << self.lp) - 1);
        let mut next_deadline_check = self.total + (1 << 20);
        loop {
            if let Some(size) = self.known_size {
                if self.total >= size {
                    return Ok(Ended::Size);
                }
            }
            if sink.full() {
                return Ok(Ended::Stopped(End::Limit));
            }
            if self.total >= next_deadline_check {
                next_deadline_check = self.total + (1 << 20);
                if crate::safety::deadline_passed() {
                    return Ok(Ended::Stopped(End::Deadline));
                }
            }
            if fast && self.state == 0 && self.zero_literals_ready() {
                let n = if rc.code == 0 {
                    self.zero_literals(rc)?
                } else {
                    0
                };
                if n > 0 {
                    sink.push_zeros(n, 0)?;
                    continue;
                }
                let n = self.zero_literals_coded(rc)?;
                if n > 0 {
                    sink.push_zeros(n, n)?;
                    continue;
                }
            }
            let state = self.state;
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
                    let mut match_byte = match self.window.get(self.reps[0]) {
                        Some(b) => u32::from(b),
                        None => return Ok(Ended::Stopped(End::Limit)),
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
                self.state = if state < 4 {
                    0
                } else if state < 10 {
                    state - 3
                } else {
                    state - 6
                };
                self.put(sink, (symbol - 0x100) as u8)?;
                continue;
            }
            let mut len;
            if rc.bit(&mut self.is_rep[state])? != 0 {
                if self.total == 0 {
                    return Err(Stop::Data);
                }
                if rc.bit(&mut self.is_rep_g0[state])? == 0 {
                    if rc.bit(&mut self.is_rep0_long[(state << 4) + pos_state])? == 0 {
                        self.state = if state < 7 { 9 } else { 11 };
                        let Some(b) = self.window.get(self.reps[0]) else {
                            return Ok(Ended::Stopped(End::Limit));
                        };
                        self.put(sink, b)?;
                        continue;
                    }
                } else {
                    let dist;
                    if rc.bit(&mut self.is_rep_g1[state])? == 0 {
                        dist = self.reps[1];
                    } else {
                        if rc.bit(&mut self.is_rep_g2[state])? == 0 {
                            dist = self.reps[2];
                        } else {
                            dist = self.reps[3];
                            self.reps[3] = self.reps[2];
                        }
                        self.reps[2] = self.reps[1];
                    }
                    self.reps[1] = self.reps[0];
                    self.reps[0] = dist;
                }
                len = self.rep_len_decoder.decode(rc, pos_state)?;
                self.state = if state < 7 { 8 } else { 11 };
            } else {
                self.reps[3] = self.reps[2];
                self.reps[2] = self.reps[1];
                self.reps[1] = self.reps[0];
                len = self.len_decoder.decode(rc, pos_state)?;
                self.state = if state < 7 { 7 } else { 10 };
                let dist = decode_distance(
                    rc,
                    &mut self.pos_slot,
                    &mut self.pos_decoders,
                    &mut self.align,
                    len,
                )?;
                if dist == 0xFFFF_FFFF {
                    return Ok(Ended::Marker);
                }
                self.reps[0] = dist as usize;
                if self.distance_invalid(self.reps[0]) {
                    return Err(Stop::Data);
                }
            }
            len += MATCH_MIN_LEN;
            let mut cut = false;
            if let Some(size) = self.known_size {
                let left = size.saturating_sub(self.total);
                if (len as u64) > left {
                    len = left as usize;
                    cut = true;
                }
            }
            if sink.zeros_past_bound() {
                // Every byte so far is 0, the window's too: the match copies
                // zeros, counted as one step.
                self.window.push_zeros(len as u64);
                self.total += len as u64;
                sink.push_zeros(len as u64, 1)?;
            } else {
                for _ in 0..len {
                    let Some(b) = self.window.get(self.reps[0]) else {
                        return Ok(Ended::Stopped(End::Limit));
                    };
                    self.put(sink, b)?;
                }
            }
            if cut {
                return Ok(Ended::Stopped(End::DataError));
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

    /// Decode a run of zero literals whatever the code (round 110a S-H1:
    /// the run of [`Stream::zero_literals`] needs a code of 0, and a sparse
    /// array's zeros decode with any code, one bit at a time). In state 0
    /// after a 0 byte with the probabilities at their bound, each bit of a
    /// zero literal leaves the probabilities as they are, so a literal is 0
    /// when the code stays below the bound at each of its nine bits; the loop
    /// does exactly the work of the ordinary decode of those bits, without
    /// the window and the probability updates, and stops before the first
    /// literal that is not a 0 byte (the ordinary decode goes on from there),
    /// at the stated size, where fewer than nine bytes are buffered, and at
    /// the deadline. Returns how many literals it decoded.
    fn zero_literals_coded<R: Read>(&mut self, rc: &mut RangeDecoder<'_, R>) -> Result<u64, Stop> {
        const MARGIN: usize = 9;
        let left = self
            .known_size
            .map_or(u64::MAX, |s| s.saturating_sub(self.total));
        let (mut range, mut code) = (rc.range, rc.code);
        let mut done = 0u64;
        let mut next_deadline_check = 1u64 << 20;
        'outer: loop {
            let avail = rc.input.ensure(MARGIN);
            if avail < MARGIN {
                break;
            }
            let buf = &rc.input.buf[rc.input.pos..rc.input.len];
            let mut at = 0usize;
            while at + MARGIN <= buf.len() {
                if done >= left {
                    rc.input.pos += at;
                    break 'outer;
                }
                if done >= next_deadline_check {
                    next_deadline_check = done + (1 << 20);
                    if crate::safety::deadline_passed() {
                        rc.input.pos += at;
                        rc.range = range;
                        rc.code = code;
                        self.total += done;
                        self.window.push_zeros(done);
                        return Err(Stop::Bound(End::Deadline));
                    }
                }
                let (mut r, mut c, mut p) = (range, code, at);
                for _ in 0..9 {
                    if r < TOP {
                        r <<= 8;
                        c = (c << 8) | u32::from(buf[p]);
                        p += 1;
                    }
                    let bound = (r >> 11) * u32::from(PROB_MAX);
                    if c >= bound {
                        rc.input.pos += at;
                        break 'outer;
                    }
                    r = bound;
                }
                range = r;
                code = c;
                at = p;
                done += 1;
            }
            rc.input.pos += at;
        }
        rc.range = range;
        rc.code = code;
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
            let slow = decode_impl(Wrapper::Alone, &input[..], 1 << 24, false);
            let fast = decode(&input[..], 1 << 24);
            assert_eq!(slow.out, fast.out, "{name}: the zero-run path differs");
            assert_eq!(slow.end, fast.end, "{name}");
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

    /// A literal-only LZMA encoder (the range encoder of the LZMA
    /// specification, `lc 3, lp 0, pb 2`), for tests: runs of zero bytes
    /// (whose coded bytes are all 0 once the range repeats, so whole cycles
    /// are written at once), literals and the end marker. xz and 7-Zip decode
    /// what it writes.
    struct Enc {
        low: u64,
        range: u32,
        cache: u8,
        cache_size: u64,
        out: Vec<u8>,
        is_match: [u16; 4],
        lit: Vec<u16>,
        pos: u64,
        prev: u8,
    }

    impl Enc {
        fn new() -> Self {
            Enc {
                low: 0,
                range: u32::MAX,
                cache: 0,
                cache_size: 1,
                out: Vec::new(),
                is_match: [1024; 4],
                lit: vec![1024; 0x300 << 3],
                pos: 0,
                prev: 0,
            }
        }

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

        fn fresh_bit(&mut self, b: u32) {
            let mut p = 1024u16;
            self.bit(&mut p, b);
        }

        fn literal(&mut self, byte: u8) {
            let mut m = self.is_match[(self.pos & 3) as usize];
            self.bit(&mut m, 0);
            self.is_match[(self.pos & 3) as usize] = m;
            let base = 0x300 * usize::from(self.prev >> 5);
            let mut sym = 1usize;
            for i in (0..8).rev() {
                let b = u32::from(byte >> i) & 1;
                let mut p = self.lit[base + sym];
                self.bit(&mut p, b);
                self.lit[base + sym] = p;
                sym = (sym << 1) | b as usize;
            }
            self.pos += 1;
            self.prev = byte;
        }

        fn zeros(&mut self, zeros: u64) {
            let mut done = 0u64;
            let (mut power, mut lam) = (1u64, 0u64);
            let mut tortoise: Option<(u32, usize)> = None;
            let mut cycle: Option<(u32, u64, usize)> = None;
            while done < zeros {
                if let Some((anchor, len, bytes)) = cycle {
                    if self.range == anchor && self.low == 0 && self.cache == 0 {
                        let k = (zeros - done) / len;
                        if k > 0 {
                            self.out.resize(self.out.len() + k as usize * bytes, 0);
                            self.pos += k * len;
                            done += k * len;
                            continue;
                        }
                    }
                }
                self.literal(0);
                done += 1;
                if cycle.is_none() && done > 5000 && self.low == 0 {
                    match tortoise {
                        None => {
                            tortoise = Some((self.range, self.out.len()));
                            lam = 0;
                        }
                        Some((r, at)) => {
                            lam += 1;
                            if self.range == r {
                                cycle = Some((r, lam, self.out.len() - at));
                            } else if lam == power {
                                tortoise = Some((self.range, self.out.len()));
                                power *= 2;
                                lam = 0;
                            }
                        }
                    }
                }
            }
        }

        /// The end marker: a match (state 0) of length 2 whose distance is
        /// `0xFFFF_FFFF`, every probability on its path untouched.
        fn marker(&mut self) {
            let mut m = self.is_match[(self.pos & 3) as usize];
            self.bit(&mut m, 1);
            self.fresh_bit(0); // is_rep
            self.fresh_bit(0); // len choice
            for _ in 0..3 {
                self.fresh_bit(0); // len low tree
            }
            for _ in 0..6 {
                self.fresh_bit(1); // pos slot 63
            }
            for _ in 0..26 {
                self.range >>= 1;
                self.low += u64::from(self.range);
                while self.range < TOP {
                    self.range <<= 8;
                    self.shift_low();
                }
            }
            for _ in 0..4 {
                self.fresh_bit(1); // align
            }
        }

        fn finish(mut self) -> Vec<u8> {
            for _ in 0..5 {
                self.shift_low();
            }
            self.out
        }
    }

    /// An LZMA_Alone stream of `zeros` zero bytes then `payload`, the size
    /// stated or not, with an end marker or not.
    fn alone(zeros: u64, payload: &[u8], size: bool, marker: bool) -> Vec<u8> {
        let mut e = Enc::new();
        e.zeros(zeros);
        for &b in payload {
            e.literal(b);
        }
        if marker {
            e.marker();
        }
        let mut blob = vec![0x5d];
        blob.extend_from_slice(&(1u32 << 20).to_le_bytes());
        let stated = if size {
            zeros + payload.len() as u64
        } else {
            u64::MAX
        };
        blob.extend_from_slice(&stated.to_le_bytes());
        blob.extend_from_slice(&e.finish());
        blob
    }

    fn zeros_then(zeros: u64, payload: &[u8]) -> Vec<u8> {
        alone(zeros, payload, true, false)
    }

    #[test]
    fn a_zero_run_decodes_as_literal_by_literal() {
        let payload = b"after the zeros: a payload\n".repeat(3);
        let blob = zeros_then(300_000, &payload);
        let slow = decode_impl(Wrapper::Alone, &blob[..], 1 << 24, false);
        assert_eq!(slow.end, End::Clean);
        assert_eq!(slow.out.len(), 300_000 + payload.len());
        assert!(slow.out.ends_with(&payload));
        let fast = decode(&blob[..], 1 << 24);
        assert_eq!((fast.out, fast.end), (slow.out, slow.end));
        assert!(!fast.all_zero);
    }

    /// Round 110a S-H1: every zero byte of a run is returned (round 108 kept
    /// 4 KiB of it), so what is judged has the length the decoders print.
    #[test]
    fn every_byte_of_a_zero_run_is_returned() {
        let payload = b"tail".to_vec();
        for zeros in [4095u64, 4096, 8192, 65_536, 1 << 20] {
            let d = decode(&zeros_then(zeros, &payload)[..], 64 << 20);
            assert_eq!(d.end, End::Clean);
            assert_eq!(d.out.len() as u64, zeros + 4, "{zeros}");
            assert!(d.out[..zeros as usize].iter().all(|&b| b == 0));
            assert!(d.out.ends_with(&payload));
        }
    }

    /// Round 110a S-H1: a payload after more zero bytes than the bound is
    /// kept from its first byte that is not 0, the zeros before it counted
    /// (a key starts with a byte that is not 0), in time proportional to the
    /// input; more than the bound after that first byte is a limit.
    #[test]
    fn a_payload_past_the_bound_is_kept_from_its_first_byte() {
        let payload = b"the payload after the filler\n".repeat(4);
        let blob = zeros_then(100 << 20, &payload);
        let started = std::time::Instant::now();
        let d = decode(&blob[..], (64 << 20) + 1);
        assert_eq!(d.end, End::Clean);
        assert_eq!(d.out, payload);
        assert_eq!(d.skipped, 100 << 20);
        assert!(!d.all_zero);
        let limit = if cfg!(debug_assertions) { 30 } else { 4 };
        assert!(started.elapsed().as_secs() < limit);
        // The bytes after the first that is not 0 are bounded as before.
        let d = decode(&blob[..], 16);
        assert_eq!(d.end, End::Limit);
        assert_eq!(&d.out[..], &payload[..16]);
        // Under the bound, everything is kept.
        let d = decode(&zeros_then(3 << 20, &payload)[..], (64 << 20) + 1);
        assert_eq!(d.end, End::Clean);
        assert_eq!(d.out.len(), (3 << 20) + payload.len());
        assert_eq!(d.skipped, 0);
        assert!(d.out.ends_with(&payload));
    }

    /// A raw sparse array whose first bytes fit the header, with nothing but
    /// zeros after them: every decoder that takes the header decodes zero
    /// bytes to the end of the input, past the bound, and so does this one,
    /// quickly, saying that every byte was 0.
    #[test]
    fn an_all_zero_stream_past_the_bound_is_all_zero() {
        let mut a = vec![0u8; 4 << 20];
        a[0] = 0x5d;
        a[5..13].fill(0xff);
        let started = std::time::Instant::now();
        let d = decode(&a[..], (64 << 20) + 1);
        assert_eq!(d.end, End::Truncated);
        assert!(d.all_zero);
        assert!(d.zeros_past > 0);
        assert_eq!(d.out.len(), (64 << 20) + 1);
        let limit = if cfg!(debug_assertions) { 30 } else { 2 };
        assert!(started.elapsed().as_secs() < limit);
    }

    /// Round 110a S-H2: a stream whose size is stated and that ends with an
    /// end marker anyway (the LZMA SDK's `lzma e -eos`), then another stream:
    /// 7-Zip reads the marker at the stated size and decodes the next stream,
    /// and so does this decoder. Without the marker, the next stream follows
    /// at once; a code that is not 0 at the size with no marker is a data
    /// error.
    #[test]
    fn an_end_marker_after_the_stated_size_is_read() {
        let first = b"GET /index.html 200 OK\n".repeat(20);
        let second = b"the second stream\n".repeat(3);
        for (size, marker) in [(true, true), (true, false), (false, true)] {
            let s1 = alone(0, &first, size, marker);
            let s2 = alone(0, &second, true, false);
            let s3 = alone(0, &first, false, true);
            let all = [s1.clone(), s2.clone(), s3.clone()].concat();
            let d = decode(&all[..], 1 << 20);
            assert_eq!(d.end, End::Clean, "size {size} marker {marker}");
            assert_eq!(d.out, [&first[..], &second[..], &first[..]].concat());
            // Garbage between the streams ends the decode there.
            let junk = [s1, vec![0xff; 9], s2].concat();
            let d = decode(&junk[..], 1 << 20);
            assert_eq!(d.end, End::DataError);
            assert_eq!(d.out, first);
        }
        // A stated size of 0 followed by an end marker, then a stream.
        let empty = alone(0, b"", true, true);
        let all = [empty, alone(0, &second, true, false)].concat();
        let d = decode(&all[..], 1 << 20);
        assert_eq!((d.end, d.out), (End::Clean, second.clone()));
    }

    /// The bytes the BCJ test runs on: an LCG's bytes, with `E8`, `E9`, 00
    /// and FF frequent.
    fn x86_sample() -> Vec<u8> {
        let mut x = 12_345u32;
        (0..4096)
            .map(|_| {
                x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                let r = (x >> 16) as u8;
                match r % 7 {
                    0 => 0xe8,
                    1 => 0xe9,
                    2 => 0x00,
                    3 => 0xff,
                    _ => r,
                }
            })
            .collect()
    }

    /// The x86 BCJ decoding of [`x86_sample`] is what liblzma's gives
    /// (Python: `lzma.decompress` of its raw LZMA1 compression with the
    /// filters `[FILTER_X86, FILTER_LZMA1]`; 499 bytes change).
    #[test]
    fn the_x86_filter_decodes_as_liblzma_does() {
        let mut b = x86_sample();
        assert_eq!(fnv(&b), 0x6bce_2471_688c_08c3);
        x86_decode(&mut b, 0);
        assert_eq!(fnv(&b), 0x9b3b_1150_467b_3c20);
    }

    /// Round 110a S-H1: the zero literals of a sparse numeric array (its
    /// raw bytes, whose first fit an LZMA header, read as a stream: the code
    /// is anything) decode alike by the run loop and bit by bit.
    #[test]
    fn zero_literals_with_any_code_decode_as_bit_by_bit() {
        let mut x = 7u32;
        for (lead, len) in [(0x93u8, 256 << 10), (0x5d, 128 << 10)] {
            let mut b = vec![0u8; len];
            b[0] = lead;
            b[11] = 0xaa;
            for at in (64..len).step_by(8) {
                x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                if (x >> 16).is_multiple_of(97) {
                    b[at] = (x >> 8) as u8;
                }
            }
            for max in [1usize << 16, 1 << 22] {
                let slow = decode_impl(Wrapper::Alone, &b[..], max, false);
                let fast = decode_impl(Wrapper::Alone, &b[..], max, true);
                assert_eq!(fast.end, slow.end, "{lead:x} {max}");
                assert_eq!(fast.out, slow.out, "{lead:x} {max}");
                assert_eq!(fast.all_zero, slow.all_zero, "{lead:x} {max}");
                assert_eq!(fast.zeros_past, slow.zeros_past, "{lead:x} {max}");
            }
        }
    }

    /// Round 110a S-H4: `.lzma86`, with each filter byte, and `ZWS`.
    #[test]
    fn lzma86_and_swf_are_decoded() {
        let log = log();
        assert!(!wrappers(&unhex(LOG_HEX)).contains(&Wrapper::Lzma86));
        let l86 = [vec![0u8], unhex(LOG_HEX)].concat();
        assert!(wrappers(&l86).contains(&Wrapper::Lzma86));
        let d = decode_wrapped(Wrapper::Lzma86, &l86[..], 1 << 20);
        assert_eq!((d.end, d.out), (End::Clean, log.clone()));
        // Filter 1: what decodes is the BCJ encoding, turned back.
        let sample = x86_sample();
        let s = alone(0, &sample, false, true);
        let l86x = [vec![1u8], s.clone(), vec![0u8], s].concat();
        let d = decode_wrapped(Wrapper::Lzma86, &l86x[..], 1 << 20);
        assert_eq!(d.end, End::Clean);
        assert_eq!(d.out.len(), 2 * sample.len());
        assert_eq!(fnv(&d.out[..4096]), 0x9b3b_1150_467b_3c20);
        assert_eq!(&d.out[4096..], &sample[..]);
        // ZWS: version 13, the length with its 8-byte header, then the
        // properties and the raw stream.
        let raw = alone(0, &log, true, false);
        let mut swf = b"ZWS\x0d".to_vec();
        swf.extend_from_slice(&(log.len() as u32 + 8).to_le_bytes());
        swf.extend_from_slice(&(raw.len() as u32 - 13).to_le_bytes());
        swf.extend_from_slice(&raw[..5]);
        swf.extend_from_slice(&raw[13..]);
        assert!(wrappers(&swf).contains(&Wrapper::Swf));
        let d = decode_wrapped(Wrapper::Swf, &swf[..], 1 << 20);
        assert_eq!(d.end, End::Clean);
        let mut want = b"FWS\x0d".to_vec();
        want.extend_from_slice(&(log.len() as u32 + 8).to_le_bytes());
        want.extend_from_slice(&log);
        assert_eq!(d.out, want);
        assert!(!d.all_zero);
    }
}
