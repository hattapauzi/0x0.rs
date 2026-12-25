//! What an MP4's box headers say about its fragments.
//!
//! ffmpeg stops at a fragment header that it cannot read, exits 0 and may say nothing, while a
//! browser plays on. So the headers are read here as well, and the caller holds the packets
//! that ffmpeg lists against them. Every packet must come from a table or a run that was
//! counted here, or one could stand in for another: so any that ffmpeg might also read
//! elsewhere is refused.

use std::{fs::File, os::unix::fs::FileExt};

use super::MediaError;

/// Past this many boxes a file is refused: a small one can hold millions.
const MAX_BOXES: usize = 2_000_000;
/// How much of the file the search for headers off the walk holds at once.
const CHUNK: usize = 64 * 1024;

/// A stretch of the file up to the next one, and the samples whose data must lie in it:
/// those of the `moov` tables ahead of the first `moof`, then those of each `moof`'s runs.
pub(super) struct Fragment {
    pub(super) start: u64,
    pub(super) samples: u64,
}

struct Head {
    start: u64,
    kind: [u8; 4],
    body: u64,
    end: u64,
}

struct Walk<'a> {
    file: &'a File,
    boxes: usize,
    /// Where the headers that were counted or checked start.
    counted: Vec<u64>,
    /// The samples of the `moov` tables, and whether `moov` announces fragments.
    tabled: u64,
    extends: bool,
}

impl Walk<'_> {
    fn bytes<const N: usize>(&self, at: u64) -> Result<[u8; N], MediaError> {
        let mut bytes = [0; N];
        self.file
            .read_exact_at(&mut bytes, at)
            .map_err(|_| MediaError::Unavailable)?;
        Ok(bytes)
    }

    fn word(&self, at: u64) -> Result<u32, MediaError> {
        self.bytes(at).map(u32::from_be_bytes)
    }

    fn long(&self, at: u64) -> Result<u64, MediaError> {
        self.bytes(at).map(u64::from_be_bytes)
    }

    /// The box at `at` in a parent that ends at `end`, or `None` if it does not fit there.
    fn head(&mut self, at: u64, end: u64) -> Result<Option<Head>, MediaError> {
        self.boxes += 1;
        if self.boxes > MAX_BOXES {
            return Err(MediaError::TooLarge);
        }
        let room = end - at;
        if room < 8 {
            return Ok(None);
        }
        let [a, b, c, d, kind @ ..]: [u8; 8] = self.bytes(at)?;
        let (mut size, mut length) = (u64::from(u32::from_be_bytes([a, b, c, d])), 8);
        if size == 1 {
            if room < 16 {
                return Ok(None);
            }
            (size, length) = (self.long(at + 8)?, 16);
        } else if size == 0 {
            size = room;
        }
        Ok((length..=room).contains(&size).then(|| Head {
            start: at,
            kind,
            body: at + length,
            end: at + size,
        }))
    }

    /// The boxes inside `parent`, all of which must fit. ffmpeg ignores a rest under 8 bytes.
    fn child(&mut self, at: &mut u64, parent: u64) -> Result<Option<Head>, MediaError> {
        if parent - *at < 8 {
            return Ok(None);
        }
        let head = self.head(*at, parent)?.ok_or(MediaError::Invalid)?;
        *at = head.end;
        Ok(Some(head))
    }

    fn samples(&mut self, moof: &Head) -> Result<u64, MediaError> {
        let (mut samples, mut at) = (0u64, moof.body);
        while let Some(traf) = self.child(&mut at, moof.end)? {
            if &traf.kind != b"traf" {
                continue;
            }
            let mut inside = traf.body;
            while let Some(run) = self.child(&mut inside, traf.end)? {
                if &run.kind != b"trun" {
                    continue;
                }
                if run.end - run.body < 8 {
                    return Err(MediaError::Invalid);
                }
                self.counted.push(run.start);
                samples = samples.saturating_add(self.word(run.body + 4)?.into());
            }
        }
        Ok(samples)
    }

    /// Reads `moov`, going down `path` to the sample tables. What does not fit is left there:
    /// a count that falls short only refuses, and plain files are not judged by it.
    fn movie(&mut self, parent: &Head, path: &[&[u8; 4]]) -> Result<(), MediaError> {
        let mut at = parent.body;
        while parent.end - at >= 8 {
            let Some(child) = self.head(at, parent.end)? else {
                break;
            };
            at = child.end;
            match path.split_first() {
                Some((&next, rest)) if &child.kind == next => self.movie(&child, rest)?,
                Some(_) => self.extends |= &child.kind == b"mvex",
                None if matches!(&child.kind, b"stsz" | b"stz2") => {
                    if child.end - child.body < 12 {
                        return Err(MediaError::Invalid);
                    }
                    self.counted.push(child.start);
                    let samples = self.word(child.body + 8)?.into();
                    self.tabled = self.tabled.saturating_add(samples);
                }
                None => {}
            }
        }
        Ok(())
    }

    /// Where a segment index says that its subsegments start. A player that trusts it goes
    /// there without walking, so each must be a box that the walk also reaches.
    fn references(&mut self, sidx: &Head, to: &mut Vec<u64>) -> Result<(), MediaError> {
        let room = sidx.end - sidx.body;
        if room < 4 {
            return Err(MediaError::Invalid);
        }
        // version, flags, reference_ID, timescale, then the time and offset, and the count.
        let wide = match self.bytes::<1>(sidx.body)? {
            [0] => false,
            [1] => true,
            _ => return Err(MediaError::Invalid),
        };
        let entries: u64 = if wide { 32 } else { 24 };
        if room < entries {
            return Err(MediaError::Invalid);
        }
        let first = if wide {
            self.long(sidx.body + 20)?
        } else {
            self.word(sidx.body + 16)?.into()
        };
        let count = u64::from(u16::from_be_bytes(self.bytes(sidx.body + entries - 2)?));
        if room < entries + 12 * count {
            return Err(MediaError::Invalid);
        }
        let mut offset = sidx.end.checked_add(first).ok_or(MediaError::Invalid)?;
        for entry in 0..count {
            if to.len() == MAX_BOXES {
                return Err(MediaError::TooLarge);
            }
            to.push(offset);
            // The top bit says that the reference is to another index.
            let size = self.word(sidx.body + entries + 12 * entry)? & 0x7fff_ffff;
            offset = offset.checked_add(size.into()).ok_or(MediaError::Invalid)?;
        }
        Ok(())
    }
}

/// Whether a box header that ffmpeg would go on from starts `bytes`, `room` from the end.
fn looks_like_a_box(bytes: &[u8], room: u64) -> bool {
    let Some((size, rest)) = bytes.split_first_chunk::<4>() else {
        return false;
    };
    let size = u64::from(u32::from_be_bytes(*size));
    let Some(kind) = rest.first_chunk::<4>() else {
        return false;
    };
    // By chance, inside picture data, about never.
    size <= 1 || (8..=room.min(1 << 20)).contains(&size) || kind.iter().all(u8::is_ascii_graphic)
}

/// What the walk found, for the search for what it did not.
struct Walked {
    /// Starts of the headers that were counted or checked, ascending.
    counted: Vec<u64>,
    /// Bodies of the top-level `mdat`s, ascending. ffmpeg does not look for boxes in them.
    data: Vec<(u64, u64)>,
    /// There are `moof`s, so their counts are relied on.
    fragmented: bool,
    /// Something could lead a player to a fragment inside an `mdat`.
    indexed: bool,
}

/// Looks through the whole file for headers that the walk did not count: behind a box with a
/// false size, or inside another box, where ffmpeg also reads them.
fn hidden_headers(file: &File, length: u64, walked: &Walked) -> Result<bool, MediaError> {
    // Enough after a box type to judge it: the first 8 bytes of its payload.
    const AFTER: usize = 12;
    let mut buffer = vec![0; CHUNK + AFTER];
    let mut base = 0;
    while base < length {
        let filled = (length - base).min(buffer.len() as u64) as usize;
        file.read_exact_at(&mut buffer[..filled], base)
            .map_err(|_| MediaError::Unavailable)?;
        for index in 0..filled.min(CHUNK) {
            let found = &buffer[index..filled];
            let Some(kind @ (b"moof" | b"cmov" | b"sidx" | b"trun" | b"stsz" | b"stz2")) =
                found.first_chunk::<4>()
            else {
                continue;
            };
            let at = base + index as u64;
            if at < 4 || walked.counted.binary_search(&(at - 4)).is_ok() {
                continue;
            }
            let after = walked.data.partition_point(|&(body, _)| body <= at);
            let in_data = after > 0 && at < walked.data[after - 1].1;
            // A real table or run starts with small numbers. Text does not.
            let numbers = found
                .get(4..AFTER)
                .is_some_and(|payload| payload.iter().any(|&byte| byte < 0x20));
            let box_follows = || looks_like_a_box(&found[4..], length - at - 4);
            let refused = match kind {
                // A finished "hybrid" recording keeps its old `moof`s in its `mdat`, and
                // with nothing to lead there no player reads them.
                b"moof" => (!in_data || walked.indexed) && box_follows(),
                // A compressed `moov`: what is in it cannot be searched.
                b"cmov" => !in_data && box_follows(),
                b"sidx" => !in_data && numbers,
                _ => !in_data && walked.fragmented && numbers,
            };
            if refused {
                return Ok(true);
            }
        }
        base += CHUNK as u64;
    }
    Ok(false)
}

/// The stretches of a fragmented MP4, none for a plain one. A file with fragments must be
/// boxes from one end to the other, with no header that only some readers would come to.
pub(super) fn fragments(file: &File) -> Result<Vec<Fragment>, MediaError> {
    let length = file.metadata().map_err(|_| MediaError::Unavailable)?.len();
    let mut walk = Walk {
        file,
        boxes: 0,
        counted: Vec::new(),
        tabled: 0,
        extends: false,
    };
    let (mut starts, mut data, mut references) = (Vec::new(), Vec::new(), Vec::new());
    let (mut fragments, mut indexed) = (Vec::new(), false);
    let mut at = 0;
    while at < length {
        let Some(head) = walk.head(at, length)? else {
            break;
        };
        starts.push(at);
        match &head.kind {
            b"moof" => {
                walk.counted.push(at);
                let samples = walk.samples(&head)?;
                fragments.push(Fragment { start: at, samples });
            }
            b"sidx" => {
                walk.counted.push(at);
                walk.references(&head, &mut references)?;
                indexed = true;
            }
            b"moov" => walk.movie(&head, &[b"trak", b"mdia", b"minf", b"stbl"])?,
            b"mdat" => data.push((head.body, head.end)),
            b"mfra" => indexed = true,
            _ => {}
        }
        at = head.end;
    }
    let cut = at < length;
    let fragmented = !fragments.is_empty();
    // A segment index is trusted by players: they go where it says without walking there.
    let astray = references
        .iter()
        .any(|to| *to != length && starts.binary_search(to).is_err());
    let mut walked = Walked {
        counted: walk.counted,
        data,
        fragmented,
        indexed: indexed || fragmented || walk.extends || cut,
    };
    walked.counted.sort_unstable();
    if (cut && fragmented) || astray || hidden_headers(file, length, &walked)? {
        return Err(MediaError::Invalid);
    }
    if fragmented {
        let table = Fragment {
            start: 0,
            samples: walk.tabled,
        };
        fragments.insert(0, table);
    }
    Ok(fragments)
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;

    fn boxed(kind: &[u8; 4], body: &[u8]) -> Vec<u8> {
        [&(8 + body.len() as u32).to_be_bytes()[..], kind, body].concat()
    }

    fn moof(samples: &[u32]) -> Vec<u8> {
        let runs: Vec<u8> = samples
            .iter()
            .flat_map(|n| boxed(b"trun", &[[0; 4], n.to_be_bytes()].concat()))
            .collect();
        boxed(b"moof", &boxed(b"traf", &runs))
    }

    /// Each fragment's start and samples.
    fn read(bytes: &[u8]) -> Result<Vec<(u64, u64)>, MediaError> {
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(bytes).unwrap();
        let found = fragments(&file)?;
        Ok(found.iter().map(|f| (f.start, f.samples)).collect())
    }

    /// A segment index of one reference, `first` bytes after its end.
    fn sidx(first: u32) -> Vec<u8> {
        let mut body = [0; 36];
        body[16..20].copy_from_slice(&first.to_be_bytes());
        body[23] = 1;
        boxed(b"sidx", &body)
    }

    fn trun(samples: u32) -> Vec<u8> {
        boxed(b"trun", &[[0; 4], samples.to_be_bytes()].concat())
    }

    /// A `moov` with a track whose table holds `samples`.
    fn moov(samples: u32) -> Vec<u8> {
        let table = boxed(b"stsz", &[[0; 4], [0; 4], samples.to_be_bytes()].concat());
        let track = [b"stbl", b"minf", b"mdia", b"trak"]
            .iter()
            .fold(table, |inside, kind| boxed(kind, &inside));
        boxed(b"moov", &track)
    }

    #[test]
    fn every_table_and_every_run_counts() {
        let file = [
            boxed(b"ftyp", b"isom"),
            moov(5),
            moof(&[3, 4]),
            boxed(b"mdat", b"moof but no box"),
            moof(&[u32::MAX]),
        ]
        .concat();
        let first = 12 + moov(0).len() as u64;
        let second = (file.len() - moof(&[0]).len()) as u64;
        let found = vec![(0, 5), (first, 7), (second, u32::MAX.into())];
        assert_eq!(read(&file), Ok(found));
        assert_eq!(read(&boxed(b"mdat", b"plain")), Ok(vec![]));
    }

    #[test]
    fn broken_and_hidden_headers_are_refused() {
        let good = [moov(0), moof(&[1]), boxed(b"mdat", b"data")].concat();
        let after = |tail: &[u8]| [&good[..], tail].concat();
        assert!(read(&good).is_ok());
        // Junk after the last box matters only in a file with fragments.
        assert!(read(&after(b"junk")).is_err());
        assert!(read(&[&boxed(b"mdat", b"data")[..], b"junk"].concat()).is_ok());
        // Beyond the walk, inside another box, or swallowed by one.
        for hidden in [
            boxed(b"mdat", &moof(&[1])),
            boxed(b"udta", &moof(&[1])),
            boxed(b"udta", &sidx(0)),
            boxed(b"udta", &trun(1)),
            boxed(b"udta", &moov(1)),
            trun(1),
            boxed(b"moov", &boxed(b"cmov", &boxed(b"dcom", b"zlib"))),
            [&2u32.to_be_bytes()[..], b"free", &moof(&[1])].concat(),
        ] {
            assert_eq!(read(&after(&hidden)).err(), Some(MediaError::Invalid));
        }
        // Words in metadata are not headers.
        let words = boxed(b"udta", b"a trunk, untruncated, on the sidxway");
        assert!(read(&after(&words)).is_ok());
        // A box inside a fragment that does not fit it.
        let mut torn = moof(&[1]);
        torn[11] += 1;
        assert!(read(&torn).is_err());
        // Across the edge of a chunk.
        for shift in 0..16 {
            let data = [vec![0; CHUNK - 16 + shift], moof(&[1])].concat();
            assert!(read(&after(&boxed(b"udta", &data))).is_err(), "{shift}");
        }
    }

    /// A finished hybrid recording: plain, its old fragments left in the data.
    #[test]
    fn a_plain_file_may_keep_old_fragments_in_its_data() {
        let hybrid = [boxed(b"mdat", &moof(&[1])), moov(1)].concat();
        assert_eq!(read(&hybrid), Ok(vec![]));
        // Not once something could lead a player back to them.
        let extends = boxed(b"moov", &boxed(b"mvex", b""));
        for lead in [extends, boxed(b"mfra", b""), sidx(0)] {
            assert!(read(&[&hybrid[..], &lead].concat()).is_err());
        }
    }

    #[test]
    fn an_index_points_only_at_boxes() {
        let rest = [moof(&[1]), boxed(b"mdat", b"data")].concat();
        assert!(read(&[sidx(0), rest.clone()].concat()).is_ok());
        assert!(read(&[sidx(1), rest.clone()].concat()).is_err());
        assert!(read(&[sidx(1000), rest].concat()).is_err());
    }

    #[test]
    fn a_million_small_boxes_are_the_limit() {
        let file = boxed(b"free", b"").repeat(MAX_BOXES + 1);
        assert_eq!(read(&file).err(), Some(MediaError::TooLarge));
    }
}
