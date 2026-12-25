//! What an MP4's box headers say about its fragments and its edit lists.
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
    /// The samples of the `moov` tables.
    tabled: u64,
    /// Bodies that ffmpeg does not look for boxes in: media data and text.
    data: Vec<(u64, u64)>,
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
    /// a count that falls short only refuses, and plain files are not judged by it. An edit
    /// list left there is found off the walk.
    fn movie(&mut self, parent: &Head, path: &[&[u8; 4]]) -> Result<(), MediaError> {
        let mut at = parent.body;
        let mut edited = false;
        while parent.end - at >= 8 {
            let Some(child) = self.head(at, parent.end)? else {
                break;
            };
            at = child.end;
            // Three steps are left inside a `trak`, the one place for its `edts`.
            if path.len() == 3 && &child.kind == b"edts" {
                if edited {
                    return Err(MediaError::Invalid);
                }
                edited = true;
                self.edits(&child)?;
            }
            match path.split_first() {
                Some((&next, rest)) if &child.kind == next => self.movie(&child, rest)?,
                None if matches!(&child.kind, b"stsz" | b"stz2") => {
                    if child.end - child.body < 12 {
                        return Err(MediaError::Invalid);
                    }
                    self.counted.push(child.start);
                    let samples = self.word(child.body + 8)?.into();
                    self.tabled = self.tabled.saturating_add(samples);
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Notes the text in `moov`, where any word may be a header's name. Only what the walk
    /// comes to counts: a header elsewhere in the same boxes is one that ffmpeg may read.
    fn text(&mut self, parent: &Head, depth: u8) -> Result<(), MediaError> {
        let mut at = parent.body;
        // A `meta` may have a version ahead of its boxes, the first of which is a `hdlr`.
        if &parent.kind == b"meta" {
            if parent.end - at < 12 {
                return Ok(());
            }
            if &self.bytes::<4>(at + 4)? != b"hdlr" {
                at += 4;
                if &self.bytes::<4>(at + 4)? != b"hdlr" {
                    return Ok(());
                }
            }
        }
        while parent.end - at >= 8 {
            let Some(child) = self.head(at, parent.end)? else {
                break;
            };
            at = child.end;
            match &child.kind {
                b"trak" | b"mdia" | b"udta" | b"meta" | b"ilst" if depth > 0 => {
                    self.text(&child, depth - 1)?
                }
                // Most of those in `ilst` start with a copyright sign or are numbers.
                [0 | 0xa9, ..]
                | b"----"
                | b"desc"
                | b"ldes"
                | b"aART"
                | b"cprt"
                | b"keys"
                | b"hdlr"
                | b"chpl"
                | b"name"
                | b"titl"
                | b"dscp"
                | b"uuid"
                | b"XMP_" => self.data.push((child.body, child.end)),
                _ => {}
            }
        }
        Ok(())
    }

    /// One part of the media, late or not, is all that players agree on: a list that repeats,
    /// reorders, pauses or changes speed is shown differently from one to the next.
    fn edits(&mut self, edts: &Head) -> Result<(), MediaError> {
        let mut at = edts.body;
        let mut listed = false;
        while let Some(list) = self.child(&mut at, edts.end)? {
            if &list.kind != b"elst" {
                continue;
            }
            let room = list.end - list.body;
            if listed || room < 8 {
                return Err(MediaError::Invalid);
            }
            listed = true;
            self.counted.push(list.start);
            let [version] = self.bytes(list.body)?;
            let entry = match version {
                0 => 12,
                1 => 20,
                _ => return Err(MediaError::Invalid),
            };
            let count = u64::from(self.word(list.body + 4)?);
            // Where the count and the box's size differ, ffmpeg goes by the size.
            if count > 2 || room != 8 + entry * count {
                return Err(MediaError::Invalid);
            }
            for index in 0..count {
                let edit = list.body + 8 + entry * index;
                let (start, rate) = if version == 0 {
                    let start = self.word(edit + 4)? as i32;
                    (start.into(), self.word(edit + 8)?)
                } else {
                    (self.long(edit + 8)? as i64, self.word(edit + 16)?)
                };
                // An empty edit may come before the one that shows the media.
                let fits = if index + 1 == count {
                    start >= 0 && rate == 0x0001_0000
                } else {
                    start == -1
                };
                if !fits {
                    return Err(MediaError::Invalid);
                }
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
    /// Bodies that ffmpeg does not look for boxes in, ascending.
    data: Vec<(u64, u64)>,
    /// There are `moof`s, so their counts are relied on.
    fragmented: bool,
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
            let Some(kind @ (b"moof" | b"cmov" | b"sidx" | b"elst" | b"trun" | b"stsz" | b"stz2")) =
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
                // `cmov` is a compressed `moov`: what is in it cannot be searched.
                b"moof" | b"cmov" => !in_data && box_follows(),
                // ffmpeg reads an edit list even where its header looks like text.
                b"elst" => !in_data,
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
        data: Vec::new(),
    };
    let (mut starts, mut references) = (Vec::new(), Vec::new());
    let mut fragments = Vec::new();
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
            }
            b"moov" => {
                walk.movie(&head, &[b"trak", b"mdia", b"minf", b"stbl"])?;
                // As deep as `trak`, `udta`, `meta`, `ilst`.
                walk.text(&head, 4)?;
            }
            b"mdat" | b"uuid" => walk.data.push((head.body, head.end)),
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
        data: walk.data,
        fragmented,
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

    /// Players do not look for boxes in an `mdat`: only an index could lead one there.
    #[test]
    fn a_fragment_in_the_data_is_read_only_through_an_index() {
        let hybrid = [boxed(b"mdat", &moof(&[1])), moov(1)].concat();
        assert_eq!(read(&hybrid), Ok(vec![]));
        let swallowed = [moof(&[1]), boxed(b"mdat", &moof(&[1]))].concat();
        assert!(read(&swallowed).is_ok());
        let first = moof(&[1]).len() as u32 + 8;
        let led = [sidx(first), swallowed].concat();
        assert_eq!(read(&led).err(), Some(MediaError::Invalid));
    }

    /// An `elst` of `version` with `edits` of (start, rate).
    fn elst(version: u8, edits: &[(i64, u32)]) -> Vec<u8> {
        let mut body = vec![version, 0, 0, 0];
        body.extend((edits.len() as u32).to_be_bytes());
        for &(start, rate) in edits {
            if version == 0 {
                body.extend(9u32.to_be_bytes());
                body.extend((start as i32).to_be_bytes());
            } else {
                body.extend(9u64.to_be_bytes());
                body.extend(start.to_be_bytes());
            }
            body.extend(rate.to_be_bytes());
        }
        boxed(b"elst", &body)
    }

    /// A `moov` of one track that holds `inside`.
    fn track(inside: &[u8]) -> Vec<u8> {
        boxed(b"moov", &boxed(b"trak", inside))
    }

    fn edts(lists: &[u8]) -> Vec<u8> {
        boxed(b"edts", lists)
    }

    const ONCE: u32 = 0x0001_0000;

    #[test]
    fn an_edit_list_is_an_offset_and_one_part() {
        for version in [0, 1] {
            for edits in [&[][..], &[(5, ONCE)], &[(-1, ONCE), (0, ONCE)]] {
                let file = track(&edts(&elst(version, edits)));
                assert_eq!(read(&file), Ok(vec![]), "{version}: {edits:?}");
            }
            for edits in [
                &[(0, ONCE), (5, ONCE)][..],
                &[(0, ONCE), (-1, ONCE)],
                &[(-1, ONCE)],
                &[(-1, ONCE), (-1, ONCE), (0, ONCE)],
                &[(-2, ONCE)],
                &[(0, 0)],
                &[(0, 2 * ONCE)],
                &[(0, ONCE + 1)],
            ] {
                let file = track(&edts(&elst(version, edits)));
                let found = read(&file).err();
                assert_eq!(found, Some(MediaError::Invalid), "{version}: {edits:?}");
            }
        }
        // A 64-bit box size.
        let list = elst(0, &[(5, ONCE)]);
        let large = [
            &1u32.to_be_bytes()[..],
            b"elst",
            &(list.len() as u64 + 8).to_be_bytes(),
            &list[8..],
        ]
        .concat();
        assert_eq!(read(&track(&edts(&large))), Ok(vec![]));
        // Each track has its own, and picture data is not searched.
        let one = boxed(b"trak", &edts(&elst(0, &[(5, ONCE)])));
        let two = boxed(b"moov", &one.repeat(2));
        assert_eq!(read(&two), Ok(vec![]));
        assert_eq!(read(&boxed(b"mdat", &elst(0, &[]))), Ok(vec![]));
    }

    /// ffmpeg counts the edits by the box's size, and reads a list wherever it comes on one.
    #[test]
    fn every_edit_list_that_ffmpeg_reads_is_checked() {
        let good = elst(0, &[(5, ONCE)]);
        let mut understated = elst(0, &[(5, ONCE), (5, ONCE)]);
        understated[15] = 1;
        let mut overstated = good.clone();
        overstated[15] = 2;
        let mut unknown = good.clone();
        unknown[8] = 2;
        // Nothing but printable bytes ahead of the edits.
        let mut printable = good.clone();
        printable[8..16].fill(b' ');
        for file in [
            track(&edts(&understated)),
            track(&edts(&overstated)),
            track(&edts(&unknown)),
            track(&edts(&boxed(b"elst", b""))),
            track(&edts(&[&good[..], &good].concat())),
            track(&[edts(&good), edts(&good)].concat()),
            track(&good),
            track(&boxed(b"udta", &good)),
            track(&[edts(&good), boxed(b"udta", &printable)].concat()),
            boxed(b"moov", &edts(&good)),
            good.clone(),
        ] {
            assert_eq!(read(&file).err(), Some(MediaError::Invalid), "{file:?}");
        }
    }

    /// A title may spell a header: Mittelstand, Edelstahl.
    #[test]
    fn words_in_text_boxes_are_not_headers() {
        let word = b"\0\0\0\x01\0\0\0\0Mittelstand";
        let hdlr = boxed(b"hdlr", word);
        let title = boxed(b"\xa9nam", &boxed(b"data", word));
        let list = boxed(b"ilst", &title);
        let meta = |boxes: &[u8]| boxed(b"meta", boxes);
        let udta = |boxes: &[u8]| boxed(b"moov", &boxed(b"udta", boxes));
        let inside = [&hdlr[..], &list].concat();
        for file in [
            udta(&meta(&[&[0; 4][..], &inside].concat())),
            udta(&meta(&inside)),
            boxed(b"moov", &meta(&inside)),
            track(&boxed(b"mdia", &hdlr)),
            boxed(b"uuid", word),
            boxed(b"moov", &boxed(b"uuid", word)),
        ] {
            assert_eq!(read(&file), Ok(vec![]), "{file:?}");
        }
        // Only where the walk comes to: ffmpeg looks for a `hdlr` further on in a `meta`
        // that does not start with one, and reads a list that stands on its own.
        let off = [&[0; 4][..], &boxed(b"free", b""), &inside].concat();
        let list = elst(0, &[(5, ONCE)]);
        for file in [
            udta(&meta(&off)),
            udta(&list),
            udta(&meta(&[&hdlr[..], &boxed(b"ilst", &list)].concat())),
        ] {
            assert_eq!(read(&file).err(), Some(MediaError::Invalid), "{file:?}");
        }
    }

    #[test]
    fn deeply_nested_boxes_are_not_followed_down() {
        let levels = 1_500_000u32;
        let nested: Vec<u8> = (1..=levels)
            .rev()
            .flat_map(|level| [&(8 * level).to_be_bytes()[..], b"udta"].concat())
            .collect();
        assert_eq!(read(&boxed(b"moov", &nested)), Ok(vec![]));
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
