//! Volume shadow copies, which are read by combining the volume with the blocks that were saved.

use std::io;
use std::sync::Arc;

use rustc_hash::{FxHashMap, FxHashSet};

use crate::bytes::Bytes;
use crate::image::Volume;

const BLOCK_SIZE: u64 = 0x4000;
const HEADER_SIZE: usize = 128;
const IDENTIFIER: &[u8; 16] = b"\x6b\x87\x08\x38\x76\xc1\x48\x4e\xb7\xae\x04\x04\x6e\x6c\xc7\x52";
const FORWARDER: u32 = 1;
const OVERLAY: u32 = 2;
const NOT_USED: u32 = 4;

struct Block {
    /// The data was moved to another offset in the next snapshot, instead of saved.
    is_forwarder: bool,
    location: u64,
    /// Offset and bitmap of the sectors that were saved while the snapshot was made.
    overlay: Option<(u64, u32)>,
}

/// Changes of the volume between a snapshot and the next one.
#[derive(Default)]
struct Store {
    /// Blocks by their offset in the volume, those with only an overlay have no location.
    blocks: FxHashMap<u64, Block>,
    /// Destination of a forwarder to its offset in the volume.
    forwarded: FxHashMap<u64, u64>,
    unused: Bitmap,
    previously_unused: Bitmap,
}

/// Blocks that were not in use when the snapshot was made.
#[derive(Default)]
struct Bitmap(Vec<u8>);

impl Bitmap {
    fn contains(&self, offset: u64) -> bool {
        let block = offset / BLOCK_SIZE;
        self.0.get((block / 8) as usize).is_some_and(|byte| byte >> (block % 8) & 1 != 0)
    }
}

/// State of a volume at the time of a snapshot.
pub struct Snapshot {
    stores: Arc<Vec<Store>>,
    index: usize,
}

struct CatalogEntry {
    identifier: Vec<u8>,
    creation_time: u64,
    /// Offsets of the lists of blocks, the bitmap and the previous bitmap.
    offsets: Option<[u64; 3]>,
}

impl Snapshot {
    /// Returns the snapshots of a volume from old to new, or none if the volume has no data of a snapshot.
    pub fn read_all(volume: &Volume) -> io::Result<Vec<Option<Snapshot>>> {
        const VOLUME_HEADER_OFFSET: u64 = 0x1e00;
        const SNAPSHOT: u64 = 2;
        const STORE: u64 = 3;
        let header = volume.read(VOLUME_HEADER_OFFSET, 512)?;
        if !header.starts_with(IDENTIFIER) {
            return Ok(Vec::new());
        }
        let mut entries: Vec<CatalogEntry> = Vec::new();
        read_blocks(volume, header.u64(48)?, &mut |block| {
            for item in block.chunks_exact(128) {
                let identifier = &item[16..32];
                match item.u64(0)? {
                    SNAPSHOT => entries.push(CatalogEntry {
                        identifier: identifier.to_vec(),
                        creation_time: item.u64(48)?,
                        offsets: None,
                    }),
                    STORE => {
                        if let Some(entry) = entries.iter_mut().find(|entry| entry.identifier == identifier) {
                            entry.offsets = Some([item.u64(8)?, item.u64(48)?, item.u64(72)?]);
                        }
                    }
                    _ => {}
                }
            }
            Ok(())
        })?;
        entries.sort_by_key(|entry| entry.creation_time);
        let stores = entries.iter().map(|entry| match entry.offsets {
            Some(offsets) => Store::read(volume, offsets),
            None => Ok(Store::default()),
        });
        let stores: Arc<Vec<Store>> = Arc::new(stores.collect::<io::Result<_>>()?);
        let snapshot = |(index, entry): (usize, &CatalogEntry)| {
            entry.offsets.map(|_| Snapshot { stores: stores.clone(), index })
        };
        Ok(entries.iter().enumerate().map(snapshot).collect())
    }

    /// Returns the location in the volume, none if the data is zero, and the size up to where that applies.
    pub fn locate(&self, mut offset: u64) -> (Option<u64>, u64) {
        const SECTOR_SIZE: u64 = 512;
        let mut size = BLOCK_SIZE - offset % BLOCK_SIZE;
        for (index, store) in self.stores.iter().enumerate().skip(self.index) {
            let block_offset = offset % BLOCK_SIZE;
            let block = store.blocks.get(&(offset - block_offset));
            if let Some((location, bitmap)) = block.and_then(|block| block.overlay).filter(|_| index == self.index) {
                // Sectors with the same origin are read together.
                let bitmap = bitmap >> (block_offset / SECTOR_SIZE);
                let is_saved = bitmap & 1 != 0;
                let count = if is_saved { bitmap.trailing_ones() } else { bitmap.trailing_zeros() };
                size = size.min(count as u64 * SECTOR_SIZE - block_offset % SECTOR_SIZE);
                if is_saved {
                    return (Some(location + block_offset), size);
                }
            }
            let is_last = index + 1 == self.stores.len();
            match block.filter(|block| block.location != 0 || block.is_forwarder) {
                Some(block) if block.is_forwarder => {
                    offset = block.location + block_offset;
                    if is_last {
                        return (Some(offset), size);
                    }
                }
                Some(block) => return (Some(block.location + block_offset), size),
                None if is_last && index == self.index => {
                    let is_unused = store.unused.contains(offset)
                        && (store.previously_unused.0.is_empty() || store.previously_unused.contains(offset))
                        && !store.forwarded.contains_key(&(offset - block_offset));
                    return (Some(offset).filter(|_| !is_unused), size);
                }
                None => {}
            }
        }
        (Some(offset), size)
    }
}

impl Store {
    fn read(volume: &Volume, [blocks, bitmap, previous_bitmap]: [u64; 3]) -> io::Result<Store> {
        let mut store = Store::default();
        read_blocks(volume, blocks, &mut |block| {
            for item in block.chunks_exact(32).filter(|item| item.iter().any(|byte| *byte != 0)) {
                store.insert(item.u64(0)?, item.u64(8)?, item.u64(16)?, item.u32(24)?, item.u32(28)?);
            }
            Ok(())
        })?;
        for (bitmap, offset) in [(&mut store.unused, bitmap), (&mut store.previously_unused, previous_bitmap)] {
            read_blocks(volume, offset, &mut |block| {
                bitmap.0.extend_from_slice(block);
                Ok(())
            })?;
        }
        Ok(store)
    }

    fn insert(&mut self, original: u64, relative: u64, location: u64, flags: u32, bitmap: u32) {
        if flags & NOT_USED != 0 {
            return;
        }
        if flags & OVERLAY != 0 {
            let block = self.blocks.entry(original).or_insert(Block { is_forwarder: false, location: 0, overlay: None });
            match &mut block.overlay {
                Some(overlay) => overlay.1 |= bitmap,
                None => block.overlay = Some((location, bitmap)),
            }
            return;
        }
        // Data that was forwarded before belongs to the offset where it came from.
        let original = self.forwarded.remove(&original).unwrap_or(original);
        let is_forwarder = flags & FORWARDER != 0;
        if is_forwarder && original == relative {
            return;
        }
        let overlay = self.blocks.get(&original).and_then(|block| block.overlay);
        let location = if is_forwarder { relative } else { location };
        self.blocks.insert(original, Block { is_forwarder, location, overlay });
        if is_forwarder {
            self.forwarded.insert(relative, original);
        }
    }
}

/// Calls a function with the contents of every block of a linked list.
fn read_blocks(volume: &Volume, mut offset: u64, read: &mut dyn FnMut(&[u8]) -> io::Result<()>) -> io::Result<()> {
    let mut offsets = FxHashSet::default();
    while offset != 0 {
        let block = volume.read(offset, BLOCK_SIZE as usize)?;
        if !block.starts_with(IDENTIFIER) || !offsets.insert(offset) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid block of a volume shadow copy"));
        }
        read(&block[HEADER_SIZE..])?;
        offset = block.u64(40)?;
    }
    Ok(())
}
