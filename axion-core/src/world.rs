//! In-memory chunk model and 26.3 `map_chunk` section encoding.
//!
//! This module is deliberately dependency-free apart from `axion-protocol`: it uses
//! flat `Vec<i32>` arrays for block states and biome holder ids, so a section is one
//! contiguous allocation per array rather than one heap object per block.
//!
//! Dimension sizes and biome holder ids come from the vendored 26.3 registry blob
//! (no JSON is parsed at runtime). The block-state table is a curated subset of the
//! 26.3 state registry: the configuration registries do not contain block states,
//! so a full generated table remains a follow-up (§4 of `TODO.md`). Unknown state
//! ids are rejected instead of being silently accepted or causing a panic.
//!
//! Wire layout follows the modern paletted-container encoding:
//!
//! ```text
//! bits: varint
//! if bits == 0: value: varint
//! else if bits <= 8: palette_len: varint, palette: varint[], data_len: varint, data: i64[]
//! else (direct ids): data_len: varint, data: i64[]
//! ```
//!
//! Data longs are little-endian bit streams written as big-endian `i64` values.

use std::fmt;

use axion_protocol::codec::{Cursor, DecodeError, Result as DecodeResult, Writer};
use axion_protocol::nbt::Nbt;
use axion_protocol::packets::{PROTOCOL_VERSION, VERSION_NAME};
use axion_protocol::registries::registry;

// These constants only describe protocol 777 / 26.3. A future protocol version must
// be added as a new table rather than silently reusing these ids.
const _: () = assert!(PROTOCOL_VERSION == 777);
const _: () = assert!(VERSION_NAME.len() == 4);
const _: () = assert!(
    VERSION_NAME.as_bytes()[0] == b'2'
        && VERSION_NAME.as_bytes()[1] == b'6'
        && VERSION_NAME.as_bytes()[2] == b'.'
        && VERSION_NAME.as_bytes()[3] == b'3'
);

/// Blocks in one 16x16x16 section.
pub const BLOCKS_PER_SECTION: usize = 16 * 16 * 16;
/// Biome cells in one section (one cell per 4x4x4 blocks).
pub const BIOMES_PER_SECTION: usize = 4 * 4 * 4;
/// Largest inline palette supported by the 26.3 container format.
pub const MAX_INLINE_PALETTE: usize = 256;
/// Bits per block-state id in the global (direct) palette: `ceil(log2(35723))`
/// for 26.3. Biome containers use their own width, see `ContainerKind`.
pub const DIRECT_PALETTE_BITS: u8 = 16;
/// Largest valid block-state id in the vanilla 26.3 registry.
pub const MAX_BLOCK_STATE_ID: i32 = 35_722;
/// Mapper id of the `world_surface` heightmap.
pub const WORLD_SURFACE_MAPPER: i32 = 1;
/// Mapper id of the `motion_blocking` heightmap.
pub const MOTION_BLOCKING_MAPPER: i32 = 4;
/// Number of columns in a heightmap (16x16).
pub const HEIGHTMAP_COLUMNS: usize = 16 * 16;

/// A dimension whose chunk geometry is known for protocol 777.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Dimension {
    /// `minecraft:overworld`.
    Overworld,
    /// `minecraft:overworld_caves` (same geometry as the overworld).
    OverworldCaves,
    /// `minecraft:the_nether`.
    Nether,
    /// `minecraft:the_end`.
    End,
}

impl Dimension {
    /// Registry holder id of `minecraft:overworld` in the vendored 26.3 blob.
    pub const OVERWORLD_ID: usize = 0;
    /// Registry holder id of `minecraft:overworld_caves` in the vendored 26.3 blob.
    pub const OVERWORLD_CAVES_ID: usize = 1;
    /// Registry holder id of `minecraft:the_end` in the vendored 26.3 blob.
    pub const END_ID: usize = 2;
    /// Registry holder id of `minecraft:the_nether` in the vendored 26.3 blob.
    pub const NETHER_ID: usize = 3;

    /// Resolves a dimension key, with or without the `minecraft:` prefix.
    pub fn by_key(key: &str) -> Option<Self> {
        let key = key.strip_prefix("minecraft:").unwrap_or(key);
        match key {
            "overworld" => Some(Self::Overworld),
            "overworld_caves" => Some(Self::OverworldCaves),
            "the_nether" | "nether" => Some(Self::Nether),
            "the_end" | "end" => Some(Self::End),
            _ => None,
        }
    }

    /// Returns the position of this dimension in `minecraft:dimension_type`.
    pub const fn registry_index(self) -> usize {
        match self {
            Self::Overworld => Self::OVERWORLD_ID,
            Self::OverworldCaves => Self::OVERWORLD_CAVES_ID,
            Self::Nether => Self::NETHER_ID,
            Self::End => Self::END_ID,
        }
    }

    /// Returns the vertical geometry derived from the vendored registry data.
    pub const fn info(self) -> DimensionInfo {
        match self {
            Self::Overworld | Self::OverworldCaves => DimensionInfo {
                min_y: -64,
                height: 384,
                sections: 24,
            },
            Self::Nether | Self::End => DimensionInfo {
                min_y: 0,
                height: 256,
                sections: 16,
            },
        }
    }
}

/// Vertical geometry of a dimension.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DimensionInfo {
    /// Lowest legal block y coordinate.
    pub min_y: i32,
    /// Number of legal block y coordinates.
    pub height: i32,
    /// Number of 16-block sections in a column.
    pub sections: usize,
}

impl DimensionInfo {
    /// Highest legal block y coordinate.
    pub const fn max_y(self) -> i32 {
        self.min_y + self.height - 1
    }
}

/// Identity of one chunk column.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ChunkKey {
    /// Dimension containing the column.
    pub dimension: Dimension,
    /// Chunk x coordinate (not a block coordinate).
    pub x: i32,
    /// Chunk z coordinate (not a block coordinate).
    pub z: i32,
}

impl ChunkKey {
    /// Creates a chunk key.
    pub const fn new(dimension: Dimension, x: i32, z: i32) -> Self {
        Self { dimension, x, z }
    }

    /// Returns the vertical geometry for this key's dimension.
    pub const fn info(self) -> DimensionInfo {
        self.dimension.info()
    }
}

/// Error returned when a numeric id is not in the curated 26.3 block-state table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnknownBlockState(pub i32);

impl fmt::Display for UnknownBlockState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "unknown 26.3 block state id {}", self.0)
    }
}

impl std::error::Error for UnknownBlockState {}

/// A 26.3 block state id. The curated table below names the states the server
/// itself generates; every id in the registry range is still accepted on the
/// wire so that client chunks are never rejected just because they use a block
/// we do not generate yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BlockState(i32);

impl BlockState {
    /// `minecraft:air`, state id 0.
    pub const AIR: Self = Self(0);
    /// `minecraft:stone`, state id 1.
    pub const STONE: Self = Self(1);
    /// `minecraft:grass_block` (default `snowy=false`), state id 9.
    pub const GRASS_BLOCK: Self = Self(9);
    /// `minecraft:dirt`, state id 10.
    pub const DIRT: Self = Self(10);
    /// `minecraft:water` (default `level=0`), state id 89.
    pub const WATER: Self = Self(89);
    /// `minecraft:lava` (default `level=0`), state id 105.
    pub const LAVA: Self = Self(105);
    /// `minecraft:bedrock`, state id 88.
    pub const BEDROCK: Self = Self(88);

    /// Returns the numeric state id used on the wire.
    pub const fn id(self) -> i32 {
        self.0
    }

    /// Whether this state is air (`air`, `cave_air` or `void_air`).
    pub const fn is_air(self) -> bool {
        matches!(self.0, 0 | 18_649 | 18_650)
    }

    /// Whether this state is water or lava (any level).
    pub const fn is_fluid(self) -> bool {
        matches!(self.0, 89..=120)
    }

    /// Returns the canonical key of a known state id.
    pub fn key(self) -> Option<&'static str> {
        BLOCK_STATES
            .iter()
            .find(|(_, id)| *id == self.0)
            .map(|(key, _)| *key)
    }

    /// Looks up a state by key, with or without the `minecraft:` prefix.
    ///
    /// Default states are accepted under their plain block name; explicit
    /// property variants are accepted when present in the table (for example
    /// `minecraft:grass_block[snowy=true]`).
    pub fn by_key(key: &str) -> Option<Self> {
        let key = key.strip_prefix("minecraft:").unwrap_or(key);
        BLOCK_STATES
            .iter()
            .find(|(candidate, _)| candidate.strip_prefix("minecraft:").unwrap_or(candidate) == key)
            .map(|(_, id)| Self(*id))
    }

    /// Looks up a state by numeric id, rejecting ids outside the registry.
    pub fn from_id(id: i32) -> Option<Self> {
        (0..=MAX_BLOCK_STATE_ID).contains(&id).then_some(Self(id))
    }
}

impl TryFrom<i32> for BlockState {
    type Error = UnknownBlockState;

    fn try_from(id: i32) -> Result<Self, Self::Error> {
        Self::from_id(id).ok_or(UnknownBlockState(id))
    }
}

impl From<BlockState> for i32 {
    fn from(state: BlockState) -> Self {
        state.0
    }
}

// Curated 26.3 block states (default state of each listed block, plus a few
// common property variants). Ids match the 26.x block-state registry layout;
// a generated full table is a later TODO item.
static BLOCK_STATES: &[(&str, i32)] = &[
    ("minecraft:air", 0),
    ("minecraft:stone", 1),
    ("minecraft:granite", 2),
    ("minecraft:polished_granite", 3),
    ("minecraft:diorite", 4),
    ("minecraft:polished_diorite", 5),
    ("minecraft:andesite", 6),
    ("minecraft:polished_andesite", 7),
    ("minecraft:grass_block[snowy=true]", 8),
    ("minecraft:grass_block", 9),
    ("minecraft:dirt", 10),
    ("minecraft:coarse_dirt", 11),
    ("minecraft:podzol", 13),
    ("minecraft:cobblestone", 14),
    ("minecraft:oak_planks", 15),
    ("minecraft:spruce_planks", 16),
    ("minecraft:birch_planks", 17),
    ("minecraft:jungle_planks", 18),
    ("minecraft:acacia_planks", 19),
    ("minecraft:cherry_planks", 20),
    ("minecraft:dark_oak_planks", 21),
    ("minecraft:mangrove_planks", 26),
    ("minecraft:bedrock", 88),
    ("minecraft:water", 89),
    ("minecraft:water[level=1]", 90),
    ("minecraft:water[level=15]", 104),
    ("minecraft:lava", 105),
    ("minecraft:lava[level=15]", 120),
    ("minecraft:sand", 121),
    ("minecraft:red_sand", 126),
    ("minecraft:gravel", 127),
    ("minecraft:gold_ore", 132),
    ("minecraft:iron_ore", 134),
    ("minecraft:coal_ore", 136),
    ("minecraft:oak_log", 140),
    ("minecraft:spruce_log", 143),
    ("minecraft:birch_log", 146),
    ("minecraft:oak_leaves", 294),
    ("minecraft:spruce_leaves", 322),
    ("minecraft:glass", 661),
    ("minecraft:sandstone", 677),
    ("minecraft:white_wool", 2409),
    ("minecraft:dandelion", 3813),
    ("minecraft:poppy", 3816),
    ("minecraft:gold_block", 3830),
    ("minecraft:iron_block", 3831),
    ("minecraft:bricks", 3832),
    ("minecraft:bookshelf", 3835),
    ("minecraft:diamond_block", 6865),
    ("minecraft:crafting_table", 6866),
    ("minecraft:wheat", 6867),
    ("minecraft:farmland", 6875),
    ("minecraft:furnace", 6884),
    ("minecraft:obsidian", 4925),
    ("minecraft:torch", 4926),
    ("minecraft:chest", 5544),
    ("minecraft:ice", 8597),
    ("minecraft:snow_block", 8598),
    ("minecraft:clay", 8616),
    ("minecraft:netherrack", 8667),
    ("minecraft:soul_sand", 8668),
    ("minecraft:glowstone", 8686),
    ("minecraft:stone_bricks", 9488),
    ("minecraft:mossy_stone_bricks", 9489),
    ("minecraft:packed_mud", 9492),
    ("minecraft:iron_bars", 9723),
    ("minecraft:glass_pane", 10065),
    ("minecraft:pumpkin", 10066),
    ("minecraft:nether_bricks", 11068),
    ("minecraft:end_stone", 11211),
    ("minecraft:emerald_block", 11469),
    ("minecraft:redstone_block", 13078),
    ("minecraft:sea_lantern", 14739),
    ("minecraft:hay_block", 14741),
    ("minecraft:terracotta", 14759),
    ("minecraft:coal_block", 14760),
    ("minecraft:red_sandstone", 15094),
    ("minecraft:purpur_block", 16687),
    ("minecraft:end_stone_bricks", 16777),
    ("minecraft:dirt_path", 16796),
    ("minecraft:crimson_nylium", 24331),
    ("minecraft:warped_nylium", 24314),
    ("minecraft:blackstone", 25188),
    ("minecraft:tuff", 26809),
    ("minecraft:calcite", 30517),
    ("minecraft:moss_block", 33712),
    ("minecraft:mud", 33772),
    ("minecraft:deepslate", 33774),
    ("minecraft:cobbled_deepslate", 33776),
    ("minecraft:polished_deepslate", 34187),
    ("minecraft:cave_air", 18650),
    ("minecraft:void_air", 18649),
];

/// Produces chunk columns for the world.
///
/// Implementations must be deterministic: the same key must always yield the
/// same column, because columns are regenerated whenever they are streamed.
/// The server installs one generator via `Server::set_world_generator`; the
/// default is [`EmptyWorldGenerator`].
pub trait WorldGenerator: Send + Sync {
    /// Generates the column at `key`, including its heightmaps.
    fn generate(&self, key: ChunkKey) -> ChunkColumn;

    /// Overworld block `(x, z)` where new players spawn; the origin by default.
    ///
    /// Must be deterministic for a given generator, like [`Self::generate`].
    fn spawn_point(&self) -> (i32, i32) {
        (0, 0)
    }
}

/// A generator that produces all-air columns (the pre-terrain MVP behaviour).
#[derive(Debug, Default, Clone, Copy)]
pub struct EmptyWorldGenerator;

impl WorldGenerator for EmptyWorldGenerator {
    fn generate(&self, key: ChunkKey) -> ChunkColumn {
        let mut column = ChunkColumn::new(key, 0);
        for z in 0..16 {
            for x in 0..16 {
                let _ = column.heightmaps_mut().set(x, z, 63, 63);
            }
        }
        column
    }
}

/// Converts a `level-seed` string to a 64-bit seed with vanilla semantics.
///
/// A value that parses as a signed 64-bit integer is used directly; any other
/// non-empty text uses Java's `String.hashCode()` (sign-extended), and an
/// empty value maps to `0`.
pub fn parse_level_seed(text: &str) -> i64 {
    let text = text.trim();
    if text.is_empty() {
        return 0;
    }
    if let Ok(seed) = text.parse::<i64>() {
        return seed;
    }
    let mut hash: i32 = 0;
    for unit in text.encode_utf16() {
        hash = hash.wrapping_mul(31).wrapping_add(i32::from(unit));
    }
    i64::from(hash)
}

/// Resolves a biome holder id from the vendored `minecraft:worldgen/biome` registry.
///
/// The returned id is the index in the registry sent during configuration, which is
/// the value used by 26.3 section biome containers and `chunk_biomes`.
pub fn biome_id(key: &str) -> Option<i32> {
    let key = key.strip_prefix("minecraft:").unwrap_or(key);
    let registry = registry("minecraft:worldgen/biome")?;
    registry
        .entries
        .iter()
        .position(|entry| entry.key.strip_prefix("minecraft:").unwrap_or(entry.key) == key)
        .and_then(|index| i32::try_from(index).ok())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ContainerKind {
    Block,
    Biome,
}

impl ContainerKind {
    fn name(self) -> &'static str {
        match self {
            Self::Block => "block state id",
            Self::Biome => "biome id",
        }
    }

    fn validate_id(self, id: i32) -> DecodeResult<()> {
        let known = match self {
            Self::Block => BlockState::from_id(id).is_some(),
            Self::Biome => registry("minecraft:worldgen/biome")
                .is_some_and(|biomes| id >= 0 && (id as usize) < biomes.entries.len()),
        };
        if known {
            Ok(())
        } else {
            Err(DecodeError::InvalidValue(self.name()))
        }
    }

    /// Storage bits vanilla's `PalettedContainer.Strategy` uses for a wire
    /// `bits` value, or `None` when that value selects the global palette.
    ///
    /// Blocks: 1..=4 is a linear palette always stored at 4 bits, 5..=8 a
    /// hash palette at the given width. Biomes: 1..=3 is a linear palette at
    /// the given width. Anything larger is global (direct ids). Sending the
    /// exact minimum width for a small block palette (e.g. 1 bit) makes the
    /// client read 4 bits per entry, desynchronising the rest of the packet.
    fn inline_storage_bits(self, bits: u8) -> Option<u8> {
        match self {
            Self::Block if (1..=8).contains(&bits) => Some(bits.max(4)),
            Self::Biome if (1..=3).contains(&bits) => Some(bits),
            _ => None,
        }
    }

    /// Bits per direct id in the global palette: `ceil(log2(registry size))`.
    fn direct_bits(self) -> u8 {
        match self {
            Self::Block => DIRECT_PALETTE_BITS,
            Self::Biome => bits_needed(
                registry("minecraft:worldgen/biome").map_or(1, |biomes| biomes.entries.len()),
            ),
        }
    }
}

fn bits_needed(entries: usize) -> u8 {
    let mut bits = 1;
    while (1usize << bits) < entries {
        bits += 1;
    }
    bits
}

fn bits_for_entries(entries: usize) -> u8 {
    bits_needed(entries).min(8)
}

/// Number of entries that fit in one 64-bit long without splitting an entry.
///
/// Minecraft 1.21.5+ pads each long instead of allowing entries to span
/// long boundaries, so this rounding is significant and cannot be replaced
/// with `ceil(entries * bits / 64)`.
fn entries_per_long(bits: u8) -> usize {
    64 / usize::from(bits)
}

fn long_count(entries: usize, bits: u8) -> usize {
    if bits == 0 {
        return 0;
    }
    let per_long = entries_per_long(bits);
    (entries + per_long - 1) / per_long
}

fn pack_values(values: &[u32], bits: u8) -> Vec<i64> {
    debug_assert!(bits > 0 && bits <= DIRECT_PALETTE_BITS);
    let per_long = entries_per_long(bits);
    let mask = (1u64 << bits) - 1;
    let mut data = vec![0i64; long_count(values.len(), bits)];
    for (index, &value) in values.iter().enumerate() {
        let bit = (index % per_long) * usize::from(bits);
        let slot = &mut data[index / per_long];
        let packed = (*slot as u64 & !(mask << bit)) | ((u64::from(value) & mask) << bit);
        *slot = packed as i64;
    }
    data
}

fn unpack_values(data: &[i64], bits: u8, len: usize) -> DecodeResult<Vec<u32>> {
    if bits == 0 || bits > DIRECT_PALETTE_BITS {
        return Err(DecodeError::InvalidValue("palette bits"));
    }
    if data.len() != long_count(len, bits) {
        return Err(DecodeError::InvalidValue("palette data length"));
    }
    let per_long = entries_per_long(bits);
    let mask = (1u64 << bits) - 1;
    let mut values = Vec::with_capacity(len);
    for index in 0..len {
        let long = data[index / per_long] as u64;
        let bit = (index % per_long) * usize::from(bits);
        values.push(((long >> bit) & mask) as u32);
    }
    Ok(values)
}

fn encode_container(out: &mut Writer, values: &[i32], kind: ContainerKind) -> DecodeResult<()> {
    for &value in values {
        kind.validate_id(value)?;
    }
    let Some(&first) = values.first() else {
        out.write_varint(0).write_varint(0);
        return Ok(());
    };
    if values.iter().all(|&value| value == first) {
        out.write_varint(0).write_varint(first);
        return Ok(());
    }

    // Build the inline palette before writing anything: if it overflows, this
    // container switches to direct ids without having emitted a partial palette.
    let mut palette: Vec<i32> = Vec::new();
    let mut indices = Vec::with_capacity(values.len());
    let mut overflow = false;
    for &value in values {
        match palette.iter().position(|&entry| entry == value) {
            Some(index) => indices.push(index as u32),
            None if palette.len() < MAX_INLINE_PALETTE => {
                indices.push(palette.len() as u32);
                palette.push(value);
            }
            None => {
                overflow = true;
                break;
            }
        }
    }

    let inline_bits = (!overflow)
        .then(|| kind.inline_storage_bits(bits_for_entries(palette.len())))
        .flatten();
    let Some(bits) = inline_bits else {
        let direct_bits = kind.direct_bits();
        out.write_varint(i32::from(direct_bits));
        let raw: Vec<u32> = values.iter().map(|&value| value as u32).collect();
        let data = pack_values(&raw, direct_bits);
        // 1.21.5+ derives the data-array length from bits and entry
        // count; adding a length prefix shifts every later field.
        for long in data {
            out.write_i64(long);
        }
        return Ok(());
    };
    out.write_varint(i32::from(bits));
    out.write_varint(palette.len() as i32);
    for entry in palette {
        out.write_varint(entry);
    }
    let data = pack_values(&indices, bits);
    for long in data {
        out.write_i64(long);
    }
    Ok(())
}

fn decode_container(
    cursor: &mut Cursor<'_>,
    len: usize,
    kind: ContainerKind,
) -> DecodeResult<Vec<i32>> {
    let bits = cursor.read_varint()?;
    if bits == 0 {
        let value = cursor.read_varint()?;
        kind.validate_id(value)?;
        return Ok(vec![value; len]);
    }
    if !(1..=i32::from(DIRECT_PALETTE_BITS)).contains(&bits) {
        return Err(DecodeError::InvalidValue("palette bits"));
    }
    // Mirror the vanilla client: the wire value only selects the palette
    // kind; the storage width comes from the strategy.
    let inline_bits = kind.inline_storage_bits(bits as u8);
    let bits = inline_bits.unwrap_or_else(|| kind.direct_bits());

    let palette: Vec<i32> = if inline_bits.is_some() {
        let palette_len = cursor.read_varint()?;
        if palette_len <= 0 || palette_len as usize > MAX_INLINE_PALETTE {
            return Err(DecodeError::TooLarge {
                limit: MAX_INLINE_PALETTE,
            });
        }
        let mut entries = Vec::with_capacity(palette_len as usize);
        for _ in 0..palette_len {
            let id = cursor.read_varint()?;
            kind.validate_id(id)?;
            entries.push(id);
        }
        if bits < bits_for_entries(entries.len()) {
            return Err(DecodeError::InvalidValue("palette bits"));
        }
        entries
    } else {
        Vec::new()
    };

    // The data-array length is computed, not transmitted, since 1.21.5.
    let longs = long_count(len, bits);
    let mut data = Vec::with_capacity(longs);
    for _ in 0..longs {
        data.push(cursor.read_i64()?);
    }
    let entries = unpack_values(&data, bits, len)?;
    if palette.is_empty() {
        entries
            .into_iter()
            .map(|id| {
                let id = id as i32;
                kind.validate_id(id)?;
                Ok(id)
            })
            .collect()
    } else {
        entries
            .into_iter()
            .map(|index| {
                palette
                    .get(index as usize)
                    .copied()
                    .ok_or(DecodeError::InvalidValue("palette index"))
            })
            .collect()
    }
}

/// One 16x16x16 section of a chunk column.
///
/// Blocks are indexed as `y * 256 + z * 16 + x`; biome cells are indexed as
/// `y * 16 + z * 4 + x`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChunkSection {
    blocks: Vec<i32>,
    biomes: Vec<i32>,
}

impl ChunkSection {
    /// Creates an all-air section with one biome holder id in every cell.
    pub fn new(default_biome: i32) -> Self {
        Self {
            blocks: vec![BlockState::AIR.id(); BLOCKS_PER_SECTION],
            biomes: vec![default_biome; BIOMES_PER_SECTION],
        }
    }

    /// Borrows the flat block-state array.
    pub fn blocks(&self) -> &[i32] {
        &self.blocks
    }

    /// Borrows the flat biome holder id array.
    pub fn biomes(&self) -> &[i32] {
        &self.biomes
    }

    /// Reads a block state at section-local coordinates (each 0..16).
    pub fn block(&self, x: u8, y: u8, z: u8) -> DecodeResult<BlockState> {
        let index = local_block_index(x, y, z)?;
        Ok(BlockState(self.blocks[index]))
    }

    /// Writes a block state at section-local coordinates (each 0..16).
    pub fn set_block(&mut self, x: u8, y: u8, z: u8, state: BlockState) -> DecodeResult<()> {
        let index = local_block_index(x, y, z)?;
        self.blocks[index] = state.id();
        Ok(())
    }

    /// Reads a biome holder id at section-local cell coordinates (each 0..4).
    pub fn biome(&self, x: u8, y: u8, z: u8) -> DecodeResult<i32> {
        let index = local_biome_index(x, y, z)?;
        Ok(self.biomes[index])
    }

    /// Writes a biome holder id at section-local cell coordinates (each 0..4).
    pub fn set_biome(&mut self, x: u8, y: u8, z: u8, biome: i32) -> DecodeResult<()> {
        let index = local_biome_index(x, y, z)?;
        self.biomes[index] = biome;
        Ok(())
    }

    /// Encodes counts, block container and biome container into `out`.
    pub fn encode(&self, out: &mut Writer) -> DecodeResult<()> {
        let non_air = self.blocks.iter().filter(|&&id| id != 0).count();
        let fluids = self
            .blocks
            .iter()
            .filter(|&&id| BlockState(id).is_fluid())
            .count();
        out.write_u16(non_air as u16).write_u16(fluids as u16);
        encode_container(out, &self.blocks, ContainerKind::Block)?;
        encode_container(out, &self.biomes, ContainerKind::Biome)
    }

    /// Decodes one section and verifies all lengths and ids.
    pub fn decode(cursor: &mut Cursor<'_>) -> DecodeResult<Self> {
        let non_air = cursor.read_u16()?;
        let fluids = cursor.read_u16()?;
        if fluids > non_air {
            return Err(DecodeError::InvalidValue("fluid count"));
        }
        let blocks = decode_container(cursor, BLOCKS_PER_SECTION, ContainerKind::Block)?;
        let biomes = decode_container(cursor, BIOMES_PER_SECTION, ContainerKind::Biome)?;
        Ok(Self { blocks, biomes })
    }
}

fn local_block_index(x: u8, y: u8, z: u8) -> DecodeResult<usize> {
    if x >= 16 || y >= 16 || z >= 16 {
        return Err(DecodeError::InvalidValue("section block coordinate"));
    }
    Ok(usize::from(y) * 256 + usize::from(z) * 16 + usize::from(x))
}

fn local_biome_index(x: u8, y: u8, z: u8) -> DecodeResult<usize> {
    if x >= 4 || y >= 4 || z >= 4 {
        return Err(DecodeError::InvalidValue("section biome coordinate"));
    }
    Ok(usize::from(y) * 16 + usize::from(z) * 4 + usize::from(x))
}

/// 26.3 heightmap entries for one column.
///
/// Values are absolute y coordinates; the wire encoding stores them offset by
/// `min_y` with `ceil(log2(height + 1))` bits per column.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeightmapSet {
    min_y: i32,
    height: i32,
    world_surface: [i16; HEIGHTMAP_COLUMNS],
    motion_blocking: [i16; HEIGHTMAP_COLUMNS],
}

impl HeightmapSet {
    /// Creates zeroed heightmaps for `dimension`.
    pub fn new(dimension: Dimension) -> Self {
        let info = dimension.info();
        Self {
            min_y: info.min_y,
            height: info.height,
            world_surface: [0; HEIGHTMAP_COLUMNS],
            motion_blocking: [0; HEIGHTMAP_COLUMNS],
        }
    }

    /// Borrows the 256 `world_surface` values (indexed `z * 16 + x`).
    pub fn world_surface(&self) -> &[i16; HEIGHTMAP_COLUMNS] {
        &self.world_surface
    }

    /// Borrows the 256 `motion_blocking` values (indexed `z * 16 + x`).
    pub fn motion_blocking(&self) -> &[i16; HEIGHTMAP_COLUMNS] {
        &self.motion_blocking
    }

    /// Sets both heightmap values for one column coordinate.
    pub fn set(
        &mut self,
        x: u8,
        z: u8,
        world_surface: i16,
        motion_blocking: i16,
    ) -> DecodeResult<()> {
        if x >= 16 || z >= 16 {
            return Err(DecodeError::InvalidValue("heightmap coordinate"));
        }
        let index = usize::from(z) * 16 + usize::from(x);
        self.world_surface[index] = world_surface;
        self.motion_blocking[index] = motion_blocking;
        Ok(())
    }

    /// Recomputes both heightmaps from the current blocks of `column`.
    pub fn recompute(&mut self, column: &ChunkColumn) -> DecodeResult<()> {
        if column.key().dimension.info().min_y != self.min_y
            || column.key().dimension.info().height != self.height
        {
            return Err(DecodeError::InvalidValue("heightmap dimension"));
        }
        let info = column.key().info();
        for z in 0..16 {
            for x in 0..16 {
                let mut surface = self.min_y;
                let mut motion = self.min_y;
                for y in info.min_y..=info.max_y() {
                    let state = column.block_at(i32::from(x), y, i32::from(z))?;
                    if !state.is_air() {
                        surface = y;
                    }
                    if !state.is_air() && !state.is_fluid() {
                        motion = y;
                    }
                }
                self.set(x, z, surface as i16, motion as i16)?;
            }
        }
        Ok(())
    }

    /// Encodes the varint-counted heightmap entries used by `map_chunk`.
    pub fn encode(&self, out: &mut Writer) -> DecodeResult<()> {
        out.write_varint(2);
        self.encode_one(out, WORLD_SURFACE_MAPPER, &self.world_surface)?;
        self.encode_one(out, MOTION_BLOCKING_MAPPER, &self.motion_blocking)
    }

    fn encode_one(
        &self,
        out: &mut Writer,
        mapper: i32,
        values: &[i16; HEIGHTMAP_COLUMNS],
    ) -> DecodeResult<()> {
        let bits = bits_needed((self.height + 1) as usize);
        let offsets: Vec<u32> = values
            .iter()
            .map(|&y| {
                let offset = i64::from(y) - i64::from(self.min_y);
                if !(0..=i64::from(self.height)).contains(&offset) {
                    return Err(DecodeError::InvalidValue("heightmap value"));
                }
                Ok(offset as u32)
            })
            .collect::<DecodeResult<_>>()?;
        let data = pack_values(&offsets, bits);
        // 26.3 `heightmaps` entries are `container { type, data: [i64] }`.
        // There is no separate column count on the wire: the long count is
        // the only length prefix. Adding one shifts the whole chunk body and
        // produces a client-side Network Protocol Error.
        out.write_varint(mapper).write_varint(data.len() as i32);
        for long in data {
            out.write_i64(long);
        }
        Ok(())
    }

    /// Decodes the varint-counted `world_surface` and `motion_blocking` entries.
    pub fn decode(cursor: &mut Cursor<'_>, dimension: Dimension) -> DecodeResult<Self> {
        let count = cursor.read_varint()?;
        if count != 2 {
            return Err(DecodeError::InvalidValue("heightmap count"));
        }
        let mut result = Self::new(dimension);
        result.world_surface = result.decode_one(cursor, WORLD_SURFACE_MAPPER)?;
        result.motion_blocking = result.decode_one(cursor, MOTION_BLOCKING_MAPPER)?;
        Ok(result)
    }

    fn decode_one(
        &self,
        cursor: &mut Cursor<'_>,
        expected_mapper: i32,
    ) -> DecodeResult<[i16; HEIGHTMAP_COLUMNS]> {
        let mapper = cursor.read_varint()?;
        if mapper != expected_mapper {
            return Err(DecodeError::InvalidValue("heightmap mapper"));
        }
        let longs = cursor.read_varint()?;
        let bits = bits_needed((self.height + 1) as usize);
        if longs < 0 || longs as usize != long_count(HEIGHTMAP_COLUMNS, bits) {
            return Err(DecodeError::InvalidValue("heightmap data length"));
        }
        let mut data = Vec::with_capacity(longs as usize);
        for _ in 0..longs {
            data.push(cursor.read_i64()?);
        }
        let offsets = unpack_values(&data, bits, HEIGHTMAP_COLUMNS)?;
        let mut values = [0i16; HEIGHTMAP_COLUMNS];
        for (index, &offset) in offsets.iter().enumerate() {
            if offset as i64 > i64::from(self.height) {
                return Err(DecodeError::InvalidValue("heightmap value"));
            }
            values[index] = (self.min_y + offset as i32) as i16;
        }
        Ok(values)
    }
}

/// Curated 26.3 `minecraft:block_entity_type` registry ids.
///
/// This is a built-in registry (not part of the configuration registry blob), so
/// ids are version-checked against protocol 777 here. Unknown ids are accepted on
/// decode but skipped with a warning during `map_chunk` encoding to avoid
/// corrupting the packet.
static BLOCK_ENTITY_TYPES: &[(&str, i32)] = &[
    ("minecraft:furnace", 0),
    ("minecraft:chest", 1),
    ("minecraft:trapped_chest", 2),
    ("minecraft:ender_chest", 3),
    ("minecraft:jukebox", 4),
    ("minecraft:dispenser", 5),
    ("minecraft:dropper", 6),
    ("minecraft:sign", 7),
    ("minecraft:hanging_sign", 8),
    ("minecraft:mob_spawner", 9),
    ("minecraft:piston", 10),
    ("minecraft:brewing_stand", 11),
    ("minecraft:enchanting_table", 12),
    ("minecraft:end_portal", 13),
    ("minecraft:beacon", 14),
    ("minecraft:skull", 15),
    ("minecraft:daylight_detector", 16),
    ("minecraft:hopper", 17),
    ("minecraft:comparator", 18),
    ("minecraft:banner", 19),
    ("minecraft:structure_block", 20),
    ("minecraft:end_gateway", 21),
    ("minecraft:command_block", 22),
    ("minecraft:shulker_box", 23),
    ("minecraft:bed", 24),
    ("minecraft:conduit", 25),
    ("minecraft:barrel", 26),
    ("minecraft:smoker", 27),
    ("minecraft:blast_furnace", 28),
    ("minecraft:lectern", 29),
    ("minecraft:bell", 30),
    ("minecraft:jigsaw", 31),
    ("minecraft:campfire", 32),
    ("minecraft:beehive", 33),
    ("minecraft:sculk_sensor", 34),
    ("minecraft:calibrated_sculk_sensor", 35),
    ("minecraft:sculk_catalyst", 36),
    ("minecraft:sculk_shrieker", 37),
    ("minecraft:chiseled_bookshelf", 38),
    ("minecraft:brushable_block", 39),
    ("minecraft:decorated_pot", 40),
    ("minecraft:crafter", 41),
    ("minecraft:trial_spawner", 42),
    ("minecraft:vault", 43),
];

/// Returns the `minecraft:block_entity_type` registry id for a known key.
pub fn block_entity_type_id(key: &str) -> Option<i32> {
    let key = key.strip_prefix("minecraft:").unwrap_or(key);
    BLOCK_ENTITY_TYPES
        .iter()
        .find(|(candidate, _)| candidate.strip_prefix("minecraft:").unwrap_or(candidate) == key)
        .map(|(_, id)| *id)
}

/// Returns the canonical key for a known `minecraft:block_entity_type` id.
pub fn block_entity_type_key(id: i32) -> Option<&'static str> {
    BLOCK_ENTITY_TYPES
        .iter()
        .find(|(_, candidate)| *candidate == id)
        .map(|(key, _)| *key)
}

fn is_supported_block_entity_type(id: i32) -> bool {
    block_entity_type_key(id).is_some()
}

/// A block entity stored in a chunk column.
///
/// Coordinates are chunk-local: `x`/`z` are 0..16 and `y` is an absolute world
/// coordinate. The on-wire `map_chunk` format packs `x`/`z` into one byte and
/// encodes `y` as an `i16`.
#[derive(Debug, Clone, PartialEq)]
pub struct BlockEntity {
    x: u8,
    y: i16,
    z: u8,
    type_id: i32,
    nbt: Option<Nbt>,
}

impl BlockEntity {
    /// Creates a block entity after validating chunk-local coordinates and type id.
    ///
    /// `type_id` is the `minecraft:block_entity_type` registry id sent on the wire.
    /// It must be non-negative. Unsupported types are preserved in memory but skipped
    /// when encoding `map_chunk` block entities, as required by TODO 6.5.
    pub fn new(x: u8, y: i16, z: u8, type_id: i32, nbt: Option<Nbt>) -> DecodeResult<Self> {
        if x >= 16 || z >= 16 {
            return Err(DecodeError::InvalidValue("block entity coordinate"));
        }
        if type_id < 0 {
            return Err(DecodeError::InvalidValue("block entity type"));
        }
        Ok(Self {
            x,
            y,
            z,
            type_id,
            nbt,
        })
    }

    /// Returns the chunk-local x coordinate (0..16).
    pub const fn x(&self) -> u8 {
        self.x
    }

    /// Returns the absolute world y coordinate.
    pub const fn y(&self) -> i16 {
        self.y
    }

    /// Returns the chunk-local z coordinate (0..16).
    pub const fn z(&self) -> u8 {
        self.z
    }

    /// Returns the `minecraft:block_entity_type` registry id.
    pub const fn type_id(&self) -> i32 {
        self.type_id
    }

    /// Returns the optional unnamed NBT payload.
    pub fn nbt(&self) -> Option<&Nbt> {
        self.nbt.as_ref()
    }
}

fn encode_optional_nbt(out: &mut Writer, nbt: Option<&Nbt>) {
    match nbt {
        Some(nbt) => {
            nbt.encode(out);
        }
        None => {
            out.write_u8(axion_protocol::nbt::tag::END);
        }
    }
}

fn decode_optional_nbt(cursor: &mut Cursor<'_>) -> DecodeResult<Option<Nbt>> {
    let ty = cursor.read_u8()?;
    if ty == axion_protocol::nbt::tag::END {
        return Ok(None);
    }
    Ok(Some(read_nbt_payload(cursor, ty, 0)?))
}

fn read_nbt_payload(cursor: &mut Cursor<'_>, ty: u8, depth: usize) -> DecodeResult<Nbt> {
    if depth > 512 {
        return Err(DecodeError::TooLarge { limit: 512 });
    }
    match ty {
        axion_protocol::nbt::tag::BYTE => Ok(Nbt::Byte(cursor.read_i8()?)),
        axion_protocol::nbt::tag::SHORT => Ok(Nbt::Short(cursor.read_u16()? as i16)),
        axion_protocol::nbt::tag::INT => Ok(Nbt::Int(cursor.read_i32()?)),
        axion_protocol::nbt::tag::LONG => Ok(Nbt::Long(cursor.read_i64()?)),
        axion_protocol::nbt::tag::FLOAT => Ok(Nbt::Float(cursor.read_f32()?)),
        axion_protocol::nbt::tag::DOUBLE => Ok(Nbt::Double(cursor.read_f64()?)),
        axion_protocol::nbt::tag::BYTE_ARRAY => {
            let len = cursor.read_i32()?;
            if !(0..=1_048_576).contains(&len) {
                return Err(DecodeError::TooLarge { limit: 1_048_576 });
            }
            Ok(Nbt::ByteArray(cursor.read_bytes(len as usize)?.to_vec()))
        }
        axion_protocol::nbt::tag::STRING => {
            let len = cursor.read_u16()? as usize;
            let bytes = cursor.read_bytes(len)?;
            let value = std::str::from_utf8(bytes).map_err(|_| DecodeError::InvalidUtf8)?;
            Ok(Nbt::String(value.to_owned()))
        }
        axion_protocol::nbt::tag::LIST => {
            let item_type = cursor.read_u8()?;
            let len = cursor.read_i32()?;
            if !(0..=65_536).contains(&len) {
                return Err(DecodeError::TooLarge { limit: 65_536 });
            }
            let mut items = Vec::with_capacity(len as usize);
            for _ in 0..len {
                items.push(read_nbt_payload(cursor, item_type, depth + 1)?);
            }
            Ok(Nbt::List(items))
        }
        axion_protocol::nbt::tag::COMPOUND => {
            let mut fields = Vec::new();
            loop {
                let field_type = cursor.read_u8()?;
                if field_type == axion_protocol::nbt::tag::END {
                    break;
                }
                let name_len = cursor.read_u16()? as usize;
                let name_bytes = cursor.read_bytes(name_len)?;
                let name = std::str::from_utf8(name_bytes)
                    .map_err(|_| DecodeError::InvalidUtf8)?
                    .to_owned();
                let value = read_nbt_payload(cursor, field_type, depth + 1)?;
                fields.push((name, value));
            }
            Ok(Nbt::Compound(fields))
        }
        axion_protocol::nbt::tag::INT_ARRAY => {
            let len = cursor.read_i32()?;
            if !(0..=262_144).contains(&len) {
                return Err(DecodeError::TooLarge { limit: 262_144 });
            }
            let mut values = Vec::with_capacity(len as usize);
            for _ in 0..len {
                values.push(cursor.read_i32()?);
            }
            Ok(Nbt::IntArray(values))
        }
        axion_protocol::nbt::tag::LONG_ARRAY => {
            let len = cursor.read_i32()?;
            if !(0..=131_072).contains(&len) {
                return Err(DecodeError::TooLarge { limit: 131_072 });
            }
            let mut values = Vec::with_capacity(len as usize);
            for _ in 0..len {
                values.push(cursor.read_i64()?);
            }
            Ok(Nbt::LongArray(values))
        }
        _ => Err(DecodeError::InvalidTag(ty)),
    }
}

/// One generated or loaded chunk column.
#[derive(Debug, Clone, PartialEq)]
pub struct ChunkColumn {
    key: ChunkKey,
    sections: Vec<ChunkSection>,
    heightmaps: HeightmapSet,
    block_entities: Vec<BlockEntity>,
}

impl ChunkColumn {
    /// Creates an all-air column with uniform biome holder id `default_biome`.
    pub fn new(key: ChunkKey, default_biome: i32) -> Self {
        let info = key.info();
        Self {
            key,
            sections: (0..info.sections)
                .map(|_| ChunkSection::new(default_biome))
                .collect(),
            heightmaps: HeightmapSet::new(key.dimension),
            block_entities: Vec::new(),
        }
    }

    /// Returns the column identity.
    pub const fn key(&self) -> ChunkKey {
        self.key
    }

    /// Borrows the sections in bottom-to-top order.
    pub fn sections(&self) -> &[ChunkSection] {
        &self.sections
    }

    /// Mutably borrows the sections in bottom-to-top order.
    pub fn sections_mut(&mut self) -> &mut [ChunkSection] {
        &mut self.sections
    }

    /// Borrows this column's heightmaps.
    pub fn heightmaps(&self) -> &HeightmapSet {
        &self.heightmaps
    }

    /// Mutably borrows this column's heightmaps.
    pub fn heightmaps_mut(&mut self) -> &mut HeightmapSet {
        &mut self.heightmaps
    }

    /// Returns block entities attached to this column.
    pub fn block_entities(&self) -> &[BlockEntity] {
        &self.block_entities
    }

    /// Returns the block entity at the given chunk-local/absolute coordinate, if any.
    pub fn block_entity_at(&self, x: u8, y: i16, z: u8) -> Option<&BlockEntity> {
        self.block_entities
            .iter()
            .find(|entity| entity.x == x && entity.y == y && entity.z == z)
    }

    /// Inserts or replaces a block entity at its coordinates.
    ///
    /// Coordinates are validated against the column bounds. Replacing an entry at the
    /// same coordinates is O(n) in the number of block entities in the column.
    pub fn set_block_entity(&mut self, entity: BlockEntity) -> DecodeResult<()> {
        let info = self.key.info();
        if i32::from(entity.y) < info.min_y || i32::from(entity.y) > info.max_y() {
            return Err(DecodeError::InvalidValue("block entity y"));
        }
        if let Some(existing) = self.block_entities.iter_mut().find(|existing| {
            existing.x == entity.x && existing.y == entity.y && existing.z == entity.z
        }) {
            *existing = entity;
        } else {
            self.block_entities.push(entity);
        }
        Ok(())
    }

    /// Removes and returns the block entity at the given coordinate, if present.
    pub fn remove_block_entity(&mut self, x: u8, y: i16, z: u8) -> Option<BlockEntity> {
        let index = self
            .block_entities
            .iter()
            .position(|entity| entity.x == x && entity.y == y && entity.z == z)?;
        Some(self.block_entities.remove(index))
    }

    /// Returns the section index containing absolute y, if y is in range.
    pub fn section_index(&self, y: i32) -> Option<usize> {
        let info = self.key.info();
        let offset = y.checked_sub(info.min_y)?;
        if offset < 0 || offset >= info.height {
            return None;
        }
        Some((offset / 16) as usize)
    }

    /// Reads a block state using column-local x/z (0..16) and absolute y.
    pub fn block_at(&self, x: i32, y: i32, z: i32) -> DecodeResult<BlockState> {
        if !(0..16).contains(&x) || !(0..16).contains(&z) {
            return Err(DecodeError::InvalidValue("column coordinate"));
        }
        let info = self.key.info();
        let offset = y
            .checked_sub(info.min_y)
            .filter(|offset| (0..info.height).contains(offset))
            .ok_or(DecodeError::InvalidValue("block y"))?;
        let section = self
            .sections
            .get((offset / 16) as usize)
            .ok_or(DecodeError::InvalidValue("section index"))?;
        section.block(x as u8, (offset % 16) as u8, z as u8)
    }

    /// Writes a block state using column-local x/z (0..16) and absolute y.
    pub fn set_block(&mut self, x: i32, y: i32, z: i32, state: BlockState) -> DecodeResult<()> {
        if !(0..16).contains(&x) || !(0..16).contains(&z) {
            return Err(DecodeError::InvalidValue("column coordinate"));
        }
        let info = self.key.info();
        let offset = y
            .checked_sub(info.min_y)
            .filter(|offset| (0..info.height).contains(offset))
            .ok_or(DecodeError::InvalidValue("block y"))?;
        let section = self
            .sections
            .get_mut((offset / 16) as usize)
            .ok_or(DecodeError::InvalidValue("section index"))?;
        section.set_block(x as u8, (offset % 16) as u8, z as u8, state)
    }

    /// Reads a biome holder id using 4x4 cell x/z and absolute y.
    pub fn biome_at(&self, x: i32, y: i32, z: i32) -> DecodeResult<i32> {
        if !(0..4).contains(&x) || !(0..4).contains(&z) {
            return Err(DecodeError::InvalidValue("biome cell coordinate"));
        }
        let info = self.key.info();
        let offset = y
            .checked_sub(info.min_y)
            .filter(|offset| (0..info.height).contains(offset))
            .ok_or(DecodeError::InvalidValue("biome y"))?;
        let section = self
            .sections
            .get((offset / 16) as usize)
            .ok_or(DecodeError::InvalidValue("section index"))?;
        section.biome(x as u8, ((offset % 16) / 4) as u8, z as u8)
    }

    /// Writes a biome holder id using 4x4 cell x/z and absolute y.
    pub fn set_biome(&mut self, x: i32, y: i32, z: i32, biome: i32) -> DecodeResult<()> {
        if !(0..4).contains(&x) || !(0..4).contains(&z) {
            return Err(DecodeError::InvalidValue("biome cell coordinate"));
        }
        let info = self.key.info();
        let offset = y
            .checked_sub(info.min_y)
            .filter(|offset| (0..info.height).contains(offset))
            .ok_or(DecodeError::InvalidValue("biome y"))?;
        let section = self
            .sections
            .get_mut((offset / 16) as usize)
            .ok_or(DecodeError::InvalidValue("section index"))?;
        section.set_biome(x as u8, ((offset % 16) / 4) as u8, z as u8, biome)
    }

    /// Serialises only the section byte array of `map_chunk`.
    pub fn encode_chunk_data(&self) -> DecodeResult<Vec<u8>> {
        let mut out = Writer::with_capacity(self.sections.len() * 1024);
        for section in &self.sections {
            section.encode(&mut out)?;
        }
        Ok(out.into_inner())
    }

    /// Parses a `map_chunk` section byte array for `key`.
    pub fn decode_chunk_data(key: ChunkKey, data: &[u8]) -> DecodeResult<Self> {
        let mut column = Self::new(key, 0);
        let mut cursor = Cursor::new(data);
        for section in &mut column.sections {
            *section = ChunkSection::decode(&mut cursor)?;
        }
        if !cursor.is_empty() {
            return Err(DecodeError::InvalidValue("trailing chunk data"));
        }
        Ok(column)
    }

    /// Serialises the biome container of every section for `chunk_biomes` (0x0d).
    pub fn encode_biome_data(&self) -> DecodeResult<Vec<u8>> {
        let mut out = Writer::with_capacity(self.sections.len() * 16);
        for section in &self.sections {
            encode_container(&mut out, &section.biomes, ContainerKind::Biome)?;
        }
        Ok(out.into_inner())
    }

    /// Encodes block entities in 26.3 `map_chunk` order.
    ///
    /// Unsupported block entity types are skipped with a warning and reported as
    /// skipped entries in the returned count tuple `(encoded, skipped)`, so a bad
    /// entry cannot corrupt the packet.
    pub fn encode_block_entities(&self, out: &mut Writer) -> (usize, usize) {
        let mut encoded = 0usize;
        let mut skipped = 0usize;
        // Write count after we know how many are encodable? No, varint-counted array;
        // we must know count first. Build into temp buffer.
        let mut body = Writer::new();
        for entity in &self.block_entities {
            if !is_supported_block_entity_type(entity.type_id) {
                eprintln!(
                    "warning: skipping unsupported block entity type {} at chunk ({}, {}) local ({}, {}, {})",
                    entity.type_id, self.key.x, self.key.z, entity.x, entity.y, entity.z
                );
                skipped += 1;
                continue;
            }
            let packed_xz = ((entity.x & 0x0f) << 4) | (entity.z & 0x0f);
            body.write_u8(packed_xz);
            body.write_u16(entity.y as u16);
            body.write_varint(entity.type_id);
            encode_optional_nbt(&mut body, entity.nbt.as_ref());
            encoded += 1;
        }
        out.write_varint(encoded as i32);
        out.write_bytes(body.as_slice());
        (encoded, skipped)
    }

    /// Decodes block entities from a 26.3 `map_chunk` varint-counted array.
    pub fn decode_block_entities(cursor: &mut Cursor<'_>) -> DecodeResult<Vec<BlockEntity>> {
        let count = cursor.read_varint()?;
        if count < 0 {
            return Err(DecodeError::InvalidValue("block entity count"));
        }
        let mut entities = Vec::with_capacity(count.min(4096) as usize);
        for _ in 0..count {
            let packed_xz = cursor.read_u8()?;
            let x = (packed_xz >> 4) & 0x0f;
            let z = packed_xz & 0x0f;
            let y = cursor.read_u16()? as i16;
            let type_id = cursor.read_varint()?;
            let nbt = decode_optional_nbt(cursor)?;
            if type_id < 0 {
                return Err(DecodeError::InvalidValue("block entity type"));
            }
            entities.push(BlockEntity {
                x,
                y,
                z,
                type_id,
                nbt,
            });
        }
        Ok(entities)
    }

    /// Builds the complete `map_chunk` (0x2e) body, including heightmaps and block entities.
    ///
    /// Light arrays are empty here; vanilla carries per-section light data in
    /// the separate `update_light` (0x31) packet sent immediately after this one.
    pub fn encode_map_chunk_body(&self) -> DecodeResult<Vec<u8>> {
        let mut out = Writer::new();
        out.write_i32(self.key.x).write_i32(self.key.z);
        self.heightmaps.encode(&mut out)?;
        out.write_byte_array(&self.encode_chunk_data()?);
        self.encode_block_entities(&mut out);
        // Vanilla BitSet masks are VarInt byte arrays; an empty Java BitSet
        // serialises as a zero-length byte array (a single `00` byte).
        for _ in 0..4 {
            out.write_byte_array(&[]); // empty light mask
        }
        out.write_varint(0).write_varint(0); // no light arrays
        Ok(out.into_inner())
    }

    /// Decodes a complete `map_chunk` (0x2e) body for `key`.
    ///
    /// This validates sections, heightmaps, block entity bounds, and trailing data.
    /// Light data is consumed but not stored yet.
    pub fn decode_map_chunk_body(key: ChunkKey, data: &[u8]) -> DecodeResult<Self> {
        let mut cursor = Cursor::new(data);
        let x = cursor.read_i32()?;
        let z = cursor.read_i32()?;
        if x != key.x || z != key.z {
            return Err(DecodeError::InvalidValue("chunk coordinates"));
        }
        let heightmaps = HeightmapSet::decode(&mut cursor, key.dimension)?;
        let chunk_data = cursor.read_byte_array()?;
        let mut column = Self::decode_chunk_data(key, &chunk_data)?;
        column.heightmaps = heightmaps;
        let block_entities = Self::decode_block_entities(&mut cursor)?;
        let info = key.info();
        for entity in &block_entities {
            if i32::from(entity.y) < info.min_y || i32::from(entity.y) > info.max_y() {
                return Err(DecodeError::InvalidValue("block entity y"));
            }
        }
        column.block_entities = block_entities;

        // Light masks and arrays - consume to validate framing. Vanilla
        // encodes BitSets as byte arrays, matching ByteBufCodecs.BIT_SET.
        for _ in 0..4 {
            cursor.read_byte_array()?;
        }
        for _ in 0..2 {
            let arrays = cursor.read_varint()?;
            if arrays < 0 {
                return Err(DecodeError::InvalidValue("light array count"));
            }
            for _ in 0..arrays {
                let len = cursor.read_varint()?;
                if len < 0 {
                    return Err(DecodeError::InvalidValue("light array length"));
                }
                cursor.read_bytes(len as usize)?;
            }
        }
        if !cursor.is_empty() {
            return Err(DecodeError::InvalidValue("trailing map_chunk data"));
        }
        Ok(column)
    }

    /// Builds a `chunk_biomes` (0x0d) body for biome-only deltas.
    ///
    /// The `packedChunkPos` container in 26.3 writes z before x.
    pub fn encode_chunk_biomes(columns: &[&ChunkColumn]) -> DecodeResult<Vec<u8>> {
        if columns.len() > i32::MAX as usize {
            return Err(DecodeError::TooLarge {
                limit: i32::MAX as usize,
            });
        }
        let mut out = Writer::new();
        out.write_varint(columns.len() as i32);
        for column in columns {
            out.write_i32(column.key.z).write_i32(column.key.x);
            out.write_byte_array(&column.encode_biome_data()?);
        }
        Ok(out.into_inner())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axion_protocol::nbt::Nbt;
    use axion_protocol::packets::empty_chunk_data;
    use axion_protocol::registries::{registry, registry_index};

    fn registry_int(key: &str, field: &str) -> i32 {
        let entries = &registry("minecraft:dimension_type").unwrap().entries;
        let entry = entries
            .iter()
            .find(|entry| entry.key == key)
            .unwrap_or_else(|| panic!("missing dimension {key}"));
        let Nbt::Compound(root) = Nbt::decode(entry.nbt).unwrap() else {
            panic!("dimension {key} is not a compound");
        };
        let Nbt::Int(number) = root
            .iter()
            .find(|(name, _)| name == field)
            .map(|(_, value)| value)
            .unwrap()
        else {
            panic!("dimension {key} has no {field}");
        };
        *number
    }

    #[test]
    fn dimensions_match_vendored_registry() {
        let overworld = Dimension::Overworld.info();
        assert_eq!(
            (overworld.min_y, overworld.height, overworld.sections),
            (-64, 384, 24)
        );
        assert_eq!(overworld.max_y(), 319);
        for dimension in [Dimension::Nether, Dimension::End] {
            let info = dimension.info();
            assert_eq!((info.min_y, info.height, info.sections), (0, 256, 16));
        }
        assert_eq!(Dimension::OverworldCaves.info(), overworld);

        for (dimension, key) in [
            (Dimension::Overworld, "minecraft:overworld"),
            (Dimension::Nether, "minecraft:the_nether"),
            (Dimension::End, "minecraft:the_end"),
        ] {
            let info = dimension.info();
            assert_eq!(registry_int(key, "min_y"), info.min_y);
            assert_eq!(registry_int(key, "height"), info.height);
            assert_eq!(
                registry_index("minecraft:dimension_type", key),
                Some(dimension.registry_index())
            );
            assert_eq!(Dimension::by_key(key), Some(dimension));
        }
    }

    #[test]
    fn block_states_resolve_by_key_and_id() {
        assert_eq!(BlockState::by_key("minecraft:air"), Some(BlockState::AIR));
        assert_eq!(BlockState::by_key("stone"), Some(BlockState::STONE));
        assert_eq!(BlockState::by_key("minecraft:dirt"), Some(BlockState::DIRT));
        assert_eq!(
            BlockState::by_key("grass_block"),
            Some(BlockState::GRASS_BLOCK)
        );
        assert_eq!(
            BlockState::by_key("minecraft:water"),
            Some(BlockState::WATER)
        );
        assert_eq!(
            BlockState::by_key("minecraft:grass_block[snowy=true]"),
            Some(BlockState::from_id(8).unwrap())
        );
        // Ids straight from the 26.3 data generator's blocks report.
        for (key, id) in [
            ("minecraft:water", 89),
            ("minecraft:bedrock", 88),
            ("minecraft:sand", 121),
            ("minecraft:calcite", 30517),
            ("minecraft:deepslate", 33774),
            ("minecraft:cave_air", 18650),
            ("minecraft:void_air", 18649),
        ] {
            assert_eq!(BlockState::by_key(key), Some(BlockState(id)));
            assert_eq!(BlockState::from_id(id), Some(BlockState(id)));
            assert_eq!(BlockState(id).key(), Some(key));
        }
        assert_eq!(
            BlockState::by_key("minecraft:grass_block[snowy=true]"),
            Some(BlockState(8))
        );
        assert_eq!(BlockState::AIR.key(), Some("minecraft:air"));
        assert!(BlockState::AIR.is_air());
        assert!(BlockState::WATER.is_fluid());
        assert!(!BlockState::STONE.is_fluid());
    }

    #[test]
    fn unknown_block_states_are_rejected() {
        assert_eq!(BlockState::from_id(-1), None);
        assert_eq!(BlockState::from_id(i32::MAX), None);
        assert_eq!(BlockState::from_id(MAX_BLOCK_STATE_ID + 1), None);
        assert_eq!(BlockState::try_from(40_000), Err(UnknownBlockState(40_000)));
        assert_eq!(DIRECT_PALETTE_BITS, 16);
        assert_eq!(BlockState::by_key("minecraft:not_a_block"), None);
    }

    #[test]
    fn palette_bit_widths_are_bounded() {
        assert_eq!(bits_for_entries(1), 1);
        assert_eq!(bits_for_entries(2), 1);
        assert_eq!(bits_for_entries(3), 2);
        assert_eq!(bits_for_entries(5), 3);
        assert_eq!(bits_for_entries(17), 5);
        assert_eq!(bits_for_entries(MAX_INLINE_PALETTE), 8);
        assert_eq!(entries_per_long(1), 64);
        assert_eq!(entries_per_long(9), 7);
        assert_eq!(long_count(4096, 1), 64);
        // 9-bit values cannot cross longs: 7 per long, not 36*64/9 flushes.
        assert_eq!(long_count(HEIGHTMAP_COLUMNS, 9), 37);
        assert_eq!(long_count(BLOCKS_PER_SECTION, DIRECT_PALETTE_BITS), 1024);
    }

    #[test]
    fn packed_values_pad_each_long_without_crossing() {
        let values: Vec<u32> = (0..9).collect();
        let data = pack_values(&values, 9);
        assert_eq!(data.len(), 2);
        for (index, &value) in values.iter().take(7).enumerate() {
            assert_eq!((data[0] as u64 >> (index * 9)) & 0x1ff, u64::from(value));
        }
        assert_eq!(data[0] as u64 >> 63, 0, "padding bits must stay clear");
        assert_eq!(data[1] as u64 & 0x1ff, 7);
        assert_eq!((data[1] as u64 >> 9) & 0x1ff, 8);
        assert_eq!(unpack_values(&data, 9, values.len()).unwrap(), values);

        let full = pack_values(&vec![0; HEIGHTMAP_COLUMNS], 9);
        assert_eq!(full.len(), 37);
    }

    #[test]
    fn indirect_container_omits_the_data_array_length() {
        let values = [0, 1, 0, 1];
        let mut writer = Writer::new();
        encode_container(&mut writer, &values, ContainerKind::Block).unwrap();
        let encoded = writer.into_inner();
        assert_eq!(encoded.len(), 1 + 1 + values.len() / 2 + 8);
        assert_eq!(encoded[0], 4); // bits per entry (linear block palettes are stored at 4 bits)
        assert_eq!(encoded[1], 2); // palette length
        assert_eq!(&encoded[2..4], &[0, 1]);
        assert_eq!(
            decode_container(
                &mut Cursor::new(&encoded),
                values.len(),
                ContainerKind::Block
            )
            .unwrap(),
            values.to_vec()
        );
    }

    #[test]
    fn direct_id_container_decodes_and_rejects_unknown_ids() {
        let values = [0, 1, 10, 9, 86, 102, 118, 562, 5309, 28337, 0, 1];
        let raw: Vec<u32> = values.iter().map(|&id| id as u32).collect();
        let data = pack_values(&raw, DIRECT_PALETTE_BITS);
        assert_eq!(
            unpack_values(&data, DIRECT_PALETTE_BITS, values.len()).unwrap(),
            raw
        );

        let mut writer = Writer::new();
        writer.write_varint(i32::from(DIRECT_PALETTE_BITS));
        for &long in &data {
            writer.write_i64(long);
        }
        let encoded = writer.into_inner();
        assert_eq!(encoded.len(), 1 + data.len() * 8);
        let decoded = decode_container(
            &mut Cursor::new(&encoded),
            values.len(),
            ContainerKind::Block,
        )
        .unwrap();
        assert_eq!(decoded, values.to_vec());

        let bad = [0, 40_000]; // above the 26.3 registry (35723 states)
        let bad_data = pack_values(&[bad[0] as u32, bad[1] as u32], DIRECT_PALETTE_BITS);
        let mut bad_writer = Writer::new();
        bad_writer.write_varint(i32::from(DIRECT_PALETTE_BITS));
        for &long in &bad_data {
            bad_writer.write_i64(long);
        }
        assert!(decode_container(
            &mut Cursor::new(bad_writer.as_slice()),
            bad.len(),
            ContainerKind::Block
        )
        .is_err());
    }

    #[test]
    fn single_value_sections_match_empty_chunk_data() {
        let key = ChunkKey::new(Dimension::Overworld, 7, -3);
        let column = ChunkColumn::new(key, 0);
        let data = column.encode_chunk_data().unwrap();
        assert_eq!(data, empty_chunk_data(24, 0));
        let decoded = ChunkColumn::decode_chunk_data(key, &data).unwrap();
        assert_eq!(decoded, column);

        // The body carries two typed heightmap entries before the same section bytes.
        let body = decoded.encode_map_chunk_body().unwrap();
        let mut cursor = Cursor::new(&body);
        assert_eq!(cursor.read_i32().unwrap(), 7);
        assert_eq!(cursor.read_i32().unwrap(), -3);
        let heightmaps = HeightmapSet::decode(&mut cursor, Dimension::Overworld).unwrap();
        assert_eq!(heightmaps, *decoded.heightmaps());
        assert_eq!(cursor.read_byte_array().unwrap(), data);
        assert_eq!(cursor.read_varint().unwrap(), 0); // block entities
        for _ in 0..4 {
            assert!(cursor.read_byte_array().unwrap().is_empty());
        }
        assert_eq!(cursor.read_varint().unwrap(), 0); // sky light arrays
        assert_eq!(cursor.read_varint().unwrap(), 0); // block light arrays
        assert!(cursor.is_empty());
    }

    #[test]
    fn section_roundtrip_with_inline_and_direct_palettes() {
        let key = ChunkKey::new(Dimension::End, 1, 2);
        let mut column = ChunkColumn::new(key, biome_id("minecraft:plains").unwrap());
        let stone = BlockState::STONE.id();
        let dirt = BlockState::DIRT.id();
        let grass = BlockState::GRASS_BLOCK.id();
        let water = BlockState::WATER.id();
        let rare = BlockState::by_key("minecraft:calcite").unwrap().id();
        for i in 0..BLOCKS_PER_SECTION {
            let x = (i % 16) as i32;
            let z = ((i / 16) % 16) as i32;
            let y = key.info().min_y + (i / 256) as i32;
            let state = match i % 5 {
                0 => stone,
                1 => dirt,
                2 => grass,
                3 => water,
                _ => rare,
            };
            column.set_block(x, y, z, BlockState(state)).unwrap();
        }
        for i in 0..BIOMES_PER_SECTION {
            let x = (i % 4) as i32;
            let z = ((i / 4) % 4) as i32;
            let y = key.info().min_y + ((i / 16) * 4) as i32;
            let biome = if i % 3 == 0 {
                biome_id("minecraft:badlands").unwrap()
            } else {
                biome_id("minecraft:plains").unwrap()
            };
            column.set_biome(x, y, z, biome).unwrap();
        }

        let data = column.encode_chunk_data().unwrap();
        let decoded = ChunkColumn::decode_chunk_data(key, &data).unwrap();
        assert_eq!(decoded, column);
        assert_eq!(decoded.encode_chunk_data().unwrap(), data);
        assert_eq!(decoded.section_index(key.info().min_y), Some(0));
        assert_eq!(decoded.section_index(key.info().max_y() + 1), None);
    }

    #[test]
    fn uniform_biomes_compress_to_a_single_value() {
        let key = ChunkKey::new(Dimension::Nether, 0, 0);
        let plains = biome_id("minecraft:plains").unwrap();
        let badlands = biome_id("minecraft:badlands").unwrap();
        assert_eq!((plains, badlands), (41, 0));
        let mut column = ChunkColumn::new(key, plains);
        let data = column.encode_biome_data().unwrap();
        assert_eq!(data.len(), key.info().sections * 2);
        for section in column.sections() {
            assert!(section.biomes().iter().all(|&biome| biome == plains));
        }
        column
            .set_biome(3, key.info().min_y + 4, 2, badlands)
            .unwrap();
        let mixed = column.encode_biome_data().unwrap();
        assert!(mixed.len() > data.len());
        let mut cursor = Cursor::new(&mixed);
        for section in column.sections() {
            let biomes =
                decode_container(&mut cursor, BIOMES_PER_SECTION, ContainerKind::Biome).unwrap();
            assert_eq!(biomes, section.biomes());
        }
        assert!(cursor.is_empty());
    }

    #[test]
    fn chunk_biomes_body_uses_z_then_x() {
        let key = ChunkKey::new(Dimension::Overworld, -2, 9);
        let column = ChunkColumn::new(key, biome_id("minecraft:badlands").unwrap());
        let body = ChunkColumn::encode_chunk_biomes(&[&column]).unwrap();
        let mut cursor = Cursor::new(&body);
        assert_eq!(cursor.read_varint().unwrap(), 1);
        assert_eq!(cursor.read_i32().unwrap(), 9);
        assert_eq!(cursor.read_i32().unwrap(), -2);
        let biomes = cursor.read_byte_array().unwrap();
        assert_eq!(biomes, column.encode_biome_data().unwrap());
        assert!(cursor.is_empty());
    }

    #[test]
    fn heightmaps_roundtrip_with_fixture() {
        let key = ChunkKey::new(Dimension::Overworld, 0, 0);
        let mut column = ChunkColumn::new(key, 0);
        column.set_block(0, 63, 0, BlockState::STONE).unwrap();
        column.set_block(0, 62, 0, BlockState::WATER).unwrap();
        let mut heightmaps = HeightmapSet::new(key.dimension);
        heightmaps.recompute(&column).unwrap();
        *column.heightmaps_mut() = heightmaps;
        assert_eq!(column.heightmaps().world_surface()[0], 63);
        assert_eq!(column.heightmaps().motion_blocking()[0], 63);

        column.heightmaps_mut().set(1, 2, 63, 62).unwrap();
        let mut writer = Writer::new();
        column.heightmaps().encode(&mut writer).unwrap();
        let encoded = writer.into_inner();
        let bits = bits_needed(385);
        assert_eq!(bits, 9);
        // One entry-count byte, then two entries of mapper varint, long-array
        // length varint and 37 big-endian i64 values (7 entries per long).
        // No column-count field.
        assert_eq!(encoded.len(), 1 + 2 * (1 + 1 + 37 * 8));

        let mut cursor = Cursor::new(&encoded);
        let decoded = HeightmapSet::decode(&mut cursor, Dimension::Overworld).unwrap();
        assert!(cursor.is_empty());
        assert_eq!(decoded, *column.heightmaps());
        assert_eq!(decoded.motion_blocking()[2 * 16 + 1], 62);
        let body = column.encode_map_chunk_body().unwrap();
        assert!(body.starts_with(&[0, 0, 0, 0, 0, 0, 0, 0, 2, 1, 37]));
    }

    #[test]
    fn heightmap_ignores_fluids_for_motion_blocking() {
        let key = ChunkKey::new(Dimension::Overworld, 0, 0);
        let mut column = ChunkColumn::new(key, 0);
        column.set_block(5, 70, 6, BlockState::WATER).unwrap();
        column.set_block(5, 60, 6, BlockState::STONE).unwrap();
        let mut heightmaps = HeightmapSet::new(key.dimension);
        heightmaps.recompute(&column).unwrap();
        *column.heightmaps_mut() = heightmaps;
        let index = 6 * 16 + 5;
        assert_eq!(column.heightmaps().world_surface()[index], 70);
        assert_eq!(column.heightmaps().motion_blocking()[index], 60);
    }

    #[test]
    fn container_widths_follow_vanilla_strategies() {
        // A two-state block section (e.g. stone and air) must use the 4-bit
        // linear palette: 4096 entries at 16 per long = 256 longs.
        let mut blocks = vec![BlockState::STONE.id(); BLOCKS_PER_SECTION];
        blocks[0] = BlockState::AIR.id();
        let mut writer = Writer::new();
        encode_container(&mut writer, &blocks, ContainerKind::Block).unwrap();
        let encoded = writer.into_inner();
        assert_eq!(encoded[0], 4);
        assert_eq!(encoded.len(), 1 + 1 + 2 + 256 * 8);
        let decoded = decode_container(
            &mut Cursor::new(&encoded),
            BLOCKS_PER_SECTION,
            ContainerKind::Block,
        )
        .unwrap();
        assert_eq!(decoded, blocks);

        // Five biomes need 3 bits: still a linear biome palette.
        let ids: Vec<i32> = ["plains", "forest", "desert", "ocean", "beach", "taiga"]
            .iter()
            .map(|key| biome_id(key).unwrap())
            .collect();
        let five: Vec<i32> = (0..BIOMES_PER_SECTION).map(|i| ids[i % 5]).collect();
        let mut writer = Writer::new();
        encode_container(&mut writer, &five, ContainerKind::Biome).unwrap();
        assert_eq!(writer.as_slice()[0], 3);

        // Nine biomes would need 4 bits, which vanilla treats as global ids.
        let more: Vec<i32> = [
            "plains", "forest", "desert", "ocean", "beach", "taiga", "savanna", "meadow", "swamp",
        ]
        .iter()
        .map(|key| biome_id(key).unwrap())
        .collect();
        let nine: Vec<i32> = (0..BIOMES_PER_SECTION).map(|i| more[i % 9]).collect();
        let mut writer = Writer::new();
        encode_container(&mut writer, &nine, ContainerKind::Biome).unwrap();
        let encoded = writer.into_inner();
        let direct_bits = ContainerKind::Biome.direct_bits();
        assert_eq!(encoded[0], direct_bits);
        assert_eq!(
            encoded.len(),
            1 + long_count(BIOMES_PER_SECTION, direct_bits) * 8
        );
        let decoded = decode_container(
            &mut Cursor::new(&encoded),
            BIOMES_PER_SECTION,
            ContainerKind::Biome,
        )
        .unwrap();
        assert_eq!(decoded, nine);
    }

    #[test]
    fn malformed_containers_are_rejected() {
        let mut single = Writer::new();
        encode_container(&mut single, &[1, 1], ContainerKind::Block).unwrap();
        let mut cursor = Cursor::new(single.as_slice());
        assert!(decode_container(&mut cursor, 2, ContainerKind::Block).is_ok());
        assert!(cursor.is_empty());

        let bad_index = [
            2, 2, 1, 2, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff,
        ];
        let cases: [&[u8]; 9] = [
            &[16],                                                      // bits above direct limit
            &[15, 1, 1],                     // direct data array is truncated
            &[1, 0],                         // empty palette
            &[1, 129, 2],                    // oversized palette (257)
            &[1, 2, 1, 2, 0],                // truncated data array
            &bad_index,                      // palette index outside palette
            &[1, 1, 0xc0, 0xb8, 0x02, 0, 0], // id 40000 (unknown) in palette
            &[1, 1, 1, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff], // bad index
            &[1, 1, 1, 0],                   // truncated data array
        ];
        for case in cases {
            assert!(
                decode_container(&mut Cursor::new(case), 64, ContainerKind::Block).is_err(),
                "accepted malformed container {case:?}"
            );
        }

        let mut bad_biome = Writer::new();
        bad_biome.write_varint(0).write_varint(10_000);
        assert!(decode_container(
            &mut Cursor::new(bad_biome.as_slice()),
            64,
            ContainerKind::Biome
        )
        .is_err());
    }

    #[test]
    fn malformed_sections_and_chunks_are_rejected() {
        let key = ChunkKey::new(Dimension::End, 0, 0);
        let mut writer = Writer::new();
        writer.write_u16(1).write_u16(2); // fluid count above non-air count
        assert!(ChunkSection::decode(&mut Cursor::new(writer.as_slice())).is_err());

        let mut empty = Writer::new();
        let section = ChunkSection::new(0);
        section.encode(&mut empty).unwrap();
        let mut truncated = empty.as_slice().to_vec();
        truncated.pop();
        assert!(ChunkSection::decode(&mut Cursor::new(&truncated)).is_err());

        let mut extra = empty.into_inner();
        extra.push(0);
        assert!(ChunkColumn::decode_chunk_data(key, &extra).is_err());
        assert!(ChunkColumn::decode_chunk_data(key, &[]).is_err());

        let mut column = ChunkColumn::new(key, 0);
        assert!(column.set_block(16, 0, 0, BlockState::STONE).is_err());
        assert!(column.set_block(0, 257, 0, BlockState::STONE).is_err());
        assert!(column.block_at(0, 255, 0).is_ok());
        assert!(column.block_at(0, 256, 0).is_err());
        assert!(column.set_biome(4, 0, 0, 0).is_err());
    }

    #[test]
    fn block_entity_packed_coordinates_and_nbt_roundtrip() {
        let key = ChunkKey::new(Dimension::Overworld, 3, -2);
        let mut column = ChunkColumn::new(key, 0);
        let chest_type = block_entity_type_id("minecraft:chest").expect("chest type id");
        let nbt = Nbt::Compound(vec![
            ("Items".to_string(), Nbt::List(vec![])),
            ("id".to_string(), Nbt::String("minecraft:chest".to_string())),
        ]);
        let entity = BlockEntity::new(5, 64, 12, chest_type, Some(nbt.clone())).unwrap();
        column.set_block_entity(entity).unwrap();

        let mut out = Writer::new();
        let (encoded, skipped) = column.encode_block_entities(&mut out);
        assert_eq!(encoded, 1);
        assert_eq!(skipped, 0);
        let bytes = out.into_inner();
        let mut cursor = Cursor::new(&bytes);
        assert_eq!(cursor.read_varint().unwrap(), 1);
        let packed_xz = cursor.read_u8().unwrap();
        assert_eq!(packed_xz >> 4, 5);
        assert_eq!(packed_xz & 0x0f, 12);
        assert_eq!(cursor.read_u16().unwrap() as i16, 64);
        assert_eq!(cursor.read_varint().unwrap(), chest_type);
        let decoded_nbt = decode_optional_nbt(&mut cursor).unwrap();
        assert_eq!(decoded_nbt.as_ref(), Some(&nbt));
        assert!(cursor.is_empty());

        let mut cursor = Cursor::new(&bytes);
        let decoded = ChunkColumn::decode_block_entities(&mut cursor).unwrap();
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0], column.block_entities()[0]);
    }

    #[test]
    fn block_entity_empty_list_roundtrip() {
        let key = ChunkKey::new(Dimension::Overworld, 0, 0);
        let column = ChunkColumn::new(key, 0);
        let mut out = Writer::new();
        let (encoded, skipped) = column.encode_block_entities(&mut out);
        assert_eq!((encoded, skipped), (0, 0));
        assert_eq!(out.as_slice(), &[0]);
        let decoded = ChunkColumn::decode_block_entities(&mut Cursor::new(out.as_slice())).unwrap();
        assert!(decoded.is_empty());
    }

    #[test]
    fn block_entity_unsupported_type_is_skipped_without_corrupting_packet() {
        let key = ChunkKey::new(Dimension::Overworld, 1, 2);
        let mut column = ChunkColumn::new(key, 0);
        let chest_type = block_entity_type_id("minecraft:chest").unwrap();
        column
            .set_block_entity(BlockEntity::new(1, 70, 2, chest_type, None).unwrap())
            .unwrap();
        // 99999 is not in curated supported table; should be skipped on encode.
        column
            .set_block_entity(BlockEntity::new(3, 71, 4, 99_999, None).unwrap())
            .unwrap();
        let mut out = Writer::new();
        let (encoded, skipped) = column.encode_block_entities(&mut out);
        assert_eq!(encoded, 1);
        assert_eq!(skipped, 1);
        let decoded = ChunkColumn::decode_block_entities(&mut Cursor::new(out.as_slice())).unwrap();
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0].type_id(), chest_type);
    }

    #[test]
    fn block_entity_bounds_and_malformed_data_are_rejected() {
        let key = ChunkKey::new(Dimension::Overworld, 0, 0);
        let mut column = ChunkColumn::new(key, 0);
        let chest_type = block_entity_type_id("minecraft:chest").unwrap();
        assert!(BlockEntity::new(16, 0, 0, chest_type, None).is_err());
        assert!(BlockEntity::new(0, 0, 16, chest_type, None).is_err());
        assert!(BlockEntity::new(0, 0, 0, -1, None).is_err());
        assert!(column
            .set_block_entity(BlockEntity::new(0, 320, 0, chest_type, None).unwrap())
            .is_err());
        assert!(column
            .set_block_entity(BlockEntity::new(0, -65, 0, chest_type, None).unwrap())
            .is_err());

        // malformed: count says 1 but payload truncated
        let malformed = [1u8];
        assert!(ChunkColumn::decode_block_entities(&mut Cursor::new(&malformed)).is_err());
        // malformed: negative count
        let mut neg = Writer::new();
        neg.write_varint(-1);
        assert!(ChunkColumn::decode_block_entities(&mut Cursor::new(neg.as_slice())).is_err());
        // malformed: bad nbt tag
        let mut bad_nbt = Writer::new();
        bad_nbt.write_varint(1);
        bad_nbt.write_u8(0x11); // x=1,z=1
        bad_nbt.write_u16(64);
        bad_nbt.write_varint(chest_type);
        bad_nbt.write_u8(255); // invalid tag
        assert!(ChunkColumn::decode_block_entities(&mut Cursor::new(bad_nbt.as_slice())).is_err());
    }

    #[test]
    fn map_chunk_body_roundtrips_block_entities_and_preserves_light_masks() {
        let key = ChunkKey::new(Dimension::Overworld, 7, -3);
        let mut column = ChunkColumn::new(key, biome_id("minecraft:plains").unwrap());
        column.set_block(1, 64, 2, BlockState::STONE).unwrap();
        let chest_type = block_entity_type_id("minecraft:chest").unwrap();
        let nbt = Nbt::Compound(vec![(
            "CustomName".to_string(),
            Nbt::String("test".to_string()),
        )]);
        column
            .set_block_entity(BlockEntity::new(1, 64, 2, chest_type, Some(nbt)).unwrap())
            .unwrap();

        let body = column.encode_map_chunk_body().unwrap();
        let decoded = ChunkColumn::decode_map_chunk_body(key, &body).unwrap();
        assert_eq!(decoded.block_entities().len(), 1);
        assert_eq!(decoded.block_entities()[0].x(), 1);
        assert_eq!(decoded.block_entities()[0].y(), 64);
        assert_eq!(decoded.block_entities()[0].z(), 2);
        assert_eq!(decoded.block_entities()[0].type_id(), chest_type);
        assert_eq!(decoded.block_at(1, 64, 2).unwrap(), BlockState::STONE);

        // Verify the tail uses vanilla empty BitSet byte arrays.
        let mut cursor = Cursor::new(&body);
        cursor.read_i32().unwrap();
        cursor.read_i32().unwrap();
        // heightmaps
        let hm_count = cursor.read_varint().unwrap();
        for _ in 0..hm_count {
            cursor.read_varint().unwrap(); // type
            let longs = cursor.read_varint().unwrap();
            for _ in 0..longs {
                cursor.read_i64().unwrap();
            }
        }
        let _chunk_data = cursor.read_byte_array().unwrap();
        let be_count = cursor.read_varint().unwrap();
        assert_eq!(be_count, 1);
        // skip block entity payload
        cursor.read_u8().unwrap();
        cursor.read_u16().unwrap();
        cursor.read_varint().unwrap();
        let _ = decode_optional_nbt(&mut cursor).unwrap();
        // Four empty vanilla BitSet masks: zero-length byte arrays.
        for _ in 0..4 {
            assert!(cursor.read_byte_array().unwrap().is_empty());
        }
        // no light arrays
        assert_eq!(cursor.read_varint().unwrap(), 0);
        assert_eq!(cursor.read_varint().unwrap(), 0);
        assert!(cursor.is_empty());
    }
}
