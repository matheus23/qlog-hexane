pub mod codec;
pub mod framing;
pub mod store;
pub mod writer;

pub use codec::{
    CHUNK_FORMAT_VERSION, ChunkCodec, ChunkEncoder, EncodedChunk, JSON_SEQ_RS,
    decode_chunk_to_json_lines, deserialize_chunk, serialize_chunk, serialize_postcard_bytes,
};
pub use framing::{DEFAULT_MAX_RECORD_BYTES, JsonSeqParser, validate_header_json};
pub use store::{SqliteStore, TraceMeta, TraceSummary, inject_meta_into_header, now_unix_ms};
pub use writer::{QlogHexaneWriter, WriterConfig, WriterStats};
