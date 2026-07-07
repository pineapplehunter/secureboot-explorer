CREATE TABLE IF NOT EXISTS module_hash_cache (
    release TEXT NOT NULL,
    algo TEXT NOT NULL,
    path TEXT NOT NULL,
    compressed_digest BLOB NOT NULL,
    decompressed_digest BLOB,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (release, algo, path, compressed_digest)
)
