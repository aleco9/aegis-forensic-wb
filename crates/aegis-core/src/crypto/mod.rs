use crate::domain::{
    AegisResult, DualTimestamp, MultiHashDigest, RawAcquisitionReport, SectorIoError,
};
use md5::Md5;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::time::Instant;

const CHUNK_SIZE: usize = 64 * 1024;

/// Single-pass concurrent Multi-Hasher computing SHA-256, BLAKE3, MD5, and SHA-1 simultaneously.
pub struct MultiHasher;

impl MultiHasher {
    pub fn hash_file(path: impl AsRef<Path>) -> AegisResult<MultiHashDigest> {
        let p = path.as_ref();
        let start = Instant::now();
        let mut file = File::open(p)?;

        let mut sha256 = Sha256::new();
        let mut blake3_hasher = blake3::Hasher::new();
        let mut md5_hasher = Md5::new();
        let mut sha1_hasher = Sha1::new();

        let mut buf = vec![0u8; CHUNK_SIZE];
        let mut total_bytes = 0u64;

        loop {
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            let slice = &buf[..n];
            total_bytes += n as u64;

            std::thread::scope(|s| {
                s.spawn(|| sha256.update(slice));
                s.spawn(|| {
                    blake3_hasher.update(slice);
                });
                s.spawn(|| md5_hasher.update(slice));
                s.spawn(|| sha1_hasher.update(slice));
            });
        }

        Ok(MultiHashDigest {
            target_path: p.display().to_string(),
            bytes_processed: total_bytes,
            sha256: hex::encode(sha256.finalize()),
            blake3: blake3_hasher.finalize().to_hex().to_string(),
            md5: hex::encode(md5_hasher.finalize()),
            sha1: hex::encode(sha1_hasher.finalize()),
            elapsed_ms: start.elapsed().as_millis(),
            timestamp: DualTimestamp::now(),
        })
    }

    pub fn hash_bytes(label: &str, data: &[u8]) -> MultiHashDigest {
        let start = Instant::now();
        let mut sha256 = Sha256::new();
        let mut blake3_hasher = blake3::Hasher::new();
        let mut md5_hasher = Md5::new();
        let mut sha1_hasher = Sha1::new();

        std::thread::scope(|s| {
            s.spawn(|| sha256.update(data));
            s.spawn(|| {
                blake3_hasher.update(data);
            });
            s.spawn(|| md5_hasher.update(data));
            s.spawn(|| sha1_hasher.update(data));
        });

        MultiHashDigest {
            target_path: label.to_string(),
            bytes_processed: data.len() as u64,
            sha256: hex::encode(sha256.finalize()),
            blake3: blake3_hasher.finalize().to_hex().to_string(),
            md5: hex::encode(md5_hasher.finalize()),
            sha1: hex::encode(sha1_hasher.finalize()),
            elapsed_ms: start.elapsed().as_millis(),
            timestamp: DualTimestamp::now(),
        }
    }
}

/// Safe Read-Only Raw Bitstream Imager with bad-sector zero-fill & I/O error logging.
pub struct RawBitstreamImager;

impl RawBitstreamImager {
    pub fn acquire_raw(
        source: impl AsRef<Path>,
        destination: impl AsRef<Path>,
        sector_size: u32,
    ) -> AegisResult<RawAcquisitionReport> {
        let src_path = source.as_ref();
        let dst_path = destination.as_ref();
        let sec_sz = if sector_size == 0 { 512 } else { sector_size } as usize;

        let mut src_file = File::open(src_path)?;
        let mut total_len = src_file.metadata()?.len();
        if total_len == 0 {
            // Raw block device nodes (/dev/sdX, /dev/diskX, \\.\PhysicalDriveN) report metadata().len() == 0
            if let Ok(end_pos) = src_file.seek(SeekFrom::End(0)) {
                if end_pos > 0 {
                    total_len = end_pos;
                }
                let _ = src_file.seek(SeekFrom::Start(0));
            }
            if total_len == 0 {
                if let Some(ioctl_len) =
                    aegis_hal_ffi::get_native_block_size_bytes(&src_path.to_string_lossy())
                {
                    total_len = ioctl_len;
                }
            }
        }
        let total_sectors = total_len.div_ceil(sec_sz as u64);

        if let Some(parent) = dst_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let mut dst_file = File::create(dst_path)?;

        let start = Instant::now();
        let mut sha256 = Sha256::new();
        let mut blake3_hasher = blake3::Hasher::new();
        let mut md5_hasher = Md5::new();
        let mut sha1_hasher = Sha1::new();

        let mut buf = vec![0u8; sec_sz];
        let mut bad_sectors = Vec::new();
        let mut bytes_copied = 0u64;

        for sector_idx in 0..total_sectors {
            let offset = sector_idx * (sec_sz as u64);
            let remaining = (total_len - offset) as usize;
            let to_read = remaining.min(sec_sz);
            let slice = &mut buf[..to_read];

            if let Err(e) = src_file
                .seek(SeekFrom::Start(offset))
                .and_then(|_| src_file.read_exact(slice))
            {
                slice.fill(0);
                bad_sectors.push(SectorIoError {
                    sector_index: sector_idx,
                    byte_offset: offset,
                    error_message: e.to_string(),
                    zero_filled: true,
                });
            }

            dst_file.write_all(slice)?;
            bytes_copied += to_read as u64;

            let ro_slice: &[u8] = slice;
            sha256.update(ro_slice);
            blake3_hasher.update(ro_slice);
            md5_hasher.update(ro_slice);
            sha1_hasher.update(ro_slice);
        }
        dst_file.flush()?;

        let source_hashes = MultiHashDigest {
            target_path: src_path.display().to_string(),
            bytes_processed: bytes_copied,
            sha256: hex::encode(sha256.finalize()),
            blake3: blake3_hasher.finalize().to_hex().to_string(),
            md5: hex::encode(md5_hasher.finalize()),
            sha1: hex::encode(sha1_hasher.finalize()),
            elapsed_ms: start.elapsed().as_millis(),
            timestamp: DualTimestamp::now(),
        };

        let dst_hashes = MultiHasher::hash_file(dst_path)?;
        let verified_match = source_hashes.sha256 == dst_hashes.sha256
            && source_hashes.blake3 == dst_hashes.blake3
            && source_hashes.md5 == dst_hashes.md5
            && source_hashes.sha1 == dst_hashes.sha1;

        Ok(RawAcquisitionReport {
            source_path: src_path.display().to_string(),
            destination_path: dst_path.display().to_string(),
            sector_size: sec_sz as u32,
            total_sectors,
            bytes_copied,
            bad_sectors,
            source_hashes,
            verified_match,
            timestamp: DualTimestamp::now(),
        })
    }
}
