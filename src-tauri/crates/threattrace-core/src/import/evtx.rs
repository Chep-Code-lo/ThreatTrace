//! Read one physical chunk at a time. Do not use the parser's file-level
//! render iterator, which queues whole chunks of expanded output.
use super::{reader::RawRecord, xml, MAX_RECORD_BYTES};
use crate::{models::EvtxFrame, CoreError, Result};
use ::evtx::{
    EvtxChunkData, EvtxFileHeader, EvtxRecord, ParserSettings, EVTX_CHUNK_HEADER_SIZE,
    EVTX_CHUNK_SIZE, EVTX_FILE_HEADER_SIZE,
};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, Metadata},
    io::Read,
    panic::{catch_unwind, AssertUnwindSafe},
    path::Path,
    sync::Arc,
    time::SystemTime,
};
use tokio_util::sync::CancellationToken;

pub(super) const SIGNATURE: &[u8] = b"ElfFile\0";
const CHANGED: &str =
    "The EVTX source changed during import. Preserve the source and retry with a stable copy.";
const PREVIEW_CHUNKS: u64 = 16;
// One pass per 64 KiB input chunk. The upstream node and rendering budgets
// do not cover all backing allocations. This limits the bump arena only.
const ARENA_BYTES: usize = 32 * 1024 * 1024;

fn bounded_records<'a>(
    chunk: &'a mut ::evtx::EvtxChunk<'_>,
    bytes: usize,
) -> Result<::evtx::IterChunkRecords<'a>> {
    chunk.arena.set_allocation_limit(Some(bytes));
    catch_unwind(AssertUnwindSafe(move || {
        let owned_borrow = chunk;
        owned_borrow.iter()
    }))
    .map_err(|_| invalid("EVTX chunk exceeded the parser budget or is damaged."))
}

fn invalid(message: &str) -> CoreError {
    CoreError::Validation(message.to_owned())
}
fn check(token: &CancellationToken) -> Result<()> {
    if token.is_cancelled() {
        return Err(CoreError::Cancelled);
    }
    Ok(())
}
fn stamp(metadata: Metadata) -> (u64, Option<SystemTime>) {
    (metadata.len(), metadata.modified().ok())
}

pub(super) fn walk(
    path: &Path,
    token: &CancellationToken,
    expected: Option<(u64, Option<SystemTime>)>,
    emit: &mut impl FnMut(RawRecord) -> Result<bool>,
) -> Result<Option<String>> {
    check(token)?;
    let mut file = File::open(path)?;
    let before = stamp(file.metadata()?);
    if expected.is_some_and(|selected| selected != before) {
        return Err(invalid(CHANGED));
    }
    let mut header = [0; EVTX_FILE_HEADER_SIZE];
    if before.0 < header.len() as u64 {
        return Err(invalid("Truncated EVTX file header. Expected 4096 bytes."));
    }
    crate::timed!(SourceRead, file.read_exact(&mut header))?;
    let parsed = EvtxFileHeader::from_bytes(&header)
        .map_err(|_| invalid("Invalid EVTX file header or signature."))?;
    if parsed.major_version != 3
        || parsed.header_size != 128
        || usize::from(parsed.header_block_size) != EVTX_FILE_HEADER_SIZE
        || !parsed.validate_checksum()
    {
        return Err(invalid(
            "Unsupported EVTX header or invalid header checksum.",
        ));
    }
    let mut hash = Sha256::new();
    crate::timed!(SourceHash, hash.update(header));
    let settings = Arc::new(ParserSettings::new().indent(false).recover_records(false));
    let mut pos = header.len() as u64;
    let mut number = 0;
    let mut populated = 0u64;
    let mut buffer = vec![0u8; EVTX_CHUNK_SIZE];
    while pos < before.0 {
        check(token)?;
        if expected.is_none()
            && pos >= header.len() as u64 + PREVIEW_CHUNKS * EVTX_CHUNK_SIZE as u64
        {
            return Err(invalid(
                "EVTX preview stopped after 16 chunks. Full import scans the remaining chunks.",
            ));
        }
        if before.0 - pos < EVTX_CHUNK_SIZE as u64 {
            // Windows can preallocate the file to a multiple of its growth
            // increment. Only an entirely zero tail beyond all declared
            // chunks is padding. Hash it as part of the original file.
            let tail = &mut buffer[..(before.0 - pos) as usize];
            crate::timed!(SourceRead, file.read_exact(tail))?;
            if populated < u64::from(parsed.chunk_count) || tail.iter().any(|byte| *byte != 0) {
                return Err(invalid(&format!("Truncated EVTX chunk at byte {pos}.")));
            }
            crate::timed!(SourceHash, hash.update(tail));
            break;
        }
        crate::timed!(SourceRead, file.read_exact(&mut buffer))?;
        crate::timed!(SourceHash, hash.update(&buffer));
        if buffer.iter().any(|b| *b != 0) {
            populated += 1;
            let mut chunk = crate::timed!(ChunkSetup, EvtxChunkData::new(buffer, true))
                .map_err(|_| invalid(&format!("Invalid EVTX chunk or checksum at byte {pos}.")))?;
            let end = chunk.header.free_space_offset as usize;
            if chunk.header.header_size != 128
                || !(EVTX_CHUNK_HEADER_SIZE..=EVTX_CHUNK_SIZE).contains(&end)
            {
                return Err(invalid("Invalid EVTX chunk boundaries."));
            }
            let mut parsed = crate::timed!(ChunkSetup, chunk.parse(settings.clone()))
                .map_err(|_| invalid("EVTX chunk could not be decoded."))?;
            let mut records = bounded_records(&mut parsed, ARENA_BYTES)?;
            let mut consumed = EVTX_CHUNK_HEADER_SIZE;
            let mut damaged = false;
            loop {
                check(token)?;
                // Keep parser failures out of the host and never forward its
                // diagnostic payload (which could include source data).
                let Some(result) = crate::timed!(
                    Decode,
                    catch_unwind(AssertUnwindSafe(|| records.next()))
                )
                .map_err(|_| {
                    invalid("EVTX decoding stopped on a damaged record or exhausted parser budget.")
                })?
                else {
                    break;
                };
                number += 1;
                let decoded = match result {
                    Ok(record) => {
                        consumed = record.binxml_offset as usize + record.binxml_size as usize + 4;
                        decode(record, pos, number, end, token)
                    }
                    Err(_) => {
                        damaged = true;
                        Err(invalid("Malformed EVTX record or invalid BinXML."))
                    }
                };
                let row = match decoded {
                    Ok(row) => row,
                    Err(CoreError::Validation(message)) => RawRecord {
                        record_number: number,
                        bytes_read: pos + consumed.min(end) as u64,
                        raw: String::new(),
                        fields: None,
                        evtx: None,
                        error: Some(format!("{message} Chunk starts at byte {pos}.")),
                    },
                    Err(error) => return Err(error),
                };
                if !emit(row)? {
                    return Ok(None);
                }
            }
            if !damaged && consumed != end {
                return Err(invalid(
                    "EVTX record boundaries disagree with the chunk header.",
                ));
            }
            buffer = chunk.data;
        }
        pos += EVTX_CHUNK_SIZE as u64;
    }
    check(token)?;
    if populated < u64::from(parsed.chunk_count) {
        return Err(invalid("EVTX file is missing one or more declared chunks."));
    }
    let current = fs::symlink_metadata(path)?;
    if !current.is_file() || stamp(current) != before || stamp(file.metadata()?) != before {
        return Err(invalid(CHANGED));
    }
    Ok(expected.map(|_| format!("{:x}", hash.finalize())))
}

fn decode(
    record: EvtxRecord<'_>,
    pos: u64,
    number: u64,
    limit: usize,
    token: &CancellationToken,
) -> Result<RawRecord> {
    let start = (record.binxml_offset as usize)
        .checked_sub(24)
        .ok_or_else(|| invalid("Invalid EVTX offset."))?;
    let end = start + 28 + record.binxml_size as usize;
    let bytes = record
        .chunk
        .data
        .get(start..end)
        .filter(|frame| end <= limit && frame.ends_with(&(frame.len() as u32).to_le_bytes()))
        .ok_or_else(|| invalid("EVTX record size or trailer mismatch."))?;
    check(token)?;
    let rendered = crate::timed!(Render, catch_unwind(AssertUnwindSafe(|| record.into_xml())))
        .map_err(|_| invalid("EVTX renderer stopped on damaged input."))?
        .map_err(|_| invalid("Could not render EVTX BinXML within parser limits."))?;
    check(token)?;
    let raw = rendered.data;
    if raw.len() > MAX_RECORD_BYTES {
        return Err(invalid("Rendered EVTX record exceeds the 1 MiB limit."));
    }
    let mut fields = crate::timed!(XmlFields, xml::rendered_fields(&raw, token))?;
    fields["Evtx.HeaderRecordID"] = rendered.event_record_id.to_string().into();
    fields["Evtx.WrittenFiletime"] = rendered.filetime.0.to_string().into();
    if crate::timed!(FieldsSize, super::json_bytes(&fields))? > MAX_RECORD_BYTES {
        return Err(invalid("Decoded EVTX fields exceed the 1 MiB limit."));
    }
    Ok(RawRecord {
        record_number: number,
        bytes_read: pos + end as u64,
        raw,
        fields: Some(fields),
        error: None,
        evtx: Some(EvtxFrame {
            file_offset: pos + start as u64,
            bytes: bytes.to_vec(),
        }),
    })
}

// Frames may reference different templates at the same offset in different
// chunks. Include the rendering as well as the exact self-sized frame.
pub(super) fn fingerprint(frame: &EvtxFrame, xml: &str) -> String {
    let mut hash = Sha256::new();
    hash.update(b"ThreatTrace:EVTX:1\0");
    hash.update(&frame.bytes);
    hash.update(xml.as_bytes());
    format!("{:x}", hash.finalize())
}

#[cfg(test)]
mod budget_tests {
    use super::*;
    #[test]
    fn arena_budget_is_in_force_before_any_binxml_record_is_decoded() {
        let data = include_bytes!("../../../../../test-data/sample-events.evtx");
        let mut data = EvtxChunkData::new(data[EVTX_FILE_HEADER_SIZE..].to_vec(), true).unwrap();
        let mut chunk = data.parse(Arc::new(ParserSettings::new())).unwrap();
        let records = bounded_records(&mut chunk, ARENA_BYTES).unwrap();
        assert_eq!(records.count(), 7);
        assert_eq!(chunk.arena.allocation_limit(), Some(ARENA_BYTES));
        // A zero allowance denies the initial template buckets or first arena-backed node.
        let mut chunk = data.parse(Arc::new(ParserSettings::new())).unwrap();
        let failure = match bounded_records(&mut chunk, 0) {
            Err(CoreError::Validation(_)) => true,
            Ok(mut records) => !matches!(
                catch_unwind(AssertUnwindSafe(|| records.next())),
                Ok(Some(Ok(_)))
            ),
            Err(_) => false,
        };
        assert!(failure);
    }
}
