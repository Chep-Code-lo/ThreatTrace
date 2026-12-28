//! Deterministic EVTX fixture shared by the release example and writer regressions.
use evtx::{checksum_ieee, EVTX_FILE_HEADER_SIZE};
use std::{fs::File, io::Write, path::Path};
const SOURCE: &[u8] = include_bytes!("../../../../../test-data/sample-events.evtx");
const PER_CHUNK: usize = 250;

pub fn dataset(path: &Path, n: usize, distinct: bool) -> std::io::Result<()> {
    let mut file = File::create(path)?;
    let (head, sample) = SOURCE.split_at(EVTX_FILE_HEADER_SIZE);
    let mut header = head.to_vec();
    let chunks = n.div_ceil(PER_CHUNK);
    header[16..24].copy_from_slice(&((chunks - 1) as u64).to_le_bytes());
    header[24..32].copy_from_slice(&(n as u64 + 1).to_le_bytes());
    header[42..44].copy_from_slice(&(chunks as u16).to_le_bytes());
    let crc = checksum_ieee(&header[..120]);
    header[124..128].copy_from_slice(&crc.to_le_bytes());
    file.write_all(&header)?;
    let mut frames = Vec::new();
    let mut start = 512;
    for _ in 0..7 {
        let size = u32::from_le_bytes(
            sample[start + 4..start + 8]
                .try_into()
                .expect("fixture record length"),
        ) as usize;
        let frame = &sample[start..start + size];
        let id = frame
            .windows(8)
            .rposition(|v| v == &frame[8..16])
            .expect("fixture id");
        assert!(id > 24);
        let marker: Vec<u8> = "Synthetic audit"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let message = frame.windows(marker.len()).position(|part| part == marker);
        frames.push((frame, id, message));
        start += size;
    }
    for first in (0..n).step_by(PER_CHUNK) {
        let mut data = sample.to_vec();
        let last = (first + PER_CHUNK).min(n);
        let mut offset = 512;
        let mut last_start = offset;
        for index in first..last {
            let local = index - first;
            // First frame installs shared names and template. Subsequent
            // frames reference it, cycling through the fixture's six variants.
            let (frame, field, message) = frames[if local == 0 { 0 } else { 1 + (local - 1) % 6 }];
            let id = (index as u64 + 1).to_le_bytes();
            data[offset..offset + frame.len()].copy_from_slice(frame);
            for at in [offset + 8, offset + field] {
                data[at..at + 8].copy_from_slice(&id);
            }
            if let (true, Some(at)) = (distinct, message) {
                // A unique .test domain replaces the short message at equal UTF-16 length.
                let label = format!("h{index:09}.test");
                for (pair, ch) in data[offset + at..offset + at + 30]
                    .as_chunks_mut::<2>()
                    .0
                    .iter_mut()
                    .zip(label.encode_utf16())
                {
                    pair.copy_from_slice(&ch.to_le_bytes());
                }
            }
            last_start = offset;
            offset += frame.len();
        }
        data[offset..].fill(0);
        for at in [8, 24] {
            data[at..at + 8].copy_from_slice(&(first as u64 + 1).to_le_bytes());
            data[at + 8..at + 16].copy_from_slice(&(last as u64).to_le_bytes());
        }
        data[44..48].copy_from_slice(&(last_start as u32).to_le_bytes());
        data[48..52].copy_from_slice(&(offset as u32).to_le_bytes());
        let crc = checksum_ieee(&data[512..offset]);
        data[52..56].copy_from_slice(&crc.to_le_bytes());
        let crc = checksum_ieee(&[&data[..120], &data[128..512]].concat());
        data[124..128].copy_from_slice(&crc.to_le_bytes());
        file.write_all(&data)?;
    }
    file.sync_all()
}
