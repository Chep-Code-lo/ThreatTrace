use super::{truncate_utf8, MAX_RECORD_BYTES};
use crate::{models::ImportFormat, CoreError, Result};
use serde_json::{Map, Value};
use std::{
    fs::File,
    io::{BufRead, BufReader, Read},
    path::Path,
};
use tokio_util::sync::CancellationToken;

pub(crate) struct RawRecord {
    pub record_number: u64,
    pub bytes_read: u64,
    pub raw: String,
    pub error: Option<String>,
    pub fields: Option<Value>,
    pub evtx: Option<crate::models::EvtxFrame>,
}

pub(super) fn detect_format(path: &Path, requested: Option<ImportFormat>) -> Result<ImportFormat> {
    let extension = path
        .extension()
        .and_then(|extension| extension.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let mut prefix = [0_u8; 8192];
    let length = File::open(path)?.read(&mut prefix)?;
    let binary = prefix[..length].starts_with(super::evtx::SIGNATURE);
    if binary && requested.is_some_and(|format| format != ImportFormat::Evtx) {
        return Err(CoreError::Validation(
            "Binary Windows event logs require EVTX format.".into(),
        ));
    }
    if binary {
        return Ok(ImportFormat::Evtx);
    }
    if requested == Some(ImportFormat::Evtx) || (requested.is_none() && extension == "evtx") {
        return Err(CoreError::Validation(
            "Missing EVTX file signature. Check the file or choose its actual format.".into(),
        ));
    }
    if let Some(format) = requested {
        return Ok(format);
    }
    match extension.as_str() {
        "json" => return Ok(ImportFormat::Json),
        "jsonl" | "ndjson" => return Ok(ImportFormat::Jsonl),
        "csv" => return Ok(ImportFormat::Csv),
        "tsv" => return Ok(ImportFormat::Tsv),
        "syslog" => return Ok(ImportFormat::Syslog),
        "xml" => return Ok(ImportFormat::Xml),
        _ => {}
    }
    let content = String::from_utf8_lossy(&prefix[..length]);
    let trimmed = content.trim_start_matches('\u{feff}').trim_start();
    if trimmed.starts_with("<?xml ")
        || trimmed.starts_with("<Events>")
        || trimmed.starts_with("<Event>")
        || trimmed.starts_with("<Event ")
        || trimmed.starts_with("<Events ")
    {
        return Ok(ImportFormat::Xml);
    }
    if trimmed.starts_with('[') {
        return Ok(ImportFormat::Json);
    }
    if trimmed.starts_with('{') {
        let first_line = trimmed.lines().next().unwrap_or("");
        if serde_json::from_str::<Value>(first_line).is_ok()
            && trimmed
                .lines()
                .filter(|line| !line.trim().is_empty())
                .count()
                > 1
        {
            return Ok(ImportFormat::Jsonl);
        }
        return Ok(ImportFormat::Json);
    }
    if trimmed.starts_with('<')
        && trimmed
            .chars()
            .skip(1)
            .take_while(|c| c.is_ascii_digit())
            .count()
            > 0
    {
        return Ok(ImportFormat::Syslog);
    }
    let first_line = trimmed.lines().next().unwrap_or("");
    if first_line.contains('\t') {
        return Ok(ImportFormat::Tsv);
    }
    Ok(ImportFormat::Text)
}

struct Input<'a> {
    reader: BufReader<File>,
    position: u64,
    token: &'a CancellationToken,
}

impl<'a> Input<'a> {
    fn new(path: &Path, token: &'a CancellationToken) -> Result<Self> {
        Ok(Self {
            reader: BufReader::with_capacity(64 * 1024, File::open(path)?),
            position: 0,
            token,
        })
    }

    fn peek(&mut self) -> Result<Option<u8>> {
        if self.position.is_multiple_of(4096) && self.token.is_cancelled() {
            return Err(CoreError::Cancelled);
        }
        Ok(self.reader.fill_buf()?.first().copied())
    }

    fn next(&mut self) -> Result<Option<u8>> {
        let next = self.peek()?;
        if next.is_some() {
            self.reader.consume(1);
            self.position += 1;
        }
        Ok(next)
    }

    fn skip_whitespace(&mut self) -> Result<()> {
        while self.peek()?.is_some_and(|byte| byte.is_ascii_whitespace()) {
            self.next()?;
        }
        Ok(())
    }

    fn skip_bom(&mut self) -> Result<()> {
        if self.peek()? == Some(0xef) {
            let mut bom = [0_u8; 3];
            for byte in &mut bom {
                *byte = self.next()?.ok_or_else(|| {
                    CoreError::Validation("Incomplete UTF-8 byte order mark".into())
                })?;
            }
            if bom != [0xef, 0xbb, 0xbf] {
                return Err(CoreError::Validation("Input must be UTF-8".into()));
            }
        }
        Ok(())
    }
}

/// `emit` returns false to stop a bounded preview without reading the remainder.
pub(crate) fn walk_records(
    path: &Path,
    format: ImportFormat,
    token: &CancellationToken,
    emit: impl FnMut(RawRecord) -> Result<bool>,
) -> Result<Option<String>> {
    read_source(path, format, token, None, emit)
}

// The import pass supplies the selected size and modification time. Preview
// may stop after five records and must never publish a partial source hash.
pub(super) fn read_source(
    path: &Path,
    format: ImportFormat,
    token: &CancellationToken,
    expected: Option<(u64, Option<std::time::SystemTime>)>,
    mut emit: impl FnMut(RawRecord) -> Result<bool>,
) -> Result<Option<String>> {
    if format == ImportFormat::Evtx {
        return super::evtx::walk(path, token, expected, &mut emit);
    }
    let mut input = Input::new(path, token)?;
    if input.reader.fill_buf()?.starts_with(super::evtx::SIGNATURE) {
        return Err(CoreError::Validation(
            "Binary Windows event logs require EVTX format.".into(),
        ));
    }
    input.skip_bom()?;
    match format {
        ImportFormat::Json => walk_json(&mut input, &mut emit)?,
        ImportFormat::Csv | ImportFormat::Tsv => walk_csv(&mut input, format, &mut emit)?,
        ImportFormat::Xml => {
            super::xml::walk_xml(input.reader, input.position, token, &mut emit)?;
        }
        _ => walk_lines(&mut input, &mut emit)?,
    }
    Ok(None)
}

fn make_record(bytes: Vec<u8>, oversized: bool, number: u64, position: u64) -> RawRecord {
    let (raw, error) = if oversized {
        let raw = String::from_utf8_lossy(&bytes).into_owned();
        (
            truncate_utf8(&raw, 1024).to_owned(),
            Some(format!(
                "Record exceeds the {} byte limit",
                MAX_RECORD_BYTES
            )),
        )
    } else {
        match String::from_utf8(bytes) {
            Ok(raw) => (raw, None),
            Err(error) => {
                let raw = String::from_utf8_lossy(error.as_bytes()).into_owned();
                (
                    truncate_utf8(&raw, 1024).to_owned(),
                    Some("Record is not valid UTF-8".into()),
                )
            }
        }
    };
    RawRecord {
        record_number: number,
        bytes_read: position,
        raw,
        error,
        fields: None,
        evtx: None,
    }
}

fn append(bytes: &mut Vec<u8>, oversized: &mut bool, byte: u8) {
    if bytes.len() < MAX_RECORD_BYTES {
        bytes.push(byte);
    } else {
        *oversized = true;
    }
}

fn walk_lines(
    input: &mut Input<'_>,
    emit: &mut impl FnMut(RawRecord) -> Result<bool>,
) -> Result<()> {
    let mut number = 0;
    loop {
        let mut bytes = Vec::new();
        let mut oversized = false;
        while let Some(byte) = input.next()? {
            if byte == b'\n' {
                break;
            }
            append(&mut bytes, &mut oversized, byte);
        }
        if bytes.is_empty() && !oversized && input.peek()?.is_none() {
            break;
        }
        number += 1;
        if bytes.last() == Some(&b'\r') {
            bytes.pop();
        }
        // Blank lines are physical separators; their line numbers remain reflected in provenance.
        if !oversized && bytes.iter().all(|byte| byte.is_ascii_whitespace()) {
            continue;
        }
        if !emit(make_record(bytes, oversized, number, input.position))? {
            break;
        }
    }
    Ok(())
}

fn walk_csv(
    input: &mut Input<'_>,
    format: ImportFormat,
    emit: &mut impl FnMut(RawRecord) -> Result<bool>,
) -> Result<()> {
    let delimiter = if format == ImportFormat::Tsv {
        b'\t'
    } else {
        b','
    };
    let mut headers: Option<Vec<String>> = None;
    let mut number = 0;
    loop {
        let mut bytes = Vec::new();
        let mut oversized = false;
        let mut quoted = false;
        let mut at_field_start = true;
        let mut malformed_quote = false;
        let mut closed_quote = false;
        while let Some(byte) = input.next()? {
            append(&mut bytes, &mut oversized, byte);
            if byte == b'"' {
                if quoted {
                    if input.peek()? == Some(b'"') {
                        if let Some(escaped) = input.next()? {
                            append(&mut bytes, &mut oversized, escaped);
                        }
                    } else {
                        quoted = false;
                        closed_quote = true;
                    }
                } else if at_field_start {
                    quoted = true;
                } else {
                    malformed_quote = true;
                }
            } else if !quoted {
                if closed_quote && byte != delimiter && byte != b'\r' && byte != b'\n' {
                    malformed_quote = true;
                }
                if byte == b'\n' {
                    break;
                }
                at_field_start = byte == delimiter;
                if byte == delimiter {
                    closed_quote = false;
                }
            }
        }
        if bytes.is_empty() && input.peek()?.is_none() {
            break;
        }
        number += 1;
        while bytes
            .last()
            .is_some_and(|byte| *byte == b'\r' || *byte == b'\n')
        {
            bytes.pop();
        }
        if !oversized && bytes.iter().all(|byte| byte.is_ascii_whitespace()) {
            continue;
        }
        let mut record = make_record(bytes, oversized, number, input.position);
        if quoted {
            record.error = Some("CSV record has an unclosed quoted field".into());
        }
        if malformed_quote {
            record.error = Some("CSV quotes must start at the beginning of a field".into());
        }
        let parsed = if record.error.is_none() {
            parse_csv_record(&record.raw, delimiter)
        } else {
            Err(CoreError::Validation(
                record.error.clone().unwrap_or_default(),
            ))
        };
        match &headers {
            None => {
                let fields = parsed.map_err(|_| {
                    CoreError::Validation(
                        "CSV header is invalid or exceeds the record limit".into(),
                    )
                })?;
                if fields.is_empty()
                    || fields.len() > 256
                    || fields.iter().any(|field| {
                        field.is_empty() || field.len() > 128 || field.chars().any(char::is_control)
                    })
                {
                    return Err(CoreError::Validation(
                        "CSV requires 1–256 named columns, with printable names up to 128 bytes"
                            .into(),
                    ));
                }
                let unique: std::collections::HashSet<&String> = fields.iter().collect();
                if unique.len() != fields.len() {
                    return Err(CoreError::Validation(
                        "CSV column names must be unique".into(),
                    ));
                }
                headers = Some(fields);
            }
            Some(headers) => {
                match parsed {
                    Ok(values) if values.len() == headers.len() => {
                        record.fields = Some(Value::Object(
                            headers
                                .iter()
                                .cloned()
                                .zip(values.into_iter().map(Value::String))
                                .collect::<Map<String, Value>>(),
                        ));
                    }
                    Ok(values) => {
                        record.error = Some(format!(
                            "CSV record has {} fields; expected {}",
                            values.len(),
                            headers.len()
                        ))
                    }
                    Err(error) => {
                        if record.error.is_none() {
                            record.error = Some(format!("Invalid CSV record: {error}"));
                        }
                    }
                }
                if !emit(record)? {
                    break;
                }
            }
        }
    }
    if headers.is_none() {
        return Err(CoreError::Validation("CSV file has no header".into()));
    }
    Ok(())
}

fn parse_csv_record(raw: &str, delimiter: u8) -> Result<Vec<String>> {
    let mut reader = csv::ReaderBuilder::new()
        .has_headers(false)
        .delimiter(delimiter)
        .from_reader(raw.as_bytes());
    let record = reader
        .records()
        .next()
        .ok_or_else(|| CoreError::Validation("Empty CSV record".into()))??;
    if record.len() > 256 {
        return Err(CoreError::Validation(
            "CSV record exceeds 256 columns".into(),
        ));
    }
    Ok(record.iter().map(str::to_owned).collect())
}

fn walk_json(
    input: &mut Input<'_>,
    emit: &mut impl FnMut(RawRecord) -> Result<bool>,
) -> Result<()> {
    input.skip_whitespace()?;
    let root = input.peek()?;
    if root.is_none() {
        return Err(CoreError::Validation("JSON file is empty".into()));
    }
    let array = root == Some(b'[');
    if array {
        input.next()?;
        input.skip_whitespace()?;
    }
    if array && input.peek()? == Some(b']') {
        input.next()?;
        input.skip_whitespace()?;
        return require_end(input);
    }
    let mut number = 0;
    loop {
        number += 1;
        let mut bytes = Vec::new();
        let mut oversized = false;
        let mut depth = 0_usize;
        let mut quoted = false;
        let mut escaped = false;
        let mut started = false;
        let mut structural_error: Option<String> = None;
        loop {
            let next = input.peek()?;
            let Some(byte) = next else {
                break;
            };
            if started
                && !quoted
                && depth == 0
                && (byte == b',' || byte == b']' || byte.is_ascii_whitespace())
            {
                break;
            }
            input.next()?;
            append(&mut bytes, &mut oversized, byte);
            started = true;
            if quoted {
                if escaped {
                    escaped = false;
                } else if byte == b'\\' {
                    escaped = true;
                } else if byte == b'"' {
                    quoted = false;
                }
            } else {
                match byte {
                    b'"' => quoted = true,
                    b'{' | b'[' => {
                        depth += 1;
                        if depth > 128 {
                            structural_error = Some("JSON nesting exceeds 128 levels".into());
                        }
                    }
                    b'}' | b']' => {
                        if depth == 0 {
                            structural_error = Some("Unexpected JSON closing delimiter".into());
                            break;
                        }
                        depth -= 1;
                    }
                    _ => {}
                }
            }
            if !quoted && depth == 0 && (byte == b'}' || byte == b']' || byte == b'"') {
                break;
            }
        }
        let mut record = make_record(bytes, oversized, number, input.position);
        if !started {
            record.error = Some("Missing JSON array element".into());
        }
        if quoted || depth != 0 {
            structural_error = Some("JSON record ends before its closing delimiter".into());
        }
        if let Some(error) = &structural_error {
            record.error = Some(error.clone());
        }
        if !emit(record)? {
            return Ok(());
        }
        if let Some(error) = structural_error {
            return Err(CoreError::Validation(error));
        }
        input.skip_whitespace()?;
        if !array {
            return require_end(input);
        }
        match input.next()? {
            Some(b']') => {
                input.skip_whitespace()?;
                return require_end(input);
            }
            Some(b',') => {
                input.skip_whitespace()?;
                if input.peek()? == Some(b']') {
                    return Err(CoreError::Validation(
                        "JSON arrays must not have a trailing comma".into(),
                    ));
                }
            }
            None => {
                return Err(CoreError::Validation(
                    "JSON array ends before its closing bracket".into(),
                ))
            }
            _ => {
                return Err(CoreError::Validation(
                    "JSON array elements must be separated by commas".into(),
                ))
            }
        }
    }
}

fn require_end(input: &mut Input<'_>) -> Result<()> {
    if input.peek()?.is_some() {
        Err(CoreError::Validation(
            "Unexpected data after the JSON root value".into(),
        ))
    } else {
        Ok(())
    }
}
