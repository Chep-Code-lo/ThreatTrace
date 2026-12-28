//! Streaming UTF-8 Event / Events documents, including Windows Event XML exports.
use super::{reader::RawRecord, MAX_RECORD_BYTES};
use crate::{CoreError, Result};
use quick_xml::{
    events::{BytesStart, Event},
    Reader, XmlVersion,
};
use serde_json::{Map, Value};
use std::{
    fs::File,
    io::{self, BufRead, BufReader, Read},
};
use tokio_util::sync::CancellationToken;

const MALFORMED: &str = "Malformed UTF-8 XML. Expected an Event or an Events collection.";
fn invalid(message: &str) -> CoreError {
    CoreError::Validation(message.into())
}

// Bound the bytes *before* quick-xml can accumulate a token. Keep the original
// bytes consumed for this event, including comments, entities and whitespace.
struct Capture<'a, R> {
    input: BufReader<R>,
    raw: Vec<u8>,
    capture_raw: bool,
    token: &'a CancellationToken,
}

impl<R: Read> Read for Capture<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.fill_buf()?.read(buf)?;
        self.consume(n);
        Ok(n)
    }
}
impl<R: Read> BufRead for Capture<'_, R> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if self.token.is_cancelled() {
            return Err(io::Error::other("Import cancelled"));
        }
        let remaining = MAX_RECORD_BYTES.saturating_sub(self.raw.len());
        if remaining == 0 {
            return Err(io::Error::other("XML record exceeds limit"));
        }
        let input = self.input.fill_buf()?;
        Ok(&input[..input.len().min(remaining)])
    }
    fn consume(&mut self, amount: usize) {
        if self.capture_raw {
            self.raw.extend_from_slice(&self.input.buffer()[..amount]);
        }
        self.input.consume(amount);
    }
}

#[derive(Default)]
struct Record {
    fields: Map<String, Value>,
    stack: Vec<(String, String)>,
    elements: usize,
    values: usize,
    binary: bool,
    error: Option<String>,
}

impl Record {
    fn field(&mut self, key: String, value: String) -> Result<()> {
        if key.is_empty() || key.len() > 128 || key.chars().any(char::is_control) {
            return Err(invalid(
                "XML field names must contain 1–128 printable bytes.",
            ));
        }
        // Repeated attributes with the same key bypass the distinct-field
        // count. Stop before growing a large array of tiny JSON values.
        if self.binary && self.values >= 16_384 {
            return Err(invalid("EVTX record exceeds 16,384 decoded field values."));
        }
        self.values += 1;
        let value = Value::String(value);
        match self.fields.get_mut(&key) {
            Some(Value::Array(values)) => values.push(value),
            Some(existing) => *existing = Value::Array(vec![existing.take(), value]),
            None => {
                if self.fields.len() >= 256 {
                    return Err(invalid("XML event exceeds 256 fields."));
                }
                self.fields.insert(key, value);
            }
        }
        Ok(())
    }
    fn start(&mut self, tag: &BytesStart<'_>, envelope: bool) -> Result<()> {
        if self.stack.len() >= 32 || self.elements >= 2048 {
            return Err(invalid("XML event exceeds 32 levels or 2048 elements."));
        }
        let local = tag.local_name();
        let name = local.as_ref();
        if name.len() > 128 || name.is_empty() {
            return Err(invalid(MALFORMED));
        }
        let mut key = name.to_owned();
        for (index, attribute) in tag.attributes().enumerate() {
            if index >= 64 {
                return Err(invalid("XML element exceeds 64 attributes."));
            }
            let attribute = attribute.map_err(|_| invalid(MALFORMED))?;
            let attr = attribute.key.as_ref();
            let value = attribute
                .normalized_value(XmlVersion::Explicit1_0)
                .map_err(|_| invalid("Invalid XML attribute or unsupported entity."))?
                .into_owned();
            if envelope || attr == "xmlns" || attr.starts_with("xmlns:") {
                continue;
            }
            let field = match (name, attr) {
                ("Data", "Name") => {
                    key = value;
                    continue;
                }
                ("Provider", "Name") => "Provider".into(),
                ("TimeCreated", "SystemTime") => "TimeCreated".into(),
                ("Security", "UserID") if self.binary => "Security.UserID".into(),
                ("Security", "UserID") => "UserName".into(),
                _ if self.stack.is_empty() => attr.to_owned(),
                _ => format!("{name}.{attr}"),
            };
            self.field(field, value)?;
        }
        if !envelope {
            // Payload names are untrusted. They must not overwrite Windows
            // system fields or change the interpretation of the record header.
            if self.binary
                && self.stack.len() >= 2
                && self.stack[1].0 != "System"
                && (matches!(
                    key.to_ascii_lowercase().as_str(),
                    "severity"
                        | "level"
                        | "timecreated"
                        | "eventid"
                        | "eventrecordid"
                        | "provider"
                        | "computer"
                        | "channel"
                        | "task"
                        | "opcode"
                        | "keywords"
                        | "security.userid"
                        | "execution.processid"
                        | "execution.threadid"
                        | "correlation.activityid"
                        | "correlation.relatedactivityid"
                        | "provider.guid"
                ) || key.starts_with("Evtx."))
            {
                key = format!("Payload.{key}");
            }
            self.stack.push((key, String::new()));
            self.elements += 1;
        }
        Ok(())
    }
    fn text(&mut self, text: &str) -> Result<()> {
        if let Some((_, value)) = self.stack.last_mut() {
            value.push_str(text);
        } else if !text.trim().is_empty() {
            return Err(invalid(MALFORMED));
        }
        Ok(())
    }
    fn end(&mut self) -> Result<()> {
        let (key, value) = self.stack.pop().ok_or_else(|| invalid(MALFORMED))?;
        if value.trim().is_empty() {
            return Ok(());
        }
        if key == "Level"
            && self
                .stack
                .last()
                .is_some_and(|(parent, _)| parent == "System")
        {
            // Windows Event levels differ from numeric Syslog priorities.
            let severity = match value.trim() {
                "0" | "4" | "5" => "info",
                "1" => "critical",
                "2" => "high",
                "3" => "medium",
                _ if self.binary => {
                    self.field(
                        "Evtx.LevelNote".into(),
                        "Unknown Windows level, grouped under info".into(),
                    )?;
                    "info"
                }
                _ => {
                    self.error = Some("Unrecognized Windows event level.".into());
                    return Ok(());
                }
            };
            self.field("severity".into(), severity.into())?;
        }
        self.field(
            if self.stack.is_empty() {
                "message".into()
            } else {
                key
            },
            value,
        )
    }
}

pub(super) fn walk_xml(
    input: BufReader<File>,
    offset: u64,
    token: &CancellationToken,
    emit: &mut impl FnMut(RawRecord) -> Result<bool>,
) -> Result<u64> {
    read_document(input, offset, token, false, emit)
}

// Only the library's UTF-8 rendering enters this decoder. Binary input is
// always handled by the separate EVTX reader.
pub(super) fn rendered_fields(xml: &str, token: &CancellationToken) -> Result<Value> {
    if xml.len() > MAX_RECORD_BYTES {
        return Err(invalid("Rendered EVTX record exceeds the 1 MiB limit."));
    }
    let mut decoded = None;
    read_document(
        BufReader::new(xml.as_bytes()),
        0,
        token,
        true,
        &mut |record| {
            if let Some(message) = record.error {
                return Err(invalid(&message));
            }
            if decoded.is_some() {
                return Err(invalid(MALFORMED));
            }
            decoded = record.fields;
            Ok(true)
        },
    )?;
    decoded.ok_or_else(|| invalid(MALFORMED))
}

fn read_document<R: Read>(
    input: BufReader<R>,
    offset: u64,
    token: &CancellationToken,
    binary: bool,
    emit: &mut impl FnMut(RawRecord) -> Result<bool>,
) -> Result<u64> {
    let mut reader = Reader::from_reader(Capture {
        input,
        raw: Vec::new(),
        // The EVTX caller already owns the complete, size-checked UTF-8 string.
        capture_raw: !binary,
        token,
    });
    reader.config_mut().expand_empty_elements = true;
    reader.config_mut().check_comments = true;
    let mut buf = Vec::new();
    let mut record = Record {
        binary,
        ..Default::default()
    };
    let mut container = false;
    let mut finished = false;
    let mut number = 0;
    loop {
        if token.is_cancelled() {
            return Err(CoreError::Cancelled);
        }
        if record.stack.is_empty() {
            reader.get_mut().raw.clear();
        }
        buf.clear();
        let position = reader.buffer_position();
        let event = reader.read_event_into(&mut buf).map_err(|error| {
            if token.is_cancelled() {
                CoreError::Cancelled
            } else if reader.get_ref().raw.len() >= MAX_RECORD_BYTES {
                invalid("XML event or token exceeds the 1 MiB limit.")
            } else if let quick_xml::Error::Io(error) = error {
                CoreError::Io(io::Error::other(error))
            } else {
                invalid(&format!(
                    "Malformed UTF-8 XML near byte {}.",
                    offset + reader.error_position()
                ))
            }
        })?;
        match event {
            Event::Decl(decl) if position == 0 => {
                if decl.version().map_err(|_| invalid(MALFORMED))? != "1.0"
                    || decl
                        .encoding()
                        .transpose()
                        .map_err(|_| invalid(MALFORMED))?
                        .is_some_and(|v| !v.eq_ignore_ascii_case("utf-8"))
                {
                    return Err(invalid("Only UTF-8 XML 1.0 event documents are supported."));
                }
            }
            Event::Start(tag) if !finished => {
                let local = tag.local_name();
                let name = local.as_ref();
                if !binary
                    && record.stack.is_empty()
                    && !container
                    && name.eq_ignore_ascii_case("events")
                {
                    container = true;
                    record.start(&tag, true)?;
                } else {
                    if record.stack.is_empty() != name.eq_ignore_ascii_case("event") {
                        return Err(invalid(MALFORMED));
                    }
                    record.start(&tag, false)?;
                }
            }
            Event::End(_) if !record.stack.is_empty() => {
                record.end()?;
                if record.stack.is_empty() {
                    number += 1;
                    let bytes_read = offset + reader.buffer_position();
                    let raw = String::from_utf8(std::mem::take(&mut reader.get_mut().raw))
                        .map_err(|_| invalid(MALFORMED))?;
                    let Record { fields, error, .. } = std::mem::take(&mut record);
                    let error = error.or_else(|| {
                        fields
                            .is_empty()
                            .then(|| "XML event contains no fields.".to_owned())
                    });
                    if !emit(RawRecord {
                        evtx: None,
                        record_number: number,
                        bytes_read,
                        raw,
                        error,
                        fields: Some(Value::Object(fields)),
                    })? {
                        return Ok(bytes_read);
                    }
                    finished = !container;
                }
            }
            Event::End(_) if container => {
                container = false;
                finished = true;
            }
            Event::Text(text) => record.text(&text)?,
            Event::CData(text) if !record.stack.is_empty() => record.text(&text)?,
            Event::GeneralRef(reference) if !record.stack.is_empty() => {
                if let Some(ch) = reference
                    .resolve_char_ref()
                    .map_err(|_| invalid(MALFORMED))?
                {
                    record.text(ch.encode_utf8(&mut [0; 4]))?;
                } else {
                    record.text(
                        quick_xml::escape::resolve_xml_entity(&reference)
                            .ok_or_else(|| invalid("Custom XML entities are disabled."))?,
                    )?;
                }
            }
            Event::Comment(_) => {}
            Event::DocType(_) | Event::PI(_) => {
                return Err(invalid(
                    "XML document types and processing instructions are disabled.",
                ))
            }
            Event::Eof if finished && number > 0 => return Ok(offset + reader.buffer_position()),
            Event::Eof => {
                return Err(invalid(
                    "XML has no complete Event or is missing a closing tag.",
                ))
            }
            _ => return Err(invalid(MALFORMED)),
        }
    }
}

#[cfg(test)]
mod resource_tests {
    use super::*;
    #[test]
    fn repeated_attribute_values_have_a_separate_heap_budget() {
        let attributes = (0..32).map(|i| format!(" k{i}=\"x\"")).collect::<String>();
        let make = |n| {
            format!(
                "<Event>{}</Event>",
                format!("<Field{attributes}/>").repeat(n)
            )
        };
        let token = CancellationToken::new();
        let normal = rendered_fields(&make(512), &token).unwrap();
        assert_eq!(normal["Field.k0"].as_array().unwrap().len(), 512);
        assert!(rendered_fields(&make(513), &token)
            .unwrap_err()
            .to_string()
            .contains("16,384"));
    }
}
