use super::models::*;
use crate::{CoreError, Database, Result};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
fn text(value: Option<&Value>) -> Option<String> {
    value
        .filter(|v| !v.is_null())
        .map(|v| {
            v.as_str()
                .map(str::to_owned)
                .unwrap_or_else(|| v.to_string())
        })
        .filter(|v| !v.is_empty() && v.len() <= 256)
}
impl Database {
    pub fn correlate_events(&self, request: &CorrelationRequest) -> Result<CorrelationResult> {
        if !(1000..=86400000).contains(&request.window_ms)
            || request.fields.len() > 9
            || request.sequence.len() > 16
            || request.sequence.iter().any(|v| v.len() > 512)
            || !(1..=2000).contains(&request.max_events)
        {
            return Err(CoreError::Validation(
                "Correlation requires1s–24h windows, at most16 sequence steps and2000 events"
                    .into(),
            ));
        }
        let mut scope = request.scope.clone();
        scope.limit = 100;
        scope.cursor = None;
        let mut events = Vec::new();
        let mut total;
        loop {
            let page = self.query_events(&scope)?;
            total = page.total;
            for event in page.items {
                events.push(self.event_detail(event.id)?);
                if events.len() >= request.max_events as usize {
                    break;
                }
            }
            if events.len() >= request.max_events as usize {
                break;
            }
            match page.next_cursor {
                Some(id) => scope.cursor = Some(id),
                None => break,
            }
        }
        events.sort_by_key(|e| (e.event.timestamp.unwrap_or(i64::MAX), e.event.id));
        let mut keys: BTreeMap<(String, String), Vec<(i64, i64)>> = BTreeMap::new();
        for event in &events {
            let Some(time) = event.event.timestamp else {
                continue;
            };
            for field in &request.fields {
                let name = serde_json::to_value(field)?
                    .as_str()
                    .unwrap_or("")
                    .to_owned();
                let values = match field {
                    CorrelationField::Host => event.event.host.clone().into_iter().collect(),
                    CorrelationField::User => event.event.user.clone().into_iter().collect(),
                    CorrelationField::SourceIp => {
                        event.event.source_ip.clone().into_iter().collect()
                    }
                    CorrelationField::DestinationIp => {
                        event.event.destination_ip.clone().into_iter().collect()
                    }
                    CorrelationField::EventType => {
                        event.event.event_type.clone().into_iter().collect()
                    }
                    CorrelationField::ProcessId => text(
                        event
                            .fields
                            .get("process_id")
                            .or_else(|| event.fields.get("ProcessId")),
                    )
                    .into_iter()
                    .collect(),
                    CorrelationField::ParentProcessId => text(
                        event
                            .fields
                            .get("parent_process_id")
                            .or_else(|| event.fields.get("ParentProcessId")),
                    )
                    .into_iter()
                    .collect(),
                    CorrelationField::Ioc => {
                        let connection = self.connect()?;
                        let mut stmt=connection.prepare("SELECT CAST(ioc_id AS TEXT) FROM ioc_observations WHERE event_id=? LIMIT100".replace("LIMIT100","LIMIT 100").as_str())?;
                        let values = stmt
                            .query_map([event.event.id], |r| r.get::<_, String>(0))?
                            .collect::<rusqlite::Result<Vec<_>>>()?;
                        values
                    }
                    CorrelationField::RuleMatch => {
                        let connection = self.connect()?;
                        let mut stmt = connection.prepare(
                            "SELECT rule_id FROM alerts WHERE event_id=? LIMIT100"
                                .replace("LIMIT100", "LIMIT 100")
                                .as_str(),
                        )?;
                        let values = stmt
                            .query_map([event.event.id], |r| r.get::<_, String>(0))?
                            .collect::<rusqlite::Result<Vec<_>>>()?;
                        values
                    }
                };
                for value in values {
                    let value = if matches!(
                        field,
                        CorrelationField::ProcessId | CorrelationField::ParentProcessId
                    ) {
                        format!(
                            "{}:{value}",
                            event.event.host.as_deref().unwrap_or("unknown-host")
                        )
                    } else {
                        value
                    };
                    keys.entry((name.clone(), value))
                        .or_default()
                        .push((time, event.event.id));
                }
            }
        }
        let mut groups = Vec::new();
        for ((relationship, value), list) in keys {
            let mut start = 0;
            for end in 0..list.len() {
                while list[end].0 - list[start].0 > request.window_ms as i64 {
                    start += 1;
                }
                if end - start >= 1 && groups.len() < 100 {
                    let ids = list[start..=end]
                        .iter()
                        .map(|v| v.1)
                        .take(100)
                        .collect::<Vec<_>>();
                    groups.push(CorrelationGroup {
                        id: uuid::Uuid::new_v4().to_string(),
                        relationship: relationship.clone(),
                        value: value.clone(),
                        event_ids: ids,
                        first_seen: list[start].0,
                        last_seen: list[end].0,
                        hypothesis: true,
                    });
                }
            }
        }
        if !request.sequence.is_empty() {
            let mut matches = Vec::new();
            for step in &request.sequence {
                let mut query = request.scope.clone();
                query.query = if query.query.is_empty() {
                    step.clone()
                } else {
                    format!("({}) AND ({step})", query.query)
                };
                query.limit = 100;
                query.cursor = None;
                let mut ids = BTreeSet::new();
                loop {
                    let page = self.query_events(&query)?;
                    for event in page.items {
                        ids.insert(event.id);
                    }
                    if ids.len() >= 2000 {
                        break;
                    }
                    match page.next_cursor {
                        Some(id) => query.cursor = Some(id),
                        None => break,
                    }
                }
                matches.push(ids);
            }
            for start in 0..events.len() {
                if !matches[0].contains(&events[start].event.id) {
                    continue;
                }
                let Some(first) = events[start].event.timestamp else {
                    continue;
                };
                let mut selected = vec![events[start].event.id];
                let mut position = start;
                for step in matches.iter().skip(1) {
                    let next = ((position + 1)..events.len()).find(|&index| {
                        events[index]
                            .event
                            .timestamp
                            .is_some_and(|time| time - first <= request.window_ms as i64)
                            && step.contains(&events[index].event.id)
                    });
                    if let Some(index) = next {
                        position = index;
                        selected.push(events[index].event.id);
                    } else {
                        break;
                    }
                }
                if selected.len() == matches.len() && groups.len() < 100 {
                    groups.push(CorrelationGroup {
                        id: uuid::Uuid::new_v4().to_string(),
                        relationship: "sequence".into(),
                        value: request.sequence.join(" → "),
                        event_ids: selected,
                        first_seen: first,
                        last_seen: events[position].event.timestamp.unwrap_or(first),
                        hypothesis: true,
                    });
                }
            }
        }
        let examined = events.len() as u64;
        Ok(CorrelationResult{truncated:total>examined||groups.len()>=100,groups,events_examined:examined,total_matching_events:total,limitations:vec!["Correlation is an investigation hypothesis, not proof of an incident.".into(),"Missing event timestamps are excluded. Event selection is bounded; process IDs without hosts are ambiguous.".into()]})
    }
}
