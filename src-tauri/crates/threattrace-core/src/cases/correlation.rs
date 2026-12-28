//! Correlation reads one snapshot of bounded projections. A shared value or a
//! sequence is a lead for the analyst, never a claim of causality.
use super::models::*;
use crate::{
    db::{append_filters, event_row, SUMMARY_COLUMNS},
    jobs::{BackgroundJob, JobContext, JobService},
    models::SortDirection,
    query, CoreError, Database, Result,
};
use rusqlite::{params, params_from_iter, types::Value, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

const GROUP_CAP: usize = 100;
const LINK_CAP: usize = 40_000;
const RESULT_BYTES: usize = 2 * 1024 * 1024;
type Point = (i64, i64); // timestamp, stable local event ID
type Keys = BTreeMap<(String, String), BTreeSet<Point>>;
#[derive(Serialize, Deserialize)]
pub(super) struct Snapshot {
    request: CorrelationRequest,
    result: CorrelationResult,
    timeline: Vec<i64>,
}
#[derive(Clone)]
pub struct CorrelationService {
    db: Database,
    jobs: JobService,
}
impl CorrelationService {
    pub fn new(db: Database) -> Self {
        Self {
            jobs: JobService::single_worker(db.clone()),
            db,
        }
    }
    pub fn cancel(&self, id: &str) -> Result<()> {
        self.jobs.cancel(id)
    }
    pub fn latest(&self) -> Result<Option<BackgroundJob>> {
        let mut job = self.jobs.list(Some("correlation"))?.into_iter().next();
        if let Some(j) = &mut job {
            j.result = None;
        }
        Ok(job)
    }
    pub async fn start(&self, request: CorrelationRequest) -> Result<BackgroundJob> {
        validate(&request)?;
        let db = self.db.clone();
        self.jobs
            .start(
                "correlation",
                "Local event correlation".into(),
                0,
                move |ctx| {
                    let snapshot = db.correlation_snapshot(&request, Some(&ctx));
                    ctx.check()?;
                    let output = serde_json::to_string(&snapshot?)?;
                    if output.len() > RESULT_BYTES {
                        return Err(CoreError::Validation(
                            "Correlation result too large. Narrow the scope.".into(),
                        ));
                    }
                    ctx.check()?;
                    Ok(output)
                },
            )
            .await
    }
}
fn validate(r: &CorrelationRequest) -> Result<()> {
    if !(1_000..=86_400_000).contains(&r.window_ms)
        || !(1..=2_000).contains(&r.max_events)
        || r.fields.len() > 9
        || r.sequence.len() > 16
        || r.sequence
            .iter()
            .any(|s| s.trim().is_empty() || s.len() > 512)
        || (r.fields.is_empty() && r.sequence.is_empty())
        || r.scope.cursor.is_some()
    {
        return Err(CoreError::Validation("Choose fields or a sequence, a 1 s–24 h window, up to 16 steps and 1–2,000 events without a cursor.".into()));
    }
    query::compile(&r.scope.query)?;
    for s in &r.sequence {
        query::compile(s)?;
    }
    Ok(())
}
fn check(ctx: Option<&JobContext>) -> Result<()> {
    ctx.map_or(Ok(()), JobContext::check)
}
fn pid(value: Option<String>) -> Option<u32> {
    let value = value?;
    let s = value.trim();
    let id = match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(hex) => u32::from_str_radix(hex, 16).ok()?,
        None => s.parse().ok()?,
    };
    (id > 0).then_some(id)
}
#[derive(Default)]
struct Matches {
    groups: Vec<CorrelationGroup>,
    seen: BTreeSet<(String, String, Vec<i64>)>,
    truncated: bool,
}
impl Matches {
    fn push(&mut self, kind: &str, value: &str, points: &[Point]) {
        if points.is_empty() {
            return;
        }
        let ids = points.iter().map(|p| p.1).collect::<Vec<_>>();
        if !self
            .seen
            .insert((kind.to_owned(), value.to_owned(), ids.clone()))
        {
            return;
        }
        if self.groups.len() >= GROUP_CAP {
            self.truncated = true;
            return;
        }
        self.groups.push(CorrelationGroup {
            id: uuid::Uuid::new_v4().to_string(),
            relationship: kind.into(),
            value: value.into(),
            event_ids: ids,
            first_seen: points[0].0,
            last_seen: points[points.len() - 1].0,
            hypothesis: true,
        });
    }
    fn windows(&mut self, keys: Keys, window: u64, ctx: Option<&JobContext>) -> Result<()> {
        for ((field, value), points) in keys {
            check(ctx)?;
            if self.truncated && self.groups.len() >= GROUP_CAP {
                break;
            }
            let list = points.into_iter().collect::<Vec<_>>();
            let mut start = 0;
            for end in 0..list.len() {
                while list[end].0.abs_diff(list[start].0) > window {
                    start += 1;
                }
                // Emit only maximal windows. For long runs preserve the last
                // member as the first observation in the next bounded group.
                if end > start
                    && (end - start == 99
                        || end + 1 == list.len()
                        || list[end + 1].0.abs_diff(list[start].0) > window)
                {
                    self.push(&field, &value, &list[start..=end]);
                    if end - start == 99 {
                        start = end;
                    }
                }
            }
        }
        Ok(())
    }
}
impl Database {
    pub fn correlate_events(&self, request: &CorrelationRequest) -> Result<CorrelationResult> {
        Ok(self.correlation_snapshot(request, None)?.result)
    }
    pub(super) fn correlation_snapshot(
        &self,
        request: &CorrelationRequest,
        context: Option<&JobContext>,
    ) -> Result<Snapshot> {
        validate(request)?;
        check(context)?;
        let mut conn = self.connect()?;
        if let Some(ctx) = context {
            let token = ctx.cancellation.clone();
            conn.progress_handler(5000, Some(move || token.is_cancelled()))?;
        }
        let tx = conn.transaction()?;
        let scope = &request.scope;
        let compiled = query::compile(&scope.query)?;
        let mut filter = format!(" WHERE ({})", compiled.sql);
        let mut args = compiled.parameters;
        append_filters(
            &mut filter,
            &mut args,
            scope.from,
            scope.to,
            &scope.severity,
            scope.source.as_deref(),
        )?;
        let total = tx.query_row(
            &format!("SELECT count(*) FROM events e{filter}"),
            params_from_iter(args.iter()),
            |row| row.get::<_, i64>(0),
        )? as u64;
        let target = total.min(request.max_events as u64);
        if let Some(ctx) = context {
            ctx.progress_memory(0, target)?;
        }
        let direction = match scope.direction {
            SortDirection::Asc => "ASC",
            SortDirection::Desc => "DESC",
        };
        let projection=format!("SELECT e.id,e.timestamp,e.host,e.user,e.source_ip,e.destination_ip,e.event_type,
           substr(CAST(coalesce(json_extract(e.fields,'$.process_id'),json_extract(e.fields,'$.ProcessId'),
            json_extract(e.fields,'$.ProcessID'),json_extract(e.fields,'$.NewProcessId'),json_extract(e.fields,'$.\"Execution.ProcessID\"')) AS TEXT),1,32),
           substr(CAST(coalesce(json_extract(e.fields,'$.parent_process_id'),json_extract(e.fields,'$.ParentProcessId'),
            json_extract(e.fields,'$.ParentProcessID'),json_extract(e.fields,'$.CreatorProcessId')) AS TEXT),1,32)
            FROM events e{filter} ORDER BY e.id {direction} LIMIT ?");
        args.push(Value::Integer(i64::from(request.max_events)));
        let mut keys = Keys::new();
        let mut processes = BTreeMap::<(String, u32), BTreeSet<Point>>::new();
        let mut children = Vec::new();
        let mut timed = Vec::new();
        let mut missing = Vec::new();
        let mut stmt = tx.prepare(&projection)?;
        let mut rows = stmt.query(params_from_iter(args.iter()))?;
        let mut examined = 0;
        let mut matches = Matches::default();
        use CorrelationField::*;
        while let Some(row) = rows.next()? {
            check(context)?;
            examined += 1;
            if let Some(ctx) = context.filter(|_| examined % 100 == 0) {
                ctx.progress_memory(examined, target)?;
            }
            let id: i64 = row.get(0)?;
            let Some(time) = row.get::<_, Option<i64>>(1)? else {
                missing.push(id);
                continue;
            };
            let point = (time, id);
            timed.push(point);
            let host = row
                .get::<_, Option<String>>(2)?
                .filter(|v| !v.trim().is_empty());
            for (field, key, column) in [
                (Host, "host", 2),
                (User, "user", 3),
                (SourceIp, "source_ip", 4),
                (DestinationIp, "destination_ip", 5),
                (EventType, "event_type", 6),
            ] {
                if request.fields.contains(&field) {
                    if let Some(v) = row
                        .get::<_, Option<String>>(column)?
                        .filter(|v| !v.trim().is_empty())
                    {
                        keys.entry((key.into(), v)).or_default().insert(point);
                    }
                }
            }
            let Some(host) = host else {
                continue;
            };
            if request.fields.contains(&ProcessId) || request.fields.contains(&ParentProcessId) {
                if let Some(p) = pid(row.get(7)?) {
                    if request.fields.contains(&ProcessId) {
                        keys.entry(("process_id".into(), format!("{host}:{p}")))
                            .or_default()
                            .insert(point);
                    }
                    processes
                        .entry((host.clone(), p))
                        .or_default()
                        .insert(point);
                }
                if let Some(p) = pid(row.get(8)?) {
                    if request.fields.contains(&ParentProcessId) {
                        keys.entry(("parent_process_id".into(), format!("{host}:{p}")))
                            .or_default()
                            .insert(point);
                    }
                    children.push(((host, p), point));
                }
            }
        }
        drop(rows);
        drop(stmt);
        timed.sort_unstable();
        let mut timeline = timed.iter().map(|p| p.1).collect::<Vec<_>>();
        let ids = serde_json::to_string(&timeline)?;
        let times = timed.iter().map(|p| (p.1, p.0)).collect::<BTreeMap<_, _>>();
        sequences(&tx, request, &ids, &timed, &mut matches, context)?;
        for (key, child) in children {
            check(context)?;
            if let Some(parent) = processes
                .get(&key)
                .and_then(|v| v.range(..child).next_back())
            {
                if child.0.abs_diff(parent.0) <= request.window_ms {
                    matches.push(
                        "possible_parent",
                        &format!("{}:{}", key.0, key.1),
                        &[*parent, child],
                    );
                }
            }
        }
        for (field,name,sql) in [
            (Ioc,"ioc","SELECT o.event_id,CAST(o.ioc_id AS TEXT) FROM json_each(?) j CROSS JOIN ioc_observations o ON o.event_id=j.value ORDER BY j.key,o.ioc_id LIMIT ?"),
            (RuleMatch,"rule_match","SELECT a.event_id,a.rule_id FROM json_each(?) j CROSS JOIN alerts a ON a.event_id=j.value ORDER BY j.key,a.id LIMIT ?")
        ]{
            if !request.fields.contains(&field){continue;}
            let mut stmt=tx.prepare(sql)?;
            let mut rows=stmt.query(params![ids,LINK_CAP as i64+1])?;
            let mut count=0;
            while let Some(row)=rows.next()?{
                check(context)?;
                count+=1;
                if count>LINK_CAP{matches.truncated=true;break;}
                let id:i64=row.get(0)?;
                if let Some(t)=times.get(&id){
                    keys.entry((name.into(),row.get(1)?)).or_default().insert((*t,id));
                }
            }
        }
        matches.windows(keys, request.window_ms, context)?;
        if let Some(ctx) = context {
            ctx.progress_memory(examined, target)?;
        }
        timeline.extend(missing);
        let result=CorrelationResult{groups:matches.groups,events_examined:examined,total_matching_events:total,
            truncated:matches.truncated||total>examined,limitations:vec![
            "Shared values, event order and possible parents are hypotheses. PID reuse can produce unrelated matches.".into(),
            "Unknown times appear last and are excluded from matching. Equal times use event ID order. Process links require a known host.".into(),
            "At most 100 groups, 100 events per group and 40,000 associations per link type are considered.".into()]};
        Ok(Snapshot {
            request: request.clone(),
            result,
            timeline,
        })
    }

    pub fn correlation_page(
        &self,
        id: &str,
        group_offset: u32,
        timeline_offset: u32,
        group: Option<&str>,
    ) -> Result<CorrelationPage> {
        if id.len() > 64
            || group_offset > 100
            || timeline_offset > 2000
            || group.is_some_and(|v| v.len() > 64)
        {
            return Err(CoreError::Validation("Invalid correlation page.".into()));
        }
        let conn = self.connect()?;
        let data:String=conn.query_row("SELECT result FROM background_jobs WHERE kind='correlation' AND status='completed' AND id=? AND length(CAST(result AS BLOB))<=?",params![id,RESULT_BYTES as i64],|r|r.get(0))
          .optional()?.ok_or_else(||CoreError::NotFound("Completed correlation unavailable.".into()))?;
        let Snapshot {
            request,
            mut result,
            timeline,
        } = serde_json::from_str(&data).map_err(|_| {
            CoreError::Validation("Stored correlation could not be decoded.".into())
        })?;
        let ids = if let Some(group) = group {
            &result
                .groups
                .iter()
                .find(|g| g.id == group)
                .ok_or_else(|| CoreError::NotFound("Correlation group unavailable.".into()))?
                .event_ids
        } else {
            &timeline
        };
        let timeline_count = ids.len();
        let page = ids
            .iter()
            .skip(timeline_offset as usize)
            .take(25)
            .copied()
            .collect::<Vec<_>>();
        let mut stmt=conn.prepare(&format!("SELECT {SUMMARY_COLUMNS} FROM json_each(?) j JOIN events e ON e.id=j.value ORDER BY j.key"))?;
        let timeline = stmt
            .query_map([serde_json::to_string(&page)?], event_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let group_count = result.groups.len();
        result.groups = result
            .groups
            .into_iter()
            .skip(group_offset as usize)
            .take(10)
            .collect();
        Ok(CorrelationPage {
            request,
            result,
            group_count,
            timeline,
            timeline_count,
        })
    }
}
fn sequences(
    tx: &Connection,
    request: &CorrelationRequest,
    ids: &str,
    timed: &[Point],
    matches: &mut Matches,
    ctx: Option<&JobContext>,
) -> Result<()> {
    if request.sequence.is_empty() {
        return Ok(());
    }
    let mut steps = Vec::new();
    for step in &request.sequence {
        check(ctx)?;
        let mut compiled = query::compile(step)?;
        compiled.parameters.insert(0, Value::Text(ids.into()));
        let mut stmt = tx.prepare(&format!(
            "SELECT e.id FROM json_each(?) j CROSS JOIN events e ON e.id=j.value WHERE ({})",
            compiled.sql
        ))?;
        let set = stmt
            .query_map(params_from_iter(compiled.parameters.iter()), |r| {
                r.get::<_, i64>(0)
            })?
            .collect::<rusqlite::Result<BTreeSet<_>>>()?;
        steps.push(set);
    }
    let label = request.sequence.join(" → ");
    for (i, first) in timed.iter().enumerate() {
        check(ctx)?;
        if !steps[0].contains(&first.1) {
            continue;
        }
        let mut found = vec![*first];
        let mut candidates = timed[i + 1..]
            .iter()
            .take_while(|p| p.0.abs_diff(first.0) <= request.window_ms);
        for step in &steps[1..] {
            if let Some(next) = candidates.find(|p| step.contains(&p.1)) {
                found.push(*next);
            } else {
                break;
            }
        }
        if found.len() == steps.len() {
            matches.push("sequence", &label, &found);
            if matches.truncated {
                break;
            }
        }
    }
    Ok(())
}
