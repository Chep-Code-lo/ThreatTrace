import { useMemo, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { useVirtualizer } from "@tanstack/react-virtual";
import { api } from "../../services/ipc";
import { PageHeader } from "../../components/page-header";
import { Dialog } from "../../components/ui/dialog";
import { ErrorState, LoadingState, EmptyState } from "../../components/states";
import { formatNumber } from "../../lib/utils";
import {
  defaultDashboardFilter,
  severities,
  type Severity,
  type DashboardFilter,
} from "../../types/contracts";
import type { Technique, AttackMatrix } from "../../types/attack";
import { Pager } from "../detection/controls";
import "../detection/detection.css";
import "./attack.css";

const order = [
  "reconnaissance",
  "resource-development",
  "initial-access",
  "execution",
  "persistence",
  "privilege-escalation",
  "stealth",
  "defense-impairment",
  "credential-access",
  "discovery",
  "lateral-movement",
  "collection",
  "command-and-control",
  "exfiltration",
  "impact",
];
export default function AttackPage() {
  const [severity, setSeverity] = useState<Severity | null>(null);
  const filter = {
    ...defaultDashboardFilter,
    severity: severity ? [severity] : [],
  };
  const matrix = useQuery({
    queryKey: ["attack", "coverage", filter],
    queryFn: () => api.attackMatrix(filter),
    staleTime: 0,
  });
  return (
    <div className="page">
      <PageHeader
        title="MITRE ATT&CK"
        description="Enterprise techniques mapped to current rules and historical local alerts."
        actions={
          <select
            aria-label="ATT&CK severity"
            value={severity ?? ""}
            onChange={(e) => setSeverity((e.target.value as Severity) || null)}
          >
            <option value="">All severities</option>
            {severities.map((s) => (
              <option key={s}>{s}</option>
            ))}
          </select>
        }
      />
      {matrix.isPending ? (
        <LoadingState />
      ) : matrix.isError ? (
        <ErrorState error={matrix.error} retry={() => void matrix.refetch()} />
      ) : (
        <Matrix key={severity ?? "all"} data={matrix.data} filter={filter} />
      )}
    </div>
  );
}
function Matrix({
  data,
  filter,
}: {
  data: AttackMatrix;
  filter: DashboardFilter;
}) {
  const [search, setSearch] = useState("");
  const [mode, setMode] = useState("all");
  const [tactic, setTactic] = useState("");
  const [selected, setSelected] = useState<Technique | null>(null);
  const holder = useRef<HTMLDivElement>(null);
  const columns = useMemo(() => {
    const term = search.trim().toLowerCase();
    const pool = data.techniques.filter(
      (t) =>
        (mode === "all" ||
          (mode === "observed"
            ? t.observedAlerts > 0
            : mode === "enabled"
              ? t.enabledRules > 0
              : t.mappedRules > 0)) &&
        (!term || (t.id + " " + t.name).toLowerCase().includes(term)),
    );
    return [...data.tactics]
      .sort((a, b) => order.indexOf(a.shortName) - order.indexOf(b.shortName))
      .filter((t) => !tactic || t.shortName === tactic)
      .map((t) => ({
        ...t,
        items: pool.filter((v) => v.tactics.includes(t.shortName)),
      }))
      .filter((t) => t.items.length);
  }, [data, search, mode, tactic]);
  const count = Math.max(0, ...columns.map((col) => col.items.length));
  const rows = useVirtualizer({
    count,
    getScrollElement: () => holder.current,
    estimateSize: () => 100,
    overscan: 3,
  });
  const layout = {
    gridTemplateColumns: "repeat(" + columns.length + ",minmax(186px,1fr))",
    minWidth: columns.length * 186,
  };
  function reset() {
    holder.current?.scrollTo?.(0, 0);
  }
  return (
    <>
      <section className="panel detection-overview">
        <div>
          <span className="small-label">Local Enterprise</span>
          <strong>{data.version}</strong>
        </div>
        <div>
          <span className="small-label">Techniques</span>
          <strong>{formatNumber(data.techniques.length)}</strong>
        </div>
        <div>
          <span className="small-label">With current rules</span>
          <strong>{formatNumber(data.totalMapped)}</strong>
        </div>
        <div>
          <span className="small-label">With observed alerts</span>
          <strong>{formatNumber(data.totalObserved)}</strong>
        </div>
      </section>
      <div className="filter-bar">
        <input
          aria-label="Find technique"
          value={search}
          placeholder="Technique ID or name"
          maxLength={160}
          onChange={(e) => {
            reset();
            setSearch(e.target.value);
          }}
        />
        <select
          aria-label="Tactic"
          value={tactic}
          onChange={(e) => {
            reset();
            setTactic(e.target.value);
          }}
        >
          <option value="">All tactics</option>
          {data.tactics.map((t) => (
            <option key={t.id} value={t.shortName}>
              {t.name}
            </option>
          ))}
        </select>
        <select
          aria-label="Coverage"
          value={mode}
          onChange={(e) => {
            reset();
            setMode(e.target.value);
          }}
        >
          <option value="all">All techniques</option>
          <option value="mapped">Mapped rules</option>
          <option value="enabled">Enabled rules</option>
          <option value="observed">Observed alerts</option>
        </select>
        <span className="small muted">
          Blue · enabled rules · Amber · historical matches
        </span>
      </div>
      <div className="muted small">{data.limitations.join(" ")}</div>
      <div
        ref={holder}
        className="panel attack-grid"
        aria-label="Enterprise technique matrix"
      >
        {!count ? (
          <EmptyState
            title="No matching techniques"
            description="Change the tactic, severity, coverage or search."
          />
        ) : (
          <>
            <div className="attack-head" style={layout}>
              {columns.map((c) => (
                <button
                  key={c.id}
                  onClick={() => {
                    reset();
                    setTactic(tactic ? "" : c.shortName);
                  }}
                  title={tactic ? "Show all tactics" : "Focus this tactic"}
                >
                  {c.name}
                  <small>
                    {c.id} · {c.items.length}
                  </small>
                </button>
              ))}
            </div>
            <div
              style={{
                ...layout,
                height: rows.getTotalSize(),
                position: "relative",
              }}
            >
              {rows.getVirtualItems().map((row) => (
                <div
                  className="attack-line"
                  style={{
                    ...layout,
                    transform: "translateY(" + row.start + "px)",
                  }}
                  key={row.key}
                >
                  {columns.map((c) => {
                    const t = c.items[row.index];
                    return t ? (
                      <button
                        key={c.id}
                        className={
                          t.observedAlerts
                            ? "seen"
                            : t.enabledRules
                              ? "mapped"
                              : ""
                        }
                        title={t.name}
                        onClick={() => setSelected(t)}
                      >
                        <small>{t.id}</small>
                        <span>{t.name}</span>
                        <small>
                          {t.enabledRules}/{t.mappedRules} enabled ·{" "}
                          {t.observedAlerts} alerts
                        </small>
                      </button>
                    ) : (
                      <div key={c.id} />
                    );
                  })}
                </div>
              ))}
            </div>
          </>
        )}
      </div>
      <span className="small muted">Local dataset · {data.source}</span>
      {selected && (
        <TechniqueDrawer
          item={selected}
          filter={filter}
          close={() => setSelected(null)}
        />
      )}
    </>
  );
}
function TechniqueDrawer({
  item,
  filter,
  close,
}: {
  item: Technique;
  filter: DashboardFilter;
  close: () => void;
}) {
  const [pages, setPages] = useState<number[]>([]);
  const cursor = pages.at(-1) ?? null;
  const detail = useQuery({
    queryKey: ["attack", "technique", item.id, filter, cursor],
    queryFn: () => api.technique(item.id, filter, cursor),
    gcTime: 0,
  });
  const next = detail.data?.nextCursor;
  return (
    <Dialog
      open
      side
      title={item.id + " · " + item.name}
      description={item.tactics.join(" · ")}
      onOpenChange={(open) => {
        if (!open) close();
      }}
    >
      {detail.isPending ? (
        <LoadingState />
      ) : detail.isError ? (
        <ErrorState error={detail.error} retry={() => void detail.refetch()} />
      ) : (
        <div className="detection-form">
          <div>
            {item.mappedRules} mapped rules · {item.observedAlerts} alerts ·{" "}
            {item.relatedEvents} events · {item.relatedInvestigations} cases
          </div>
          {item.parentId && <span>Parent technique · {item.parentId}</span>}
          <details>
            <summary>Technique description</summary>
            <p className="attack-description">
              {detail.data.description ||
                "No description in the local dataset."}
            </p>
          </details>
          <strong>Current rule coverage</strong>
          {!detail.data.rules.length && (
            <p>No current rules match this severity.</p>
          )}
          {detail.data.rules.map((r) => (
            <div key={r.id}>
              {r.name} · v{r.version} · {r.severity} ·{" "}
              {r.enabled ? "enabled" : "disabled"}
              <div className="muted small">{r.id}</div>
            </div>
          ))}
          {item.mappedRules > 100 && (
            <span>Showing the first 100 current rules.</span>
          )}
          <strong>Observed alerts</strong>
          {!detail.data.alerts.length && (
            <span>No matching historical alerts.</span>
          )}
          {detail.data.alerts.map((a) => (
            <div key={a.id}>
              <Link className="detection-link" to={"/detection?id=" + a.id}>
                {a.title} · #{a.id}
              </Link>
              <div className="small muted">
                {a.severity} · {a.ruleId} v{a.ruleVersion} ·{" "}
                <Link className="detection-link" to={"/events?id=" + a.eventId}>
                  Event #{a.eventId}
                </Link>
              </div>
            </div>
          ))}
          {(next || pages.length > 0) && (
            <Pager
              back={
                pages.length ? () => setPages(pages.slice(0, -1)) : undefined
              }
              next={next ? () => setPages([...pages, next]) : undefined}
            />
          )}
          <strong>Cases linked to these alerts</strong>
          {!detail.data.cases.length && <span>No linked cases.</span>}
          {detail.data.cases.map((c) => (
            <Link
              key={c.id}
              className="detection-link"
              to={"/investigations?id=" + encodeURIComponent(c.id)}
            >
              {c.title}
            </Link>
          ))}
          {item.relatedInvestigations > 100 && (
            <span>Showing the first 100 linked cases.</span>
          )}
          {!!detail.data.references.length && (
            <details>
              <summary>Reference URLs · offline</summary>
              {detail.data.references.map((s, i) => (
                <p key={i}>{s}</p>
              ))}
            </details>
          )}
        </div>
      )}
    </Dialog>
  );
}
