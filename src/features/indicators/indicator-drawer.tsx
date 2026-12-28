import { useState } from "react";
import { Link } from "react-router-dom";
import { useMutation, useQuery } from "@tanstack/react-query";
import { Button } from "../../components/ui/button";
import { Dialog } from "../../components/ui/dialog";
import { LoadingState, ErrorState } from "../../components/states";
import { api } from "../../services/ipc";
import { formatTime } from "../../lib/utils";
import {
  kinds,
  verdicts,
  type IocDetail,
  type IocInput,
  type Kind,
  type Verdict,
} from "../../types/indicators";
import { Failure } from "../detection/controls";

interface Props {
  id: number | null;
  close: () => void;
  saved: () => void;
}
export function IndicatorDrawer({ id, close, saved }: Props) {
  const item = useQuery({
    queryKey: ["indicators", "detail", id],
    enabled: id !== null,
    queryFn: () => api.ioc(Number(id)),
    gcTime: 0,
  });
  return (
    <Dialog
      open
      side
      title={id ? "Indicator detail" : "Add indicator"}
      description={
        id
          ? "Local sources, observations and assessment"
          : "Existing normalized values will be updated."
      }
      onOpenChange={(open) => {
        if (!open) close();
      }}
    >
      {id && item.isPending ? (
        <LoadingState />
      ) : id && item.isError ? (
        <ErrorState error={item.error} retry={() => void item.refetch()} />
      ) : (
        <Assessment detail={item.data} saved={saved} />
      )}
    </Dialog>
  );
}

function Assessment({
  detail,
  saved,
}: {
  detail?: IocDetail;
  saved: () => void;
}) {
  const row = detail?.ioc;
  const [form, setForm] = useState<IocInput>({
    kind: row?.kind ?? "domain",
    value: row?.value ?? "",
    verdict: row?.verdict ?? "unknown",
    confidence: row?.confidence ?? 0,
    reputation: row?.reputation ?? "",
    source: row ? "Local analyst" : "",
    tags: row?.tags ?? [],
    watchlist: row?.watchlist ?? false,
  });
  const [tags, setTags] = useState(form.tags.join("\n"));
  const save = useMutation({
    mutationFn: () =>
      api.saveIoc({
        ...form,
        source: form.source.trim(),
        tags:
          tags === form.tags.join("\n")
            ? form.tags
            : tags
                .split("\n")
                .map((t) => t.trim())
                .filter(Boolean),
      }),
    onSuccess: saved,
  });
  function update(changes: Partial<IocInput>) {
    setForm({ ...form, ...changes });
  }
  return (
    <div className="detection-form">
      {row && (
        <>
          <Link
            className="detection-link"
            to={"/investigations?kind=ioc&item=" + row.id}
          >
            Link indicator to a case ↗
          </Link>
          <strong>
            {row.kind} · {row.value}
          </strong>
          <span className="small muted">
            First seen {formatTime(row.firstSeen)} · Last seen{" "}
            {formatTime(row.lastSeen)}
          </span>
        </>
      )}
      {detail && (
        <>
          <details>
            <summary>
              Sources · up to 100 most recent ({detail.sources.length})
            </summary>
            {detail.sources.map((s) => (
              <p key={s.source}>
                {s.source} · {formatTime(s.observedAt)}
              </p>
            ))}
          </details>
          <details>
            <summary>
              Observed events · latest 50 by import ID ({detail.events.length})
            </summary>
            {detail.events.length === 0 && <p>No linked events.</p>}
            {detail.events.map((e) => (
              <p key={e.id}>
                <Link className="detection-link" to={"/events?id=" + e.id}>
                  Event #{e.id} · {e.source} · {formatTime(e.timestamp)}
                </Link>
              </p>
            ))}
          </details>
          <details>
            <summary>
              Related alerts · latest 50 ({detail.alerts.length})
            </summary>
            {detail.alerts.length === 0 && <p>No linked alerts.</p>}
            {detail.alerts.map((a) => (
              <p key={a.id}>
                <Link className="detection-link" to={"/detection?id=" + a.id}>
                  Alert #{a.id} · {a.title} · {a.status}
                </Link>
              </p>
            ))}
          </details>
        </>
      )}
      <form
        className="detection-form"
        onSubmit={(e) => {
          e.preventDefault();
          if (!save.isPending) save.mutate();
        }}
      >
        {!row && (
          <>
            <label>
              Type
              <select
                value={form.kind}
                onChange={(e) => update({ kind: e.target.value as Kind })}
              >
                {kinds.map((k) => (
                  <option key={k}>{k}</option>
                ))}
              </select>
            </label>
            <label>
              Indicator value
              <input
                required
                maxLength={4096}
                value={form.value}
                onChange={(e) => update({ value: e.target.value })}
              />
            </label>
          </>
        )}
        <label>
          Local verdict
          <select
            value={form.verdict}
            onChange={(e) => update({ verdict: e.target.value as Verdict })}
          >
            {verdicts.map((v) => (
              <option key={v} value={v}>
                {v.replace("_", " ")}
              </option>
            ))}
          </select>
        </label>
        <label>
          Confidence (%)
          <input
            type="number"
            min="0"
            max="100"
            required
            value={form.confidence}
            onChange={(e) => update({ confidence: Number(e.target.value) })}
          />
        </label>
        <label>
          Assessment
          <textarea
            maxLength={1024}
            value={form.reputation}
            onChange={(e) => update({ reputation: e.target.value })}
          />
        </label>
        <label>
          Source attribution
          <input
            maxLength={256}
            required
            value={form.source}
            onChange={(e) => update({ source: e.target.value })}
          />
        </label>
        <label>
          Tags · one per line
          <textarea
            maxLength={4128}
            value={tags}
            onChange={(e) => setTags(e.target.value)}
          />
        </label>
        <div className="detection-actions">
          <input
            id="watch-indicator"
            type="checkbox"
            checked={form.watchlist}
            onChange={(e) => update({ watchlist: e.target.checked })}
          />
          <label htmlFor="watch-indicator">On watchlist</label>
        </div>
        <Failure error={save.error} />
        <Button type="submit" variant="primary" disabled={save.isPending}>
          {save.isPending ? "Saving…" : "Save indicator"}
        </Button>
      </form>
    </div>
  );
}
