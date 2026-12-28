import { useState } from "react";
import { Link } from "react-router-dom";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { api } from "../../services/ipc";
import { Button } from "../../components/ui/button";
import { PageHeader } from "../../components/page-header";
import { SeverityBadge } from "../../components/severity-badge";
import { ErrorState, LoadingState } from "../../components/states";
import { formatTime } from "../../lib/utils";
import {
  artifactKinds,
  type CaseDetail,
  type ArtifactKind,
  type ArtifactReference,
} from "../../types/investigations";
import { Failure, Pager } from "../detection/controls";
import { CaseEditor } from "./case-editor";

interface Props {
  id: string;
  pending?: { kind: ArtifactKind; id: string };
  done: () => void;
  back: () => void;
}
const tabs = ["Timeline", "Notes", "Linked items", "Activity"] as const;
function destination(kind: string, id: string) {
  const route =
    kind === "event"
      ? "events"
      : kind === "ioc"
        ? "indicators"
        : kind === "alert"
          ? "detection"
          : kind === "evidence"
            ? "evidence"
            : null;
  return route ? "/" + route + "?id=" + encodeURIComponent(id) : null;
}
export function CaseWorkspace(props: Props) {
  const item = useQuery({
    queryKey: ["cases", "detail", props.id],
    queryFn: () => api.investigation(props.id),
    gcTime: 0,
  });
  if (item.isPending) return <LoadingState />;
  if (item.isError)
    return (
      <div className="page">
        <Button onClick={props.back}>All cases</Button>
        <ErrorState error={item.error} retry={() => void item.refetch()} />
      </div>
    );
  return <Workspace {...props} detail={item.data} />;
}

function Workspace({
  id,
  pending,
  done,
  back,
  detail,
}: Props & { detail: CaseDetail }) {
  const item = detail.investigation;
  const [edit, setEdit] = useState(false);
  const [tab, setTab] = useState<(typeof tabs)[number]>(
    pending ? "Linked items" : "Timeline",
  );
  const [actor, setActor] = useState(item.assignedAnalyst);
  const [note, setNote] = useState("");
  const [kind, setKind] = useState<ArtifactKind>(pending?.kind ?? "event");
  const [ref, setRef] = useState(pending?.id ?? "");
  const [notice, setNotice] = useState("");
  const client = useQueryClient();
  async function refresh() {
    await client.invalidateQueries({ queryKey: ["cases"] });
    void client.invalidateQueries({ queryKey: ["indicators", "detail"] });
    void client.invalidateQueries({ queryKey: ["detection", "alert"] });
  }
  const add = useMutation({
    mutationFn: () =>
      api.addNote({
        investigationId: id,
        analyst: actor.trim(),
        text: note.trim(),
      }),
    onSuccess: async () => {
      setNote("");
      await refresh();
      setNotice("Note recorded.");
    },
  });
  const link = useMutation({
    mutationFn: ({
      type,
      value,
      remove,
    }: {
      type: ArtifactKind;
      value: string;
      remove: boolean;
    }) =>
      api.linkArtifact(
        {
          investigationId: id,
          actor: actor.trim(),
          kind: type,
          artifactId: value,
        },
        remove,
      ),
    onSuccess: async (_, op) => {
      if (!op.remove) {
        setRef("");
        done();
      }
      await refresh();
      setNotice(
        op.remove
          ? "Item detached. Original records preserved."
          : "Item linked to case.",
      );
    },
  });
  const limited =
    detail.notesTotal > detail.notes.length ||
    detail.artifactsTotal > detail.artifacts.length;
  return (
    <div className="page case-workspace">
      <PageHeader
        title={item.title}
        description={"Case " + id}
        actions={
          <>
            <Button onClick={back}>All cases</Button>
            <Link
              className="detection-link"
              to={"/evidence?case=" + encodeURIComponent(id)}
            >
              Acquire evidence ↗
            </Link>
            <Button variant="primary" onClick={() => setEdit(true)}>
              Edit case
            </Button>
          </>
        }
      />
      <section className="panel detection-scan detection-form">
        <div className="detection-actions">
          <SeverityBadge severity={item.severity} />
          <strong>{item.status.replace("_", " ")}</strong>
          <span>Assigned to {item.assignedAnalyst || "no analyst"}</span>
          <span className="muted">
            Updated {formatTime(item.updatedAt)} · {detail.artifactsTotal}{" "}
            linked · {detail.notesTotal}{" "}
            {detail.notesTotal === 1 ? "note" : "notes"}
          </span>
        </div>
        {item.tags.length > 0 && (
          <div className="small muted">{item.tags.join(" · ")}</div>
        )}
        {item.description && (
          <div className="case-prose">{item.description}</div>
        )}
        {(["findings", "conclusion", "recommendations"] as const).map(
          (k) =>
            item[k] && (
              <details key={k}>
                <summary>{k.charAt(0).toUpperCase() + k.slice(1)}</summary>
                <div className="case-prose">{item[k]}</div>
              </details>
            ),
        )}
      </section>
      <section className="panel">
        <div className="panel-heading">
          <div className="detection-actions">
            {tabs.map((label) => (
              <Button
                key={label}
                variant={label === tab ? "primary" : "ghost"}
                aria-pressed={label === tab}
                onClick={() => {
                  setTab(label);
                  setNotice("");
                }}
              >
                {label}
              </Button>
            ))}
          </div>
        </div>
        <div className="detection-scan detection-form">
          {limited && tab !== "Activity" && (
            <p className="muted">
              Showing the latest 100 links and 100 notes at most. Activity has
              the full operation history.
            </p>
          )}
          {notice && <div role="status">{notice}</div>}
          {(tab === "Notes" || tab === "Linked items") && (
            <label>
              Acting analyst
              <input
                required
                maxLength={256}
                value={actor}
                onChange={(e) => setActor(e.target.value)}
              />
            </label>
          )}
          {tab === "Timeline" && (
            <>
              <span className="small muted">
                Event times, evidence import times, alert and indicator link
                times, case creation and notes. Unknown times appear last.
              </span>
              {detail.timeline.map((entry) => {
                const url = destination(entry.kind, entry.referenceId);
                return (
                  <div key={entry.id} className="case-row">
                    <span className="muted">{formatTime(entry.timestamp)}</span>
                    <strong>{entry.kind}</strong>
                    {url ? (
                      <Link className="detection-link" to={url}>
                        {entry.title || "#" + entry.referenceId}
                      </Link>
                    ) : (
                      <span>{entry.title}</span>
                    )}
                  </div>
                );
              })}
            </>
          )}
          {tab === "Notes" && (
            <>
              <form
                className="detection-form"
                onSubmit={(e) => {
                  e.preventDefault();
                  if (!add.isPending) add.mutate();
                }}
              >
                <label>
                  Analyst note
                  <textarea
                    required
                    maxLength={8192}
                    value={note}
                    onChange={(e) => setNote(e.target.value)}
                  />
                </label>
                <Failure error={add.error} />
                <div>
                  <Button
                    type="submit"
                    variant="primary"
                    disabled={!actor.trim() || !note.trim() || add.isPending}
                  >
                    Add note
                  </Button>
                </div>
              </form>
              {!detail.notes.length && (
                <p className="muted">No analyst notes yet.</p>
              )}
              {detail.notes.map((n) => (
                <div key={n.id}>
                  <strong>{n.analyst}</strong> · {formatTime(n.createdAt)}
                  <p className="case-prose">{n.text}</p>
                </div>
              ))}
            </>
          )}
          {tab === "Linked items" && (
            <>
              <form
                className="detection-actions"
                onSubmit={(e) => {
                  e.preventDefault();
                  if (!link.isPending)
                    link.mutate({
                      type: kind,
                      value: ref.trim(),
                      remove: false,
                    });
                }}
              >
                <select
                  aria-label="Item type"
                  value={kind}
                  onChange={(e) => setKind(e.target.value as ArtifactKind)}
                >
                  {artifactKinds.map((k) => (
                    <option key={k}>{k}</option>
                  ))}
                </select>
                <input
                  aria-label="Item ID"
                  required
                  maxLength={64}
                  value={ref}
                  placeholder={
                    kind === "evidence" ? "Evidence UUID" : "Local numeric ID"
                  }
                  onChange={(e) => setRef(e.target.value)}
                />
                <Button
                  variant="primary"
                  type="submit"
                  disabled={!actor.trim() || !ref.trim() || link.isPending}
                >
                  Link item
                </Button>
              </form>
              <Failure error={link.error} />
              {!detail.artifacts.length && (
                <p className="muted">
                  No items linked yet. Bookmark an event from Explorer or enter
                  its local ID here.
                </p>
              )}
              {detail.artifacts.map((a) => (
                <Artifact
                  key={a.kind + a.id}
                  item={a}
                  disabled={!actor.trim() || link.isPending}
                  remove={() =>
                    link.mutate({ type: a.kind, value: a.id, remove: true })
                  }
                />
              ))}
            </>
          )}
          {tab === "Activity" && <Activity id={id} />}
        </div>
      </section>
      {edit && (
        <CaseEditor
          item={item}
          close={() => setEdit(false)}
          saved={() => setEdit(false)}
        />
      )}
    </div>
  );
}
function Artifact({
  item,
  disabled,
  remove,
}: {
  item: ArtifactReference;
  disabled: boolean;
  remove: () => void;
}) {
  const url = destination(item.kind, item.id);
  const [confirm, setConfirm] = useState(false);
  return (
    <div className="case-row">
      <span>{formatTime(item.attachedAt)}</span>
      <strong>{item.kind}</strong>
      <div className="detection-actions">
        {url ? (
          <Link className="detection-link" to={url}>
            Open #{item.id}
          </Link>
        ) : (
          item.id
        )}
        {confirm ? (
          <>
            <Button
              size="sm"
              variant="danger"
              disabled={disabled}
              onClick={remove}
            >
              Confirm detach
            </Button>
            <Button size="sm" onClick={() => setConfirm(false)}>
              Keep
            </Button>
          </>
        ) : (
          <Button
            size="sm"
            disabled={disabled}
            onClick={() => setConfirm(true)}
          >
            Detach
          </Button>
        )}
      </div>
    </div>
  );
}
function Activity({ id }: { id: string }) {
  const [pages, setPages] = useState<number[]>([]);
  const cursor = pages.at(-1) ?? null;
  const page = useQuery({
    queryKey: ["cases", "activity", id, cursor],
    queryFn: () => api.activity(id, cursor),
  });
  if (page.isPending) return <LoadingState />;
  if (page.isError)
    return <ErrorState error={page.error} retry={() => void page.refetch()} />;
  const next = page.data.nextCursor;
  return (
    <>
      {!page.data.items.length && <span>No activity recorded.</span>}
      {page.data.items.map((row) => (
        <div className="case-row" key={row.id}>
          <span>{formatTime(row.timestamp)}</span>
          <strong>{row.actor || "Unattributed"}</strong>
          <span>
            {row.action.replaceAll("_", " ")} {row.status?.replace("_", " ")}{" "}
            {row.kind} {row.artifactId}
          </span>
        </div>
      ))}
      <Pager
        next={next ? () => setPages([...pages, next]) : undefined}
        back={pages.length ? () => setPages(pages.slice(0, -1)) : undefined}
      />
    </>
  );
}
