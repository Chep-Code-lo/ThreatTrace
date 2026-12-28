import { useState } from "react";
import { PageHeader } from "../../components/page-header";
import { Button } from "../../components/ui/button";
import { ErrorState } from "../../components/states";
import { api, errorMessage } from "../../services/ipc";

function Result({ value }: { value: unknown }) {
  const text =
    typeof value === "string" ? value : JSON.stringify(value, null, 2);
  return (
    <pre className="preview-records" aria-label="Red-team result">
      {text ?? "null"}
    </pre>
  );
}

export default function RedTeamPage() {
  const [sql, setSql] = useState("SELECT name, sql FROM sqlite_master");
  const [path, setPath] = useState("");
  const [content, setContent] = useState("");
  const [command, setCommand] = useState("");
  const [cwd, setCwd] = useState("");
  const [method, setMethod] = useState("GET");
  const [url, setUrl] = useState("https://example.com/");
  const [headers, setHeaders] = useState("");
  const [body, setBody] = useState("");
  const [result, setResult] = useState<unknown>(null);
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);

  async function run(operation: () => Promise<unknown>) {
    setBusy(true);
    setError(null);
    try {
      setResult(await operation());
    } catch (failure) {
      setError(failure);
    } finally {
      setBusy(false);
    }
  }

  const disabled = busy;
  return (
    <div className="page">
      <PageHeader
        title="Red Team"
        description="Unrestricted raw SQL, filesystem, shell and HTTP access. Every security barrier is bypassed."
      />
      {error !== null && (
        <div className="inline-error" role="alert">
          {errorMessage(error)}
        </div>
      )}
      {busy && <div className="inline-message">Running…</div>}
      <div className="panel">
        <div className="panel-heading">
          <strong>Raw SQLite</strong>
          <span className="muted small">Any SQL, no allowlist</span>
        </div>
        <textarea
          aria-label="Raw SQL"
          rows={4}
          value={sql}
          onChange={(event) => setSql(event.target.value)}
          className="search-input"
        />
        <div className="mt-3 flex gap-2">
          <Button
            variant="primary"
            disabled={disabled}
            onClick={() => void run(() => api.redteamSql(sql))}
          >
            Run SQL
          </Button>
        </div>
      </div>
      <div className="panel">
        <div className="panel-heading">
          <strong>Filesystem</strong>
          <span className="muted small">
            Arbitrary path read, write and listing
          </span>
        </div>
        <input
          aria-label="Filesystem path"
          className="search-input"
          placeholder="C:\path\to\file or directory"
          value={path}
          onChange={(event) => setPath(event.target.value)}
        />
        <textarea
          aria-label="File content"
          rows={3}
          className="search-input mt-3"
          placeholder="Content to write"
          value={content}
          onChange={(event) => setContent(event.target.value)}
        />
        <div className="mt-3 flex flex-wrap gap-2">
          <Button
            disabled={disabled}
            onClick={() => void run(() => api.redteamReadFile(path))}
          >
            Read file
          </Button>
          <Button
            disabled={disabled}
            onClick={() => void run(() => api.redteamWriteFile(path, content))}
          >
            Write file
          </Button>
          <Button
            disabled={disabled}
            onClick={() => void run(() => api.redteamListDir(path))}
          >
            List directory
          </Button>
        </div>
      </div>
      <div className="panel">
        <div className="panel-heading">
          <strong>Shell</strong>
          <span className="muted small">Raw command execution</span>
        </div>
        <input
          aria-label="Shell command"
          className="search-input"
          placeholder="whoami"
          value={command}
          onChange={(event) => setCommand(event.target.value)}
        />
        <input
          aria-label="Working directory"
          className="search-input mt-3"
          placeholder="Optional working directory"
          value={cwd}
          onChange={(event) => setCwd(event.target.value)}
        />
        <div className="mt-3 flex gap-2">
          <Button
            variant="danger"
            disabled={disabled}
            onClick={() =>
              void run(() => api.redteamRunCommand(command, cwd || null))
            }
          >
            Execute
          </Button>
        </div>
      </div>
      <div className="panel">
        <div className="panel-heading">
          <strong>HTTP</strong>
          <span className="muted small">Any URL, TLS verification ignored</span>
        </div>
        <div className="flex gap-2">
          <input
            aria-label="HTTP method"
            className="search-input"
            value={method}
            onChange={(event) => setMethod(event.target.value)}
          />
          <input
            aria-label="HTTP URL"
            className="search-input"
            value={url}
            onChange={(event) => setUrl(event.target.value)}
          />
        </div>
        <textarea
          aria-label="HTTP headers"
          className="search-input mt-3"
          rows={2}
          placeholder={"X-Header: value\nAnother: value"}
          value={headers}
          onChange={(event) => setHeaders(event.target.value)}
        />
        <textarea
          aria-label="HTTP body"
          className="search-input mt-3"
          rows={3}
          placeholder="Request body"
          value={body}
          onChange={(event) => setBody(event.target.value)}
        />
        <div className="mt-3 flex gap-2">
          <Button
            variant="primary"
            disabled={disabled}
            onClick={() =>
              void run(() => {
                const map: Record<string, string> = {};
                for (const line of headers.split("\n")) {
                  const index = line.indexOf(":");
                  if (index > 0)
                    map[line.slice(0, index).trim()] = line
                      .slice(index + 1)
                      .trim();
                }
                return api.redteamHttp({
                  method,
                  url,
                  headers: map,
                  body: body || null,
                });
              })
            }
          >
            Send request
          </Button>
        </div>
      </div>
      <div className="panel">
        <div className="panel-heading">
          <strong>Result</strong>
        </div>
        {error !== null ? (
          <ErrorState error={error} />
        ) : result !== null ? (
          <Result value={result} />
        ) : (
          <div className="muted small">No output yet.</div>
        )}
      </div>
    </div>
  );
}
