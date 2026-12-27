import { AlertCircle, Database, LoaderCircle } from "lucide-react";
import type { ReactNode } from "react";
import { errorMessage } from "../services/ipc";
import { Button } from "./ui/button";
export function LoadingState({
  label = "Loading local data…",
}: {
  label?: string;
}) {
  return (
    <div className="state-panel" role="status">
      <LoaderCircle size={26} className="spin" />
      <p>{label}</p>
    </div>
  );
}
export function ErrorState({
  error,
  retry,
}: {
  error: unknown;
  retry?: () => void;
}) {
  return (
    <div className="state-panel error-panel" role="alert">
      <AlertCircle size={28} />
      <h3>Unable to load data</h3>
      <p>{errorMessage(error)}</p>
      {retry && <Button onClick={retry}>Try again</Button>}
    </div>
  );
}
export function EmptyState({
  title,
  description,
  action,
}: {
  title: string;
  description: string;
  action?: ReactNode;
}) {
  return (
    <div className="state-panel">
      <div className="state-icon">
        <Database size={28} />
      </div>
      <h3>{title}</h3>
      <p>{description}</p>
      {action}
    </div>
  );
}
