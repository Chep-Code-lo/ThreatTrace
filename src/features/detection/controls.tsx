import { Button } from "../../components/ui/button";
import { errorMessage } from "../../services/ipc";
export function Pager({
  back,
  next,
}: {
  back?: () => void;
  next?: () => void;
}) {
  return (
    <div className="detection-actions">
      <Button size="sm" disabled={!back} onClick={back}>
        Previous
      </Button>
      <Button size="sm" disabled={!next} onClick={next}>
        Next
      </Button>
    </div>
  );
}
export function Failure({ error }: { error: unknown }) {
  return error ? (
    <p className="inline-error" role="alert">
      {errorMessage(error)}
    </p>
  ) : null;
}
