import { badgeClass, verdictLabel } from "../verdict";
import { VerdictIcon } from "./VerdictIcon";

export function VerdictBadge({ verdict }: { verdict: string }) {
  return (
    <span className={`badge ${badgeClass(verdict)}`}>
      <VerdictIcon verdict={verdict} />
      {verdictLabel(verdict)}
    </span>
  );
}
