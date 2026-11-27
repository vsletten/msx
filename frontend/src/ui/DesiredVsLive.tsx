import type { ReactNode } from "react";

export interface DesiredVsLiveProps {
  /** What the tenant looks like now (neutral cell). */
  live: ReactNode;
  /** What the tenant looks like after the step (success tint). */
  after: ReactNode;
}

export function DesiredVsLive({ live, after }: DesiredVsLiveProps) {
  return (
    <div className="diff">
      <div className="live">
        <span className="lbl">Live now</span>
        {live}
      </div>
      <div className="want">
        <span className="lbl">After this step</span>
        {after}
      </div>
    </div>
  );
}
