import type { ReactNode } from "react";

const PATHS: Record<string, ReactNode> = {
  legitimate: (
    <>
      <path d="M12 3 4.5 6v5.5c0 4.6 3.1 8.1 7.5 9.5 4.4-1.4 7.5-4.9 7.5-9.5V6Z" />
      <path d="m8.5 12 2.5 2.5 4.5-5" />
    </>
  ),
  "probably safe": (
    <>
      <circle cx="12" cy="12" r="9" />
      <path d="m8 12.2 2.8 2.8 5.2-5.5" />
    </>
  ),
  suspicious: (
    <>
      <path d="M12 3.5 21.5 20h-19Z" />
      <path d="M12 10v4.5" />
      <path d="M12 17.5h.01" />
    </>
  ),
  phishing: (
    <>
      <path d="M8.2 3h7.6L21 8.2v7.6L15.8 21H8.2L3 15.8V8.2Z" />
      <path d="m9 9 6 6M15 9l-6 6" />
    </>
  ),
  unverified: (
    <>
      <circle cx="12" cy="12" r="9" />
      <path d="M9.5 9.5a2.5 2.5 0 1 1 3.5 2.3c-.7.3-1 .9-1 1.7" />
      <path d="M12 17h.01" />
    </>
  ),
  unreachable: (
    <>
      <path d="m13.5 10.5 3-3a3.5 3.5 0 0 1 5 5l-3 3" />
      <path d="m10.5 13.5-3 3a3.5 3.5 0 0 1-5-5l3-3" />
    </>
  ),
  not_probed: (
    <>
      <circle cx="12" cy="12" r="9" strokeDasharray="2 3" />
      <path d="M8 12h8" />
    </>
  ),
};

export function VerdictIcon({ verdict }: { verdict: string }) {
  const paths = Object.hasOwn(PATHS, verdict) ? PATHS[verdict] : null;
  if (!paths) return null;
  return (
    <svg
      className="verdict-icon"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={2}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      focusable="false"
    >
      {paths}
    </svg>
  );
}
