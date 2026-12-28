// Compact, two-tone shapes drawn on the same 24-unit grid. Labels stay visible
// in the sidebar and provide the accessible name of each destination.
const symbols = {
  overview: (
    <>
      <path d="M3 3h10v8H3zm12 0h6v12h-6z" />
      <path opacity=".55" d="M3 13h10v8H3zm12 4h6v4h-6z" />
    </>
  ),
  events: (
    <>
      <path opacity=".55" d="M2 4h17v2H2zm0 5h8v2H2zm0 5h6v2H2z" />
      <circle
        cx="15"
        cy="14"
        r="4.25"
        fill="none"
        stroke="currentColor"
        strokeWidth="2.2"
      />
      <path d="m17.6 18 1.6-1.6 3.6 3.6-1.6 1.6z" />
    </>
  ),
  detections: (
    <path
      fillRule="evenodd"
      d="M11 3a1.16 1.16 0 0 1 2 0l9 16a1 1 0 0 1-.9 1.5H2.9A1 1 0 0 1 2 19zM11 8v6h2V8zm0 8v2h2v-2z"
    />
  ),
  indicators: (
    <>
      <path opacity=".55" d="M2 11 11 2h5L7 11l9 9h-5z" />
      <path
        fillRule="evenodd"
        d="M10 11 18 3h3v16h-3zm6.4 0a1.6 1.6 0 1 0 3.2 0 1.6 1.6 0 1 0-3.2 0"
      />
    </>
  ),
  correlation: (
    <>
      <path
        d="M5 6v12L19 12Z"
        opacity=".55"
        fill="none"
        stroke="currentColor"
        strokeWidth="2"
      />
      <circle cx="5" cy="6" r="3.25" />
      <circle cx="5" cy="18" r="3.25" />
      <circle cx="19" cy="12" r="3.25" />
    </>
  ),
  cases: (
    <>
      <path
        opacity=".55"
        d="M2 6a2 2 0 0 1 2-2h6l2 2h7a2 2 0 0 1 2 2H5L2 19z"
      />
      <path d="M6 9.5h16L19 20H3z" />
    </>
  ),
  evidence: (
    <>
      <path d="M2 4h20v4H2z" opacity=".6" />
      <path fillRule="evenodd" d="M3.5 9.5h17V20h-17zM9 12v2h6v-2z" />
    </>
  ),
  matrix: (
    <>
      <path d="M3 3h5v5H3zm6.5 0h5v5h-5zm6.5 0h5v5h-5zm0 6.5h5v5h-5zM3 16h5v5H3z" />
      <path
        opacity=".48"
        d="M3 9.5h5v5H3zm6.5 0h5v5h-5zm0 6.5h5v5h-5zm6.5 0h5v5h-5z"
      />
    </>
  ),
  reports: (
    <>
      <path opacity=".5" d="M4 2h10v6h6v14H4zm12 0v4h4z" />
      <path d="M7 11h10v2H7zm0 4h7v2H7z" />
    </>
  ),
  feeds: (
    <>
      <circle cx="5.5" cy="18.5" r="2.5" />
      <path d="M3 9a12 12 0 0 1 12 12h-3A9 9 0 0 0 3 12z" />
      <path opacity=".6" d="M3 3a18 18 0 0 1 18 18h-3A15 15 0 0 0 3 6z" />
    </>
  ),
  imports: (
    <>
      <path d="M10.75 2h2.5v9l3.25-3.25 1.75 1.75L12 16 5.75 9.5 7.5 7.75 10.75 11z" />
      <path opacity=".6" d="M3 14h2.5v4h13v-4H21v6.5H3z" />
    </>
  ),
  redteam: (
    <>
      <path d="M3 4h18v2H3zm0 5h18v2H3zm0 5h18v2H3zm0 5h18v2H3z" />
      <path opacity=".5" d="M6 3h3v20H6zm9 0h3v20h-3z" />
    </>
  ),
  settings: (
    <>
      <path opacity=".55" d="M2 6h20v2H2zm0 10h20v2H2z" />
      <rect x="6" y="3.5" width="5" height="7" rx="1" />
      <rect x="13" y="13.5" width="5" height="7" rx="1" />
    </>
  ),
};

export type NavigationSymbol = keyof typeof symbols;

export function NavigationIcon({ name }: { name: NavigationSymbol }) {
  return (
    <svg
      aria-hidden="true"
      width="21"
      height="21"
      viewBox="0 0 24 24"
      fill="currentColor"
    >
      {symbols[name]}
    </svg>
  );
}

export function Wordmark() {
  return (
    <>
      <svg
        aria-hidden="true"
        width="36"
        height="36"
        viewBox="0 0 36 36"
        fill="currentColor"
      >
        <path d="M4 5h29l-2 6H20l-6 20H7l6-20H2z" />
        <path d="M22 15h8l-2 6h-3l-3 10h-5z" opacity=".58" />
      </svg>
      <strong>ThreatTrace</strong>
    </>
  );
}
