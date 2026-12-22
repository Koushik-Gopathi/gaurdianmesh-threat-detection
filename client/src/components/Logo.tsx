/*
 * Logo — inline shield mark. Drawn in the page so it needs no asset request.
 * The mesh lines inside the shield stand for the MCP connections being watched.
 */
export function Logo({ size = 32, className = "" }: { size?: number; className?: string }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 32 32"
      fill="none"
      role="img"
      aria-label="GuardianMesh"
      className={className}
    >
      <path
        d="M16 2.5 28 7v9.2c0 7.1-4.9 11.9-12 13.3C8.9 28.1 4 23.3 4 16.2V7l12-4.5Z"
        fill="currentColor"
        fillOpacity="0.12"
        stroke="currentColor"
        strokeWidth="1.6"
        strokeLinejoin="round"
      />
      <path d="M16 9.5v13M10.5 12.5l11 6.5M21.5 12.5l-11 6.5" stroke="currentColor" strokeWidth="1.2" strokeOpacity="0.6" />
      <circle cx="16" cy="9.5" r="2" fill="currentColor" />
      <circle cx="10.5" cy="12.5" r="1.6" fill="currentColor" />
      <circle cx="21.5" cy="12.5" r="1.6" fill="currentColor" />
      <circle cx="10.5" cy="19" r="1.6" fill="currentColor" />
      <circle cx="21.5" cy="19" r="1.6" fill="currentColor" />
      <circle cx="16" cy="22.5" r="2" fill="currentColor" />
    </svg>
  );
}
