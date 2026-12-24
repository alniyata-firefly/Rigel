import { useId } from 'react';

interface Props {
  size?: number;
}

/** Rigel (参宿七) geometric 4-point star + routing orbit brand emblem. */
export default function RigelLogo({ size = 24 }: Props) {
  const uid = useId();
  const gradId = `rigel-grad-${uid}`;
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 64 64"
      fill="none"
      aria-hidden="true"
      style={{ display: 'block', flexShrink: 0 }}
    >
      <defs>
        <linearGradient id={gradId} x1="8" y1="8" x2="56" y2="56" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="var(--accent)" />
          <stop offset="100%" stopColor="var(--btn-accent)" />
        </linearGradient>
      </defs>
      <circle
        cx="32"
        cy="32"
        r="21"
        stroke={`url(#${gradId})`}
        strokeWidth="2.6"
        strokeDasharray="15 10"
        strokeLinecap="round"
        opacity="0.58"
      />
      <path
        d="M32 9L36.5 27.5L55 32L36.5 36.5L32 55L27.5 36.5L9 32L27.5 27.5L32 9Z"
        fill={`url(#${gradId})`}
      />
      <circle cx="32" cy="32" r="3.6" fill="var(--solid)" />
    </svg>
  );
}
