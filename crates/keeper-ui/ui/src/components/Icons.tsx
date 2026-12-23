import React, { useId } from "react";

export interface IconProps {
  size?: number;
  className?: string;
}

const SVG_BASE = {
  viewBox: "0 0 24 24",
  fill: "none",
  stroke: "currentColor",
  strokeWidth: 1.75,
  strokeLinecap: "round" as const,
  strokeLinejoin: "round" as const,
  "aria-hidden": true as const,
};

/**
 * Bespoke Vault Shield-Key brand mark.
 * Uses the high-contrast 16px optical tray/chrome variant for `size <= 18`
 * and the full squircle emerald gradient shield-keyhole mark for `size > 18`.
 */
export const KeeperBrandMark: React.FC<IconProps> = ({ size = 32, className }) => {
  const uid = useId().replace(/:/g, "");
  if (size <= 18) {
    return (
      <svg
        width={size}
        height={size}
        viewBox="0 0 16 16"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
        className={className}
        aria-hidden="true"
      >
        <rect x="0.5" y="0.5" width="15" height="15" rx="3.75" fill="#0F766E" />
        <path
          d="M8 2.6L12.6 4.4V7.7C12.6 10.6 10.5 12.6 8 13.5C5.5 12.6 3.4 10.6 3.4 7.7V4.4L8 2.6Z"
          fill="#F8FAFC"
        />
        <circle cx="8" cy="7.2" r="1.5" fill="#0F766E" />
        <path d="M7.2 8.2H8.8L9.1 10.9H6.9L7.2 8.2Z" fill="#0F766E" />
      </svg>
    );
  }

  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 128 128"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={className}
      aria-hidden="true"
    >
      <defs>
        <linearGradient
          id={`${uid}_bg`}
          x1="20"
          y1="8"
          x2="108"
          y2="124"
          gradientUnits="userSpaceOnUse"
        >
          <stop offset="0%" stopColor="#148077" />
          <stop offset="55%" stopColor="#0F6B64" />
          <stop offset="100%" stopColor="#0B4F4B" />
        </linearGradient>
        <linearGradient
          id={`${uid}_sheen`}
          x1="64"
          y1="4"
          x2="64"
          y2="62"
          gradientUnits="userSpaceOnUse"
        >
          <stop offset="0%" stopColor="#FFFFFF" stopOpacity="0.22" />
          <stop offset="100%" stopColor="#FFFFFF" stopOpacity="0" />
        </linearGradient>
      </defs>
      <rect x="4" y="4" width="120" height="120" rx="28" fill={`url(#${uid}_bg)`} />
      <rect
        x="5"
        y="5"
        width="118"
        height="118"
        rx="27"
        stroke={`url(#${uid}_sheen)`}
        strokeWidth="2"
      />
      <path
        d="M64 24L98 37.5V62.8C98 84.8 83.2 99.6 64 106.5C44.8 99.6 30 84.8 30 62.8V37.5L64 24Z"
        fill="#F8FAF9"
      />
      <path
        d="M64 31.5L90.5 42V62.4C90.5 79.8 78.8 92 64 97.9C49.2 92 37.5 79.8 37.5 62.4V42L64 31.5Z"
        stroke="#0F6B64"
        strokeOpacity="0.14"
        strokeWidth="2"
      />
      <circle cx="64" cy="57.5" r="10.5" fill="#0D5E58" />
      <path
        d="M58.8 64.5H69.2L71.6 83.5C71.8 85 70.6 86.2 69.1 86.2H58.9C57.4 86.2 56.2 85 56.4 83.5L58.8 64.5Z"
        fill="#0D5E58"
      />
      <circle cx="64" cy="57.5" r="3.2" fill="#5EEAD4" />
    </svg>
  );
};

/* Vault & Security */
export const VaultLockedIcon: React.FC<IconProps> = ({ size = 16, className }) => (
  <svg width={size} height={size} {...SVG_BASE} className={className}>
    <rect x="3.5" y="4.5" width="17" height="15" rx="3" />
    <rect x="8.5" y="10.8" width="7" height="5.2" rx="1.2" />
    <path d="M10 10.8V9.2a2 2 0 0 1 4 0v1.6" />
  </svg>
);

export const VaultUnlockedIcon: React.FC<IconProps> = ({ size = 16, className }) => (
  <svg width={size} height={size} {...SVG_BASE} className={className}>
    <rect x="3.5" y="5" width="17" height="14" rx="3" />
    <path d="M10 5v14" />
    <circle cx="15" cy="12" r="2.2" />
    <path d="M15 12h2.2" />
    <path d="M6.8 9.5v5" />
  </svg>
);

export const VaultIcon = VaultUnlockedIcon;

export const ShieldCheckIcon: React.FC<IconProps> = ({ size = 16, className }) => (
  <svg width={size} height={size} {...SVG_BASE} className={className}>
    <path d="M12 3l7.5 3v5.5c0 4.8-3.2 8.2-7.5 9.5-4.3-1.3-7.5-4.7-7.5-9.5V6L12 3z" />
    <path d="M9.2 12.2l1.9 1.9 3.8-4" />
  </svg>
);

export const ShieldIcon = ShieldCheckIcon;

export const ShieldAlertIcon: React.FC<IconProps> = ({ size = 16, className }) => (
  <svg width={size} height={size} {...SVG_BASE} className={className}>
    <path d="M12 3l7.5 3v5.5c0 4.8-3.2 8.2-7.5 9.5-4.3-1.3-7.5-4.7-7.5-9.5V6L12 3z" />
    <path d="M12 8.5v4" />
    <path d="M12 15.5h.01" />
  </svg>
);

export const AlertIcon = ShieldAlertIcon;

export const LockIcon: React.FC<IconProps> = ({ size = 15, className }) => (
  <svg width={size} height={size} {...SVG_BASE} className={className}>
    <rect x="5" y="10.5" width="14" height="10" rx="2.5" />
    <path d="M8.5 10.5V7.5a3.5 3.5 0 0 1 7 0v3" />
  </svg>
);

export const UnlockIcon: React.FC<IconProps> = ({ size = 15, className }) => (
  <svg width={size} height={size} {...SVG_BASE} className={className}>
    <rect x="5" y="10.5" width="14" height="10" rx="2.5" />
    <path d="M8.5 10.5V7.5a3.5 3.5 0 0 1 6.7-1.4" />
  </svg>
);

export const KeyMarkIcon: React.FC<IconProps> = ({ size = 16, className }) => (
  <svg width={size} height={size} {...SVG_BASE} className={className}>
    <circle cx="8.5" cy="14.5" r="4" />
    <path d="M11.5 11.5L19.5 3.5" />
    <path d="M16.5 6.5l2.5 2.5" />
    <path d="M14 9l2 2" />
  </svg>
);

export const OtpIcon: React.FC<IconProps> = ({ size = 16, className }) => (
  <svg width={size} height={size} {...SVG_BASE} className={className}>
    <rect x="3.5" y="6" width="17" height="12" rx="3" />
    <circle cx="8" cy="12" r="1.1" fill="currentColor" stroke="none" />
    <circle cx="12" cy="12" r="1.1" fill="currentColor" stroke="none" />
    <circle cx="16" cy="12" r="1.1" fill="currentColor" stroke="none" />
  </svg>
);

/* Folders & Navigation */
export const FolderIcon: React.FC<IconProps> = ({ size = 15, className }) => (
  <svg width={size} height={size} {...SVG_BASE} className={className}>
    <path d="M3.5 7.5a2 2 0 0 1 2-2h4.2a2 2 0 0 1 1.5.7l1 1.1a2 2 0 0 0 1.5.7h4.8a2 2 0 0 1 2 2v7.5a2 2 0 0 1-2 2h-13a2 2 0 0 1-2-2v-10z" />
  </svg>
);

export const FolderOpenIcon: React.FC<IconProps> = ({ size = 15, className }) => (
  <svg width={size} height={size} {...SVG_BASE} className={className}>
    <path d="M3.5 7.5a2 2 0 0 1 2-2h4l1.7 2h7.3a2 2 0 0 1 2 2v1" />
    <path d="M3.5 10.5h15.2a1.8 1.8 0 0 1 1.75 2.2l-1.2 5.2a2 2 0 0 1-1.95 1.6H5.5a2 2 0 0 1-2-2v-7z" />
  </svg>
);

export const SearchIcon: React.FC<IconProps> = ({ size = 15, className }) => (
  <svg width={size} height={size} {...SVG_BASE} className={className}>
    <circle cx="11" cy="11" r="6.5" />
    <path d="M16 16l4 4" />
  </svg>
);

export const PlusIcon: React.FC<IconProps> = ({ size = 14, className }) => (
  <svg width={size} height={size} {...SVG_BASE} className={className}>
    <path d="M12 5v14" />
    <path d="M5 12h14" />
  </svg>
);

export const ChevronRightIcon: React.FC<IconProps> = ({ size = 14, className }) => (
  <svg width={size} height={size} {...SVG_BASE} className={className}>
    <path d="M9.5 6.5L15 12l-5.5 5.5" />
  </svg>
);

export const ChevronDownIcon: React.FC<IconProps> = ({ size = 14, className }) => (
  <svg width={size} height={size} {...SVG_BASE} className={className}>
    <path d="M6.5 9.5L12 15l5.5-5.5" />
  </svg>
);

export const ChevronLeftIcon: React.FC<IconProps> = ({ size = 14, className }) => (
  <svg width={size} height={size} {...SVG_BASE} className={className}>
    <path d="M14.5 6.5L9 12l5.5 5.5" />
  </svg>
);

/* Entry Account Types */
export const EntryWebsiteIcon: React.FC<IconProps> = ({ size = 16, className }) => (
  <svg width={size} height={size} {...SVG_BASE} className={className}>
    <rect x="3.5" y="4.5" width="17" height="15" rx="2.5" />
    <path d="M3.5 9h17" />
    <circle cx="7" cy="6.8" r="0.6" fill="currentColor" stroke="none" />
    <circle cx="9.6" cy="6.8" r="0.6" fill="currentColor" stroke="none" />
    <path d="M9 14.5h6" />
  </svg>
);

export const EntryApiIcon: React.FC<IconProps> = ({ size = 16, className }) => (
  <svg width={size} height={size} {...SVG_BASE} className={className}>
    <rect x="3.5" y="5" width="17" height="14" rx="2.5" />
    <path d="M8.5 10l-2 2 2 2" />
    <path d="M15.5 10l2 2-2 2" />
    <path d="M13 9.5l-2 5" />
  </svg>
);

export const EntryServerIcon: React.FC<IconProps> = ({ size = 16, className }) => (
  <svg width={size} height={size} {...SVG_BASE} className={className}>
    <rect x="4" y="4" width="16" height="6.5" rx="2" />
    <rect x="4" y="13.5" width="16" height="6.5" rx="2" />
    <circle cx="7.5" cy="7.25" r="0.8" fill="currentColor" stroke="none" />
    <circle cx="7.5" cy="16.75" r="0.8" fill="currentColor" stroke="none" />
    <path d="M12.5 7.25h4" />
    <path d="M12.5 16.75h4" />
  </svg>
);

export const EntryFileshareIcon: React.FC<IconProps> = ({ size = 16, className }) => (
  <svg width={size} height={size} {...SVG_BASE} className={className}>
    <path d="M4.5 8.5a2 2 0 0 1 2-2h3.6l1.5 1.8h5.9a2 2 0 0 1 2 2v6.2a2 2 0 0 1-2 2h-11a2 2 0 0 1-2-2v-8z" />
    <path d="M12 11.5v4" />
    <path d="M10.2 13.3L12 11.5l1.8 1.8" />
  </svg>
);

/* Actions & Chrome */
export const CopyIcon: React.FC<IconProps> = ({ size = 14, className }) => (
  <svg width={size} height={size} {...SVG_BASE} className={className}>
    <rect x="9" y="9" width="11" height="11" rx="2" />
    <path d="M6 15H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h8a2 2 0 0 1 2 2v1" />
  </svg>
);

export const ClipboardIcon: React.FC<IconProps> = ({ size = 14, className }) => (
  <svg width={size} height={size} {...SVG_BASE} className={className}>
    <rect x="6" y="5" width="12" height="15" rx="2" />
    <path d="M9 5V4a1.5 1.5 0 0 1 1.5-1.5h3A1.5 1.5 0 0 1 15 4v1" />
    <path d="M9.5 11h5" />
    <path d="M9.5 15h3.5" />
  </svg>
);

export const CheckIcon: React.FC<IconProps> = ({ size = 14, className }) => (
  <svg width={size} height={size} {...SVG_BASE} className={className}>
    <path d="M5.5 12.5l4.2 4.2L18.5 7.5" />
  </svg>
);

export const EyeIcon: React.FC<IconProps> = ({ size = 14, className }) => (
  <svg width={size} height={size} {...SVG_BASE} className={className}>
    <path d="M2.5 12s3.5-6 9.5-6 9.5 6 9.5 6-3.5 6-9.5 6-9.5-6-9.5-6z" />
    <circle cx="12" cy="12" r="2.75" />
  </svg>
);

export const EyeOffIcon: React.FC<IconProps> = ({ size = 14, className }) => (
  <svg width={size} height={size} {...SVG_BASE} className={className}>
    <path d="M4 4l16 16" />
    <path d="M9.9 6.3A9.5 9.5 0 0 1 12 6c6 0 9.5 6 9.5 6a16 16 0 0 1-3 3.7" />
    <path d="M6.2 8.2A16 16 0 0 0 2.5 12s3.5 6 9.5 6a9.6 9.6 0 0 0 3.7-.7" />
  </svg>
);

export const ExternalIcon: React.FC<IconProps> = ({ size = 14, className }) => (
  <svg width={size} height={size} {...SVG_BASE} className={className}>
    <path d="M14.5 4.5h5v5" />
    <path d="M19.5 4.5L11 13" />
    <path d="M18 13.5v4a2 2 0 0 1-2 2H6.5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h4" />
  </svg>
);

export const SlidersIcon: React.FC<IconProps> = ({ size = 16, className }) => (
  <svg width={size} height={size} {...SVG_BASE} className={className}>
    <path d="M4 7h3" />
    <path d="M11 7h9" />
    <circle cx="9" cy="7" r="2" />
    <path d="M4 12h9" />
    <path d="M17 12h3" />
    <circle cx="15" cy="12" r="2" />
    <path d="M4 17h4" />
    <path d="M12 17h8" />
    <circle cx="10" cy="17" r="2" />
  </svg>
);

export const SettingsIcon = SlidersIcon;

export const BellIcon: React.FC<IconProps> = ({ size = 16, className }) => (
  <svg width={size} height={size} {...SVG_BASE} className={className}>
    <path d="M18 15.5H6c1.1-1 1.8-2.6 1.8-4.5v-1a4.2 4.2 0 0 1 8.4 0v1c0 1.9.7 3.5 1.8 4.5z" />
    <path d="M10.2 18.5a2 2 0 0 0 3.6 0" />
  </svg>
);

export const GlobeRemoteIcon: React.FC<IconProps> = ({ size = 16, className }) => (
  <svg width={size} height={size} {...SVG_BASE} className={className}>
    <circle cx="12" cy="12" r="8.5" />
    <path d="M3.8 12h16.4" />
    <path d="M12 3.5c2.4 2.3 3.6 5.2 3.6 8.5s-1.2 6.2-3.6 8.5c-2.4-2.3-3.6-5.2-3.6-8.5s1.2-6.2 3.6-8.5z" />
  </svg>
);

export const NetworkIcon = GlobeRemoteIcon;

export const SparklesIcon: React.FC<IconProps> = ({ size = 14, className }) => (
  <svg width={size} height={size} {...SVG_BASE} className={className}>
    <path d="M12 3.5l1.7 4.8L18.5 10l-4.8 1.7L12 16.5l-1.7-4.8L5.5 10l4.8-1.7L12 3.5z" />
    <path d="M18.5 15.5l.8 2.2 2.2.8-2.2.8-.8 2.2-.8-2.2-2.2-.8 2.2-.8.8-2.2z" />
  </svg>
);

export const ClockIcon: React.FC<IconProps> = ({ size = 15, className }) => (
  <svg width={size} height={size} {...SVG_BASE} className={className}>
    <circle cx="12" cy="12" r="8.5" />
    <path d="M12 7.5V12l3 2" />
  </svg>
);

export const SunIcon: React.FC<IconProps> = ({ size = 15, className }) => (
  <svg width={size} height={size} {...SVG_BASE} className={className}>
    <circle cx="12" cy="12" r="4" />
    <path d="M12 3v2" />
    <path d="M12 19v2" />
    <path d="M5.6 5.6l1.4 1.4" />
    <path d="M17 17l1.4 1.4" />
    <path d="M3 12h2" />
    <path d="M19 12h2" />
    <path d="M5.6 18.4l1.4-1.4" />
    <path d="M17 7l1.4-1.4" />
  </svg>
);

export const MoonIcon: React.FC<IconProps> = ({ size = 15, className }) => (
  <svg width={size} height={size} {...SVG_BASE} className={className}>
    <path d="M19.5 14.5A7.5 7.5 0 0 1 9.5 4.5a7.5 7.5 0 1 0 10 10z" />
  </svg>
);

export const SunMoonIcon = SunIcon;

export const CloseIcon: React.FC<IconProps> = ({ size = 15, className }) => (
  <svg width={size} height={size} {...SVG_BASE} className={className}>
    <path d="M6 6l12 12" />
    <path d="M18 6L6 18" />
  </svg>
);

export const TrashIcon: React.FC<IconProps> = ({ size = 14, className }) => (
  <svg width={size} height={size} {...SVG_BASE} className={className}>
    <path d="M4 6.5h16" />
    <path d="M18 6.5v12a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2v-12" />
    <path d="M9 6.5V4.8A1.3 1.3 0 0 1 10.3 3.5h3.4A1.3 1.3 0 0 1 15 4.8v1.7" />
  </svg>
);

export const ArrowRightLeftIcon: React.FC<IconProps> = ({ size = 14, className }) => (
  <svg width={size} height={size} {...SVG_BASE} className={className}>
    <path d="M16 4l4 4-4 4" />
    <path d="M20 8H4" />
    <path d="M8 20l-4-4 4-4" />
    <path d="M4 16h16" />
  </svg>
);

export const EditIcon: React.FC<IconProps> = ({ size = 14, className }) => (
  <svg width={size} height={size} {...SVG_BASE} className={className}>
    <path d="M14.5 5.5l4 4L9 19H5v-4l9.5-9.5z" />
  </svg>
);
