/**
 * Honest `UX-M09` formatting helpers for byte sizes (IEC binary & dual IEC/SI),
 * transfer speeds, and ETAs (`P1-T32`, `C4-029` / `W4-R4-16`).
 */

const IEC_UNITS = ["B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"] as const;
const SI_UNITS = ["B", "KB", "MB", "GB", "TB", "PB", "EB"] as const;
const DUAL_THRESHOLD_BYTES = 100 * 1024 * 1024;
const SECONDS_PER_DAY = 86_400;
const MAX_DISPLAY_DAYS = 999;

function formatNumber(value: number, decimals: number, locale?: string): string {
  if (locale === undefined || locale === "en") {
    return value.toFixed(decimals);
  }
  return new Intl.NumberFormat(locale, {
    minimumFractionDigits: decimals,
    maximumFractionDigits: decimals,
    useGrouping: false,
  }).format(value);
}

/**
 * Formats a non-negative finite byte count with rollover-free rounding promotion.
 * Prevents `"1024 MiB"`, `"1000 MB"`, and `"100.00 KiB"` boundary artifacts.
 */
function formatScaledUnits(
  bytes: number,
  base: 1000 | 1024,
  units: readonly string[],
  locale?: string,
): string {
  if (bytes === 0) {
    return "0 B";
  }
  if (bytes < 1) {
    return "< 1 B";
  }

  let value = bytes;
  let idx = 0;
  while (value >= base && idx < units.length - 1) {
    value /= base;
    idx += 1;
  }

  let decimals = idx === 0 || value >= 100 ? 0 : 2;
  let rounded = decimals === 0 ? Math.round(value) : Math.round(value * 100) / 100;

  // Eliminate 99.995 -> "100.00 KiB" discontinuity cleanly.
  if (idx > 0 && decimals === 2 && rounded >= 100) {
    decimals = 0;
    rounded = Math.round(value);
  }

  // Promote rollover boundary (e.g. 1_073_741_823 B -> 1024 MiB -> 1.00 GiB; 999_999_999 B -> 1.00 GB).
  if (rounded >= base && idx < units.length - 1) {
    value /= base;
    idx += 1;
    decimals = value >= 100 ? 0 : 2;
    rounded = decimals === 0 ? Math.round(value) : Math.round(value * 100) / 100;
    if (decimals === 2 && rounded >= 100) {
      decimals = 0;
      rounded = Math.round(value);
    }
  }

  const unit = units[idx] ?? "B";
  return `${formatNumber(rounded, decimals, locale)} ${unit}`;
}

/**
 * Formats byte sizes using honest IEC binary units (`B`, `KiB`, `MiB`, `GiB`, `TiB`, `PiB`, `EiB`).
 * Guards `null`, `undefined`, negative values, `NaN`, and `Infinity`.
 */
export function formatBytes(bytes: number | null | undefined, locale?: string): string {
  if (bytes === null || bytes === undefined || !Number.isFinite(bytes) || bytes < 0) {
    return "—";
  }
  return formatScaledUnits(bytes, 1024, IEC_UNITS, locale);
}

/**
 * Formats byte sizes with IEC binary (`GiB`) + SI decimal (`GB`) clarity for large files (`>= 100 MiB`),
 * eliminating user confusion when web hosts display SI decimal GB vs Windows binary GiB (`UX-M09`).
 */
export function formatBytesDual(bytes: number | null | undefined, locale?: string): string {
  if (bytes === null || bytes === undefined || !Number.isFinite(bytes) || bytes < 0) {
    return "—";
  }
  if (bytes < DUAL_THRESHOLD_BYTES) {
    return formatBytes(bytes, locale);
  }
  const iecStr = formatScaledUnits(bytes, 1024, IEC_UNITS, locale);
  const siStr = formatScaledUnits(bytes, 1000, SI_UNITS, locale);
  return `${iecStr} (${siStr})`;
}

/** Formats transfer throughput using honest IEC binary units (`MiB/s`) with a `< 1 B/s` floor. */
export function formatSpeed(bps: number | null | undefined, locale?: string): string {
  if (bps === null || bps === undefined || !Number.isFinite(bps) || bps <= 0) {
    return "—";
  }
  if (bps < 1) {
    return "< 1 B/s";
  }
  return `${formatScaledUnits(bps, 1024, IEC_UNITS, locale)}/s`;
}

function pad2(n: number): string {
  return String(n).padStart(2, "0");
}

/** Formats remaining transfer ETA cleanly across `< 1s`, `MM:SS`, `HH:MM:SS`, `Nd HH:MM:SS`, and `> 999d`. */
export function formatEta(seconds: number | null | undefined): string {
  if (seconds === null || seconds === undefined || !Number.isFinite(seconds) || seconds <= 0) {
    return "—";
  }
  if (seconds < 1) {
    return "< 1s";
  }
  const wholeDays = Math.floor(seconds / SECONDS_PER_DAY);
  if (wholeDays > MAX_DISPLAY_DAYS) {
    return "> 999d";
  }
  const totalSeconds = Math.floor(seconds);
  const days = Math.floor(totalSeconds / SECONDS_PER_DAY);
  const remAfterDays = totalSeconds % SECONDS_PER_DAY;
  const hrs = Math.floor(remAfterDays / 3600);
  const mins = Math.floor((remAfterDays % 3600) / 60);
  const secs = remAfterDays % 60;

  if (days > 0) {
    return `${days}d ${pad2(hrs)}:${pad2(mins)}:${pad2(secs)}`;
  }
  if (hrs > 0) {
    return `${pad2(hrs)}:${pad2(mins)}:${pad2(secs)}`;
  }
  return `${pad2(mins)}:${pad2(secs)}`;
}
