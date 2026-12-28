/**
 * Smart Capture Security Shield Banner & Compound Extension Utilities (`C4-022`, `C4-023`).
 */

import { useTranslation } from "react-i18next";
import { AlertOctagon, AlertTriangle, ShieldAlert, ShieldCheck } from "lucide-react";
import type { ContentSecurityAssessment } from "../../bindings/client.js";

const COMPOUND_EXTENSIONS = [".tar.gz", ".tar.xz", ".tar.zst", ".tar.bz2"] as const;

/** Extracts file extension (supporting compound `.tar.gz`/`.tar.zst`/`.tar.xz`/`.tar.bz2`) for `UX-M04`. */
export function extractExtension(name: string): string {
  const lower = name.toLowerCase();
  for (const compound of COMPOUND_EXTENSIONS) {
    if (lower.endsWith(compound) && name.length > compound.length) {
      return name.slice(name.length - compound.length);
    }
  }
  const lastDot = name.lastIndexOf(".");
  if (lastDot <= 0 || lastDot === name.length - 1) {
    return "";
  }
  const ext = name.slice(lastDot);
  return ext.length <= 12 && !ext.includes(" ") ? ext : "";
}

/**
 * Restores `originalExt` cleanly without duplicating partial compound prefixes or replaced extensions
 * (e.g. `"archive.tar"` + `".tar.gz"` -> `"archive.tar.gz"`, `"report.txt"` + `".pdf"` -> `"report.pdf"`).
 */
export function replaceExtension(currentName: string, originalExt: string): string {
  const trimmed = currentName.trim();
  if (originalExt.length === 0) return trimmed;
  const lower = trimmed.toLowerCase();
  const origLower = originalExt.toLowerCase();
  if (lower.endsWith(origLower)) return trimmed;

  // Strip partial compound prefix (e.g., ".tar" when restoring ".tar.gz")
  const firstPart = originalExt.slice(0, originalExt.lastIndexOf("."));
  if (
    firstPart.length > 1 &&
    firstPart.startsWith(".") &&
    lower.endsWith(firstPart.toLowerCase()) &&
    trimmed.length > firstPart.length
  ) {
    return `${trimmed.slice(0, trimmed.length - firstPart.length)}${originalExt}`;
  }

  // Strip an altered trailing extension (e.g., ".txt" when restoring ".pdf")
  const currentExt = extractExtension(trimmed);
  if (currentExt.length > 0 && trimmed.length > currentExt.length) {
    return `${trimmed.slice(0, trimmed.length - currentExt.length)}${originalExt}`;
  }

  return `${trimmed.replace(/\.+$/, "")}${originalExt}`;
}

export function SecurityShieldBanner({
  security,
}: {
  readonly security: ContentSecurityAssessment;
}) {
  const { t } = useTranslation();
  const isBidi = security.warnings.includes("bidi_filename_spoofing");
  const isWeaponized = security.warnings.includes("weaponized_script_or_shortcut");
  const isDiskImage = security.warnings.includes("mountable_disk_image");
  const isDanger = security.risk_level === "danger";
  const isHtmlTrap = security.warnings.includes("html_trap");
  const isExec = security.warnings.includes("high_risk_executable");
  const isVerified = security.risk_level === "verified_match";

  let toneClass = "vtx-shield-safe";
  let title = t("confirm.safeTitle");
  let desc = t("confirm.safeDesc");
  let Icon = ShieldCheck;

  if (isBidi) {
    toneClass = "vtx-shield-danger";
    title = t("confirm.bidiTitle");
    desc = t("confirm.bidiDesc");
    Icon = AlertOctagon;
  } else if (isWeaponized) {
    toneClass = "vtx-shield-danger";
    title = t("confirm.weaponizedTitle", { sig: security.detected_signature ?? "SCRIPT" });
    desc = t("confirm.weaponizedDesc");
    Icon = AlertOctagon;
  } else if (isDanger) {
    toneClass = "vtx-shield-danger";
    title = t("confirm.masqueradeTitle");
    desc = t("confirm.masqueradeDesc", { sig: security.detected_signature ?? "EXE" });
    Icon = AlertOctagon;
  } else if (isHtmlTrap) {
    toneClass = "vtx-shield-caution";
    title = t("confirm.htmlTrapTitle");
    desc = t("confirm.htmlTrapDesc");
    Icon = AlertTriangle;
  } else if (isDiskImage) {
    toneClass = "vtx-shield-caution";
    title = t("confirm.diskImageTitle");
    desc = t("confirm.diskImageDesc");
    Icon = ShieldAlert;
  } else if (isExec) {
    toneClass = "vtx-shield-caution";
    title = t("confirm.executableTitle");
    desc = t("confirm.executableDesc");
    Icon = ShieldAlert;
  } else if (isVerified) {
    toneClass = "vtx-shield-verified";
    title = t("confirm.verifiedTitle", { sig: security.detected_signature ?? "OK" });
    desc = t("confirm.verifiedDesc");
    Icon = ShieldCheck;
  }

  return (
    <div
      role={isDanger || isWeaponized || isHtmlTrap ? "alert" : "status"}
      className={`vtx-shield-banner ${toneClass}`}
    >
      <div className="vtx-shield-icon">
        <Icon size={20} strokeWidth={2} aria-hidden="true" />
      </div>
      <div className="vtx-shield-body">
        <div className="vtx-shield-title">{title}</div>
        <div className="vtx-shield-desc">{desc}</div>
        {security.origin_host.length > 0 && (
          <div className="vtx-shield-origin vtx-ltr-isolate" dir="ltr">
            {security.referrer_host !== null && security.cross_origin_redirected
              ? t("confirm.originTrail", {
                  referrer: security.referrer_host,
                  origin: security.origin_host,
                })
              : t("confirm.originOnly", { origin: security.origin_host })}
          </div>
        )}
      </div>
    </div>
  );
}
