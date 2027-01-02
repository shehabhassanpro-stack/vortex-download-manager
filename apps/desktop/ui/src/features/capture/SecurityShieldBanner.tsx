/**
 * Smart Capture Security Shield Banner (`C4-022`, `C4-023`, `C4-036`).
 */

import { useTranslation } from "react-i18next";
import type { ContentSecurityAssessment } from "../../bindings/client.js";
import {
  IconAlertOctagon,
  IconAlertTriangle,
  IconShieldAlert,
  IconShieldCheck,
  type IconComponent,
} from "../../shared/ui/icons.js";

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
  let Icon: IconComponent = IconShieldCheck;

  if (isBidi) {
    toneClass = "vtx-shield-danger";
    title = t("confirm.bidiTitle");
    desc = t("confirm.bidiDesc");
    Icon = IconAlertOctagon;
  } else if (isWeaponized) {
    toneClass = "vtx-shield-danger";
    title = t("confirm.weaponizedTitle", { sig: security.detected_signature ?? "SCRIPT" });
    desc = t("confirm.weaponizedDesc");
    Icon = IconAlertOctagon;
  } else if (isDanger) {
    toneClass = "vtx-shield-danger";
    title = t("confirm.masqueradeTitle");
    desc = t("confirm.masqueradeDesc", { sig: security.detected_signature ?? "EXE" });
    Icon = IconAlertOctagon;
  } else if (isHtmlTrap) {
    toneClass = "vtx-shield-caution";
    title = t("confirm.htmlTrapTitle");
    desc = t("confirm.htmlTrapDesc");
    Icon = IconAlertTriangle;
  } else if (isDiskImage) {
    toneClass = "vtx-shield-caution";
    title = t("confirm.diskImageTitle");
    desc = t("confirm.diskImageDesc");
    Icon = IconShieldAlert;
  } else if (isExec) {
    toneClass = "vtx-shield-caution";
    title = t("confirm.executableTitle");
    desc = t("confirm.executableDesc");
    Icon = IconShieldAlert;
  } else if (isVerified) {
    toneClass = "vtx-shield-verified";
    title = t("confirm.verifiedTitle", { sig: security.detected_signature ?? "OK" });
    desc = t("confirm.verifiedDesc");
    Icon = IconShieldCheck;
  }

  return (
    <div
      role={isDanger || isWeaponized || isHtmlTrap ? "alert" : "status"}
      className={`vtx-shield-banner ${toneClass}`}
    >
      <div className="vtx-shield-icon">
        <Icon size={20} />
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
