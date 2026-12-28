/**
 * Firefox MV3 Optional `host_permissions` Inspection & User-Gesture Onboarding (`C4-038`).
 *
 * In Firefox MV3, HTTP/HTTPS `host_permissions` may default to revoked on
 * fresh installs until explicitly granted inside a user gesture via `permissions.request(...)`.
 */

export const REQUIRED_HOST_ORIGINS: readonly string[] = ["http://*/*", "https://*/*"];
export const HOST_PERMISSION_BADGE_TEXT = "!";
export const HOST_PERMISSION_BADGE_BG = "#d97706";

export interface PermissionsApiLike {
  contains(permissions: chrome.permissions.Permissions): Promise<boolean>;
  request(permissions: chrome.permissions.Permissions): Promise<boolean>;
  readonly onAdded?: {
    addListener(callback: (permissions: chrome.permissions.Permissions) => void): void;
  };
  readonly onRemoved?: {
    addListener(callback: (permissions: chrome.permissions.Permissions) => void): void;
  };
}

export interface ActionBadgeApiLike {
  setBadgeText(details: { readonly text: string; readonly tabId?: number }): Promise<void>;
  setBadgeBackgroundColor(details: {
    readonly color: string;
    readonly tabId?: number;
  }): Promise<void>;
}

function resolveDefaultPermissionsApi(): PermissionsApiLike | undefined {
  const browserGlobal = (
    globalThis as { readonly browser?: { readonly permissions?: PermissionsApiLike } }
  ).browser;
  if (browserGlobal?.permissions !== undefined) {
    return browserGlobal.permissions;
  }
  if (typeof chrome !== "undefined" && chrome.permissions !== undefined) {
    return chrome.permissions as unknown as PermissionsApiLike;
  }
  return undefined;
}

/**
 * Checks whether required HTTP/HTTPS host permissions are currently granted.
 */
export async function hasRequiredHostPermissions(
  api: PermissionsApiLike | undefined = resolveDefaultPermissionsApi(),
): Promise<boolean> {
  if (api === undefined || typeof api.contains !== "function") {
    return true;
  }
  try {
    return Boolean(await api.contains({ origins: [...REQUIRED_HOST_ORIGINS] }));
  } catch {
    return false;
  }
}

/**
 * Requests required HTTP/HTTPS host permissions inside a Popup/Options user
 * gesture and optionally notifies the MV3 service worker to refresh badge & capture listeners.
 */
export async function requestRequiredHostPermissions(
  api: PermissionsApiLike | undefined = resolveDefaultPermissionsApi(),
  notifyServiceWorker?: () => Promise<void>,
): Promise<boolean> {
  if (api === undefined || typeof api.request !== "function") {
    return false;
  }
  try {
    const granted = Boolean(await api.request({ origins: [...REQUIRED_HOST_ORIGINS] }));
    if (granted && notifyServiceWorker !== undefined) {
      await notifyServiceWorker().catch(() => undefined);
    }
    return granted;
  } catch {
    return false;
  }
}

/**
 * Updates the toolbar badge with an amber `"!"` warning when Firefox host permissions are missing.
 */
export function syncHostPermissionBadge(
  granted: boolean,
  actionApi: ActionBadgeApiLike | undefined,
  isFirefox: boolean,
): void {
  if (!isFirefox || actionApi === undefined) {
    return;
  }
  if (!granted) {
    void actionApi.setBadgeText({ text: HOST_PERMISSION_BADGE_TEXT }).catch(() => undefined);
    void actionApi
      .setBadgeBackgroundColor({ color: HOST_PERMISSION_BADGE_BG })
      .catch(() => undefined);
  } else {
    void actionApi.setBadgeText({ text: "" }).catch(() => undefined);
  }
}
