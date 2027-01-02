/**
 * DOM-Only Runtime Type Guards (`C4-048` / `C4-056`).
 *
 * Strictly imported by DOM contexts (`content.ts`, `popup/*`, `options/*`, `video-pill/*`,
 * `link-refresh-banner.ts`) — never imported by the MV3 Service Worker (`tsconfig.sw.json`).
 * Uses `tagName` / property checks instead of `instanceof` so both real browsers and lightweight
 * Vitest DOM mocks pass safely with zero `as` casts.
 */

import { getProp, isRecord } from "./runtime-guards";

export function isHtmlElement(value: unknown): value is HTMLElement {
  return isRecord(value) && typeof value["tagName"] === "string";
}

function isElementOfTag<K extends keyof HTMLElementTagNameMap>(
  value: unknown,
  tag: K,
): value is HTMLElementTagNameMap[K] {
  return (
    isRecord(value) &&
    typeof value["tagName"] === "string" &&
    value["tagName"].toUpperCase() === tag.toUpperCase()
  );
}

export function getElementByTag<K extends keyof HTMLElementTagNameMap>(
  doc: Document,
  id: string,
  tag: K,
): HTMLElementTagNameMap[K] | null {
  const el = doc.getElementById(id);
  return isElementOfTag(el, tag) ? el : null;
}

export function isVideoElement(value: unknown): value is HTMLVideoElement {
  return isElementOfTag(value, "video");
}

export function isPointerEventLike(ev: Event): ev is PointerEvent {
  return typeof getProp(ev, "clientX") === "number" && typeof getProp(ev, "clientY") === "number";
}

export function isDisabledControl(el: HTMLElement): boolean {
  return getProp(el, "disabled") === true;
}

export function getElementShadowRoot(node: unknown): ShadowRoot | null {
  const root = getProp(node, "shadowRoot");
  return isRecord(root) && typeof root["append"] === "function"
    ? isShadowRootLike(root)
      ? root
      : null
    : null;
}

function isShadowRootLike(value: unknown): value is ShadowRoot {
  return isRecord(value) && "host" in value;
}

export function getElementChildren(node: unknown): ArrayLike<Element> | undefined {
  const children = getProp(node, "children");
  return isArrayLikeElements(children) ? children : undefined;
}

function isArrayLikeElements(value: unknown): value is ArrayLike<Element> {
  return isRecord(value) && typeof value["length"] === "number";
}

export function hasQuerySelectorAll(
  node: unknown,
): node is { querySelectorAll(selectors: string): ArrayLike<Element> } {
  return typeof getProp(node, "querySelectorAll") === "function";
}

export function getVendorFullscreenElement(doc: Document): Element | null {
  const webkit = getProp(doc, "webkitFullscreenElement");
  if (isHtmlElement(webkit)) return webkit;
  const moz = getProp(doc, "mozFullScreenElement");
  if (isHtmlElement(moz)) return moz;
  return null;
}

interface WindowObserverConstructors {
  readonly IntersectionObserver?: typeof IntersectionObserver;
  readonly ResizeObserver?: typeof ResizeObserver;
  readonly MutationObserver?: typeof MutationObserver;
}

function isObserverCtor<T>(val: unknown): val is T {
  return typeof val === "function";
}

export function getWindowObservers(win: Window): WindowObserverConstructors {
  const io = getProp(win, "IntersectionObserver");
  const ro = getProp(win, "ResizeObserver");
  const mo = getProp(win, "MutationObserver");
  return {
    ...(isObserverCtor<typeof IntersectionObserver>(io) ? { IntersectionObserver: io } : {}),
    ...(isObserverCtor<typeof ResizeObserver>(ro) ? { ResizeObserver: ro } : {}),
    ...(isObserverCtor<typeof MutationObserver>(mo) ? { MutationObserver: mo } : {}),
  };
}

interface NavigationApiLike {
  readonly addEventListener?: (type: string, listener: () => void) => void;
}

function isNavigationApiLike(val: unknown): val is NavigationApiLike {
  return isRecord(val) && typeof val["addEventListener"] === "function";
}

export function getNavigationApi(win: Window): NavigationApiLike | undefined {
  const nav = getProp(win, "navigation");
  return isNavigationApiLike(nav) ? nav : undefined;
}
