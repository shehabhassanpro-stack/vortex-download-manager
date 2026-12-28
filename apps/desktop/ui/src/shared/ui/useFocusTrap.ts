/**
 * Reusable WAI-ARIA Dialog Focus Trap & Scoped `Escape` Hook (`C4-023`, `C4-025`).
 *
 * Traps `Tab` / `Shift+Tab` inside the active modal container, stops `Escape` propagation so
 * parent shell handlers never double-fire, and restores prior focus cleanly on unmount.
 */

import { useEffect, useRef, type RefObject } from "react";

const FOCUSABLE_SELECTOR =
  'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

export interface FocusTrapOptions {
  readonly active: boolean;
  readonly containerRef: RefObject<HTMLElement | null>;
  readonly initialFocusRef?: RefObject<HTMLElement | null>;
  readonly onEscape?: () => void;
}

function cycleModalFocus(ev: KeyboardEvent, container: HTMLElement): void {
  const focusables = Array.from(container.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR));
  if (focusables.length === 0) {
    ev.preventDefault();
    return;
  }
  const first = focusables[0];
  const last = focusables[focusables.length - 1];
  const active = document.activeElement;
  if (ev.shiftKey && (active === first || !container.contains(active))) {
    ev.preventDefault();
    last?.focus();
  } else if (!ev.shiftKey && (active === last || !container.contains(active))) {
    ev.preventDefault();
    first?.focus();
  }
}

export function useFocusTrap({
  active,
  containerRef,
  initialFocusRef,
  onEscape,
}: FocusTrapOptions): void {
  const onEscapeRef = useRef(onEscape);
  onEscapeRef.current = onEscape;

  useEffect(() => {
    if (!active) return undefined;
    const prevActive =
      document.activeElement instanceof HTMLElement ? document.activeElement : null;

    if (initialFocusRef?.current !== null && initialFocusRef?.current !== undefined) {
      initialFocusRef.current.focus();
    }

    const onKeyDown = (ev: KeyboardEvent): void => {
      const container = containerRef.current;
      if (container === null) return;

      if (ev.key === "Escape") {
        if (onEscapeRef.current !== undefined) {
          ev.preventDefault();
          ev.stopPropagation();
          onEscapeRef.current();
        }
        return;
      }

      if (ev.key === "Tab") {
        cycleModalFocus(ev, container);
        ev.stopPropagation();
      }
    };

    window.addEventListener("keydown", onKeyDown, true);
    return () => {
      window.removeEventListener("keydown", onKeyDown, true);
      if (prevActive !== null && prevActive.isConnected) {
        prevActive.focus();
      }
    };
  }, [active, containerRef, initialFocusRef]);
}
