/**
 * Standards-faithful lightweight W3C DOM harness for Vitest Closed Shadow DOM tests (`P2-T10` / `C4-055`).
 *
 * Implements:
 * - Strict `host.shadowRoot === null` for `attachShadow({ mode: "closed" })` (`TH-13`)
 * - W3C Shadow-to-Window composed event propagation with target retargeting, capture & bubble phases
 * - Live `FakeMutationObserver` delivering `addedNodes` / `removedNodes` on `append`/`remove`/`removeChild`
 * - Dynamic `isConnected`, `inert` focus blocking + `doc.activeElement`, `getComputedStyle`,
 *   `clientWidth`/`clientHeight`, and `visualViewport`
 */

import type { VideoRectLike } from "./test-barrel";

const DEFAULT_COMPOSED_EVENTS = new Set([
  "click",
  "pointerdown",
  "pointerup",
  "pointermove",
  "mousedown",
  "mouseup",
  "keydown",
  "keyup",
  "input",
]);

export interface MockEventInit {
  readonly isTrusted?: boolean;
  readonly bubbles?: boolean;
  readonly composed?: boolean;
  readonly key?: string;
  readonly shiftKey?: boolean;
  readonly clientX?: number;
  readonly clientY?: number;
}

export class MockDomEvent {
  public readonly type: string;
  public readonly isTrusted: boolean;
  public readonly bubbles: boolean;
  public readonly composed: boolean;
  public readonly key: string;
  public readonly shiftKey: boolean;
  public readonly clientX: number;
  public readonly clientY: number;
  public target: unknown = null;
  public currentTarget: unknown = null;
  public defaultPrevented = false;
  public propagationStopped = false;

  public constructor(type: string, init: MockEventInit = {}) {
    this.type = type;
    this.isTrusted = init.isTrusted ?? false;
    this.bubbles = init.bubbles ?? true;
    this.composed = init.composed ?? DEFAULT_COMPOSED_EVENTS.has(type);
    this.key = init.key ?? "";
    this.shiftKey = init.shiftKey ?? false;
    this.clientX = init.clientX ?? 0;
    this.clientY = init.clientY ?? 0;
  }

  public preventDefault(): void {
    this.defaultPrevented = true;
  }

  public stopPropagation(): void {
    this.propagationStopped = true;
  }
}

class MockStyleDeclaration {
  public cssText = "";
  public display = "";
  public visibility = "";
  public opacity = "";
  private readonly props = new Map<string, string>();

  public setProperty(name: string, value: string): void {
    this.props.set(name, value);
    if (name === "display") this.display = value;
    else if (name === "visibility") this.visibility = value;
    else if (name === "opacity") this.opacity = value;
  }

  public getPropertyValue(name: string): string {
    if (name === "display" && this.display.length > 0) return this.display;
    if (name === "visibility" && this.visibility.length > 0) return this.visibility;
    if (name === "opacity" && this.opacity.length > 0) return this.opacity;
    return this.props.get(name) ?? "";
  }
}

type ListenerFn = (event: MockDomEvent) => void;

interface ListenerEntry {
  readonly fn: ListenerFn;
  readonly capture: boolean;
  readonly once: boolean;
}

interface MutationObserverRecord {
  readonly cb: MutationCallback;
  readonly targets: Map<MockNode, { readonly childList: boolean; readonly subtree: boolean }>;
}

interface EnvRuntimeHooks {
  readonly getDocElement: () => MockNode;
  readonly getDocument: () => Document;
  readonly getWindow: () => Window;
  readonly getDocListeners: (type: string, capture: boolean) => readonly ListenerEntry[];
  readonly getWinListeners: (type: string, capture: boolean) => readonly ListenerEntry[];
  readonly onAttachShadow: (host: MockNode, mode: "open" | "closed", root: MockShadowRoot) => void;
  readonly notifyMutation: (
    target: MockNode,
    addedNodes: readonly MockNode[],
    removedNodes: readonly MockNode[],
  ) => void;
  readonly setActiveElement: (el: MockNode | null) => void;
}

function parseListenerOptions(options?: boolean | AddEventListenerOptions): {
  readonly capture: boolean;
  readonly once: boolean;
} {
  if (typeof options === "boolean") {
    return { capture: options, once: false };
  }
  return {
    capture: options?.capture === true,
    once: options?.once === true,
  };
}

export class MockNode {
  public readonly tagName: string;
  public parentNode: MockNode | null = null;
  public readonly children: MockNode[] = [];
  public readonly dataset: Record<string, string> = {};
  public readonly style = new MockStyleDeclaration();
  public readonly attributes = new Map<string, string>();
  public id = "";
  public className = "";
  public lang = "";
  public dir = "";
  public title = "";
  public hidden = false;
  public disabled = false;
  public inert = false;
  public tabIndex = 0;
  public type = "";
  public value = "";
  public checked = false;
  public src = "";
  public currentSrc = "";
  public clientWidth = 0;
  public clientHeight = 0;
  public shadowRoot: MockShadowRoot | null = null;

  private ownText = "";
  private rect: VideoRectLike = { top: 0, bottom: 0, left: 0, right: 0, width: 0, height: 0 };
  private readonly listeners = new Map<string, ListenerEntry[]>();
  private readonly hooks: EnvRuntimeHooks | undefined;

  public constructor(tagName: string, hooks?: EnvRuntimeHooks) {
    this.tagName = tagName.toUpperCase();
    this.hooks = hooks;
  }

  public get parentElement(): MockNode | null {
    if (this.parentNode === null || this.parentNode instanceof MockShadowRoot) {
      return null;
    }
    return this.parentNode;
  }

  public get isConnected(): boolean {
    if (this.hooks === undefined) {
      return this.parentNode !== null;
    }
    return isNodeConnectedToRoot(this, this.hooks.getDocElement());
  }

  public get textContent(): string {
    if (this.children.length === 0) {
      return this.ownText;
    }
    return this.ownText + this.children.map((c) => c.textContent).join("");
  }

  public set textContent(val: string) {
    this.ownText = val;
    if (this.children.length > 0) {
      const removed = [...this.children];
      for (const child of removed) {
        child.parentNode = null;
      }
      this.children.length = 0;
      this.hooks?.notifyMutation(this, [], removed);
    }
  }

  public setRect(next: VideoRectLike): void {
    this.rect = next;
  }

  public getBoundingClientRect(): VideoRectLike {
    return this.rect;
  }

  public setAttribute(name: string, value: string): void {
    this.attributes.set(name, value);
    if (name === "class") {
      this.className = value;
    } else if (name === "id") {
      this.id = value;
    } else if (name === "dir") {
      this.dir = value;
    } else if (name === "lang") {
      this.lang = value;
    } else if (name === "tabindex") {
      this.tabIndex = Number.parseInt(value, 10) || 0;
    }
  }

  public getAttribute(name: string): string | null {
    if (name === "id" && this.id.length > 0) return this.id;
    if (name === "dir" && this.dir.length > 0) return this.dir;
    if (name === "lang" && this.lang.length > 0) return this.lang;
    return this.attributes.get(name) ?? null;
  }

  public removeAttribute(name: string): void {
    this.attributes.delete(name);
  }

  public contains(other: unknown): boolean {
    let cursor = other as MockNode | null;
    while (cursor !== null) {
      if (cursor === this) {
        return true;
      }
      cursor = cursor.parentNode;
    }
    return false;
  }

  public append(...nodes: MockNode[]): void {
    const added: MockNode[] = [];
    for (const node of nodes) {
      if (node.tagName === "#DOCUMENT-FRAGMENT") {
        const fragChildren = [...node.children];
        node.children.length = 0;
        for (const fc of fragChildren) {
          fc.parentNode = this;
          this.children.push(fc);
          added.push(fc);
        }
        continue;
      }
      if (node.parentNode !== null) {
        node.remove();
      }
      node.parentNode = this;
      this.children.push(node);
      added.push(node);
    }
    if (added.length > 0) {
      this.hooks?.notifyMutation(this, added, []);
    }
  }

  public appendChild(node: MockNode): MockNode {
    this.append(node);
    return node;
  }

  public removeChild(child: MockNode): MockNode {
    const idx = this.children.indexOf(child);
    if (idx >= 0) {
      this.children.splice(idx, 1);
      child.parentNode = null;
      this.hooks?.notifyMutation(this, [], [child]);
    }
    return child;
  }

  public replaceChildren(...nodes: MockNode[]): void {
    const removed = [...this.children];
    for (const child of removed) {
      child.parentNode = null;
    }
    this.children.length = 0;
    this.ownText = "";
    if (removed.length > 0) {
      this.hooks?.notifyMutation(this, [], removed);
    }
    this.append(...nodes);
  }

  public remove(): void {
    if (this.parentNode === null) {
      return;
    }
    const parent = this.parentNode;
    const idx = parent.children.indexOf(this);
    if (idx >= 0) {
      parent.children.splice(idx, 1);
    }
    this.parentNode = null;
    this.hooks?.notifyMutation(parent, [], [this]);
  }

  public attachShadow(init: { readonly mode: "open" | "closed" }): MockShadowRoot {
    const root = new MockShadowRoot(this, init.mode, this.hooks);
    // Strict DOM standard: closed shadow roots MUST leave `host.shadowRoot === null`!
    this.shadowRoot = init.mode === "open" ? root : null;
    this.hooks?.onAttachShadow(this, init.mode, root);
    return root;
  }

  public focus(): void {
    if (this.disabled || this.hidden || this.tabIndex < 0 || hasInertOrHiddenAncestor(this)) {
      return;
    }
    this.hooks?.setActiveElement(this);
  }

  public blur(): void {
    this.hooks?.setActiveElement(null);
  }

  public addEventListener(
    type: string,
    listener: ListenerFn,
    options?: boolean | AddEventListenerOptions,
  ): void {
    const { capture, once } = parseListenerOptions(options);
    const list = this.listeners.get(type) ?? [];
    list.push({ fn: listener, capture, once });
    this.listeners.set(type, list);
  }

  public removeEventListener(
    type: string,
    listener: ListenerFn,
    options?: boolean | EventListenerOptions,
  ): void {
    const capture = typeof options === "boolean" ? options : options?.capture === true;
    const list = this.listeners.get(type);
    if (list === undefined) {
      return;
    }
    const idx = list.findIndex((entry) => entry.fn === listener && entry.capture === capture);
    if (idx >= 0) {
      list.splice(idx, 1);
    }
  }

  public dispatchEvent(event: MockDomEvent): boolean {
    return dispatchW3cEvent(this, event, this.hooks);
  }

  public getListenerEntries(type: string, capture: boolean): readonly ListenerEntry[] {
    return (this.listeners.get(type) ?? []).filter((e) => e.capture === capture);
  }

  public getListeners(type: string): readonly ListenerFn[] {
    return (this.listeners.get(type) ?? []).map((e) => e.fn);
  }

  public querySelectorAll(selector: string): MockNode[] {
    const results: MockNode[] = [];
    const visit = (node: MockNode): void => {
      for (const child of node.children) {
        if (matchesSimpleSelector(child, selector)) {
          results.push(child);
        }
        visit(child);
      }
    };
    visit(this);
    return results;
  }

  public querySelector(selector: string): MockNode | null {
    return this.querySelectorAll(selector)[0] ?? null;
  }

  public getElementById(id: string): MockNode | null {
    const visit = (node: MockNode): MockNode | null => {
      if (node.id === id) {
        return node;
      }
      for (const child of node.children) {
        const hit = visit(child);
        if (hit !== null) {
          return hit;
        }
      }
      return null;
    };
    return visit(this);
  }
}

export class MockShadowRoot extends MockNode {
  public readonly host: MockNode;
  public readonly mode: "open" | "closed";

  public constructor(host: MockNode, mode: "open" | "closed", hooks?: EnvRuntimeHooks) {
    super("#shadow-root", hooks);
    this.host = host;
    this.mode = mode;
  }
}

function isNodeConnectedToRoot(start: MockNode, root: MockNode): boolean {
  let cursor: MockNode | null = start;
  while (cursor !== null) {
    if (cursor === root) return true;
    cursor = cursor instanceof MockShadowRoot ? cursor.host : cursor.parentNode;
  }
  return false;
}

function hasInertOrHiddenAncestor(start: MockNode): boolean {
  let cursor: MockNode | null = start;
  while (cursor !== null) {
    if (cursor.inert || cursor.hidden) return true;
    cursor = cursor instanceof MockShadowRoot ? cursor.host : cursor.parentNode;
  }
  return false;
}

interface PropagationHop {
  readonly targetForHop: unknown;
  readonly invoke: (capture: boolean, event: MockDomEvent) => void;
}

function invokeNodeListeners(
  node: MockNode,
  type: string,
  capture: boolean,
  event: MockDomEvent,
): void {
  const entries = [...node.getListenerEntries(type, capture)];
  for (const entry of entries) {
    if (entry.once) {
      node.removeEventListener(type, entry.fn, capture);
    }
    entry.fn(event);
  }
}

/**
 * Standards-faithful W3C composed Shadow-to-Window propagation with capture/bubble phases
 * and ShadowRoot target retargeting (`C4-055`).
 */
function dispatchW3cEvent(
  start: MockNode,
  event: MockDomEvent,
  hooks: EnvRuntimeHooks | undefined,
): boolean {
  const path: PropagationHop[] = [];
  let cursor: MockNode | null = start;
  let currentRetarget: unknown = start;
  let crossedIntoLightDom = !(start instanceof MockShadowRoot);

  while (cursor !== null) {
    const node: MockNode = cursor;
    const hopTarget = currentRetarget;
    path.push({
      targetForHop: hopTarget,
      invoke: (capture, ev) => {
        ev.target = hopTarget;
        ev.currentTarget = node;
        invokeNodeListeners(node, ev.type, capture, ev);
      },
    });

    if (node instanceof MockShadowRoot) {
      if (!event.composed) {
        crossedIntoLightDom = false;
        break;
      }
      // Retarget across shadow boundary to host element (W3C DOM §4.2)
      currentRetarget = node.host;
      crossedIntoLightDom = true;
      cursor = node.host;
    } else {
      cursor = node.parentNode;
    }
  }

  if (hooks !== undefined && crossedIntoLightDom && start.isConnected) {
    const docTarget = currentRetarget;
    path.push({
      targetForHop: docTarget,
      invoke: (capture, ev) => {
        ev.target = docTarget;
        ev.currentTarget = hooks.getDocument();
        for (const entry of [...hooks.getDocListeners(ev.type, capture)]) {
          entry.fn(ev);
        }
      },
    });
    path.push({
      targetForHop: docTarget,
      invoke: (capture, ev) => {
        ev.target = docTarget;
        ev.currentTarget = hooks.getWindow();
        for (const entry of [...hooks.getWinListeners(ev.type, capture)]) {
          entry.fn(ev);
        }
      },
    });
  }

  // 1. Capture phase (window -> document -> ancestors)
  for (let i = path.length - 1; i >= 1; i -= 1) {
    if (event.propagationStopped) break;
    path[i]?.invoke(true, event);
  }

  // 2. Target phase (capture then bubble on target)
  if (!event.propagationStopped && path[0] !== undefined) {
    path[0].invoke(true, event);
    if (!event.propagationStopped) {
      path[0].invoke(false, event);
    }
  }

  // 3. Bubble phase (ancestors -> document -> window)
  if (event.bubbles) {
    for (let i = 1; i < path.length; i += 1) {
      if (event.propagationStopped) break;
      path[i]?.invoke(false, event);
    }
  }

  return !event.defaultPrevented;
}

function matchesSimpleSelector(node: MockNode, selector: string): boolean {
  const parts = selector
    .split(",")
    .map((p) => p.trim())
    .filter((p) => p.length > 0);
  if (parts.length > 1) {
    return parts.some((part) => matchesSimpleSelector(node, part));
  }
  const s = parts[0] ?? "";
  if (s.startsWith("#")) {
    return node.id === s.slice(1);
  }
  if (s.startsWith(".")) {
    const cls = s.slice(1);
    return node.className.split(/\s+/).includes(cls);
  }
  const attrEq = /^([a-zA-Z0-9_-]*)\[([a-zA-Z0-9_-]+)="([^"]+)"\]$/.exec(s);
  if (attrEq !== null) {
    const [, tag, attr, val] = attrEq;
    if (tag !== undefined && tag.length > 0 && node.tagName !== tag.toUpperCase()) {
      return false;
    }
    if (attr === "type") {
      return node.type === val;
    }
    if (attr?.startsWith("data-")) {
      const dsKey = attr.slice(5).replace(/-([a-z])/g, (_, ch: string) => ch.toUpperCase());
      if (node.dataset[dsKey] === val) {
        return true;
      }
    }
    return attr !== undefined && node.getAttribute(attr) === val;
  }
  const tagAttr = /^([a-zA-Z0-9_-]*)\[([a-zA-Z0-9_-]+)\]$/.exec(s);
  if (tagAttr !== null) {
    const [, tag, attr] = tagAttr;
    if (tag !== undefined && tag.length > 0 && node.tagName !== tag.toUpperCase()) {
      return false;
    }
    if (attr === "src") {
      return node.src.length > 0;
    }
    if (attr?.startsWith("data-")) {
      const dsKey = attr.slice(5).replace(/-([a-z])/g, (_, ch: string) => ch.toUpperCase());
      if (node.dataset[dsKey] !== undefined) {
        return true;
      }
    }
    return attr !== undefined && node.getAttribute(attr) !== null;
  }
  return node.tagName === s.toUpperCase();
}

export interface MockBrowserEnv {
  readonly win: Window;
  readonly doc: Document;
  readonly docElement: MockNode;
  readonly body: MockNode;
  readonly capturedShadowRoots: Array<{
    readonly host: MockNode;
    readonly mode: "open" | "closed";
    readonly root: MockShadowRoot;
  }>;
  readonly createVideo: (rect: VideoRectLike, src?: string) => MockNode;
  readonly emitIntersection: (target: MockNode, isIntersecting: boolean, ratio?: number) => void;
  readonly emitResize: (target: MockNode) => void;
  readonly setFullscreenElement: (el: MockNode | null) => void;
  readonly setPictureInPictureElement: (el: MockNode | null) => void;
  readonly setTitle: (title: string) => void;
  readonly setLocationHref: (href: string) => void;
  readonly setClientDimensions: (width: number, height: number) => void;
  readonly getWindowListenerCount: (type?: string) => number;
  readonly getDocumentListenerCount: (type?: string) => number;
  readonly dispatchWindowEvent: (event: MockDomEvent) => void;
  readonly dispatchDocumentEvent: (event: MockDomEvent) => void;
}

export function createMockBrowserEnv(
  initialHref = "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
  viewportWidth = 1280,
  viewportHeight = 720,
): MockBrowserEnv {
  const capturedShadowRoots: Array<{
    readonly host: MockNode;
    readonly mode: "open" | "closed";
    readonly root: MockShadowRoot;
  }> = [];

  const docListeners = new Map<string, ListenerEntry[]>();
  const winListeners = new Map<string, ListenerEntry[]>();
  const vvListeners = new Map<string, ListenerEntry[]>();
  const mutationObservers = new Set<MutationObserverRecord>();
  const intersectionObservers: Array<{
    readonly cb: IntersectionObserverCallback;
    readonly targets: Set<MockNode>;
  }> = [];
  const resizeObservers: Array<{
    readonly cb: ResizeObserverCallback;
    readonly targets: Set<MockNode>;
  }> = [];

  let currentHref = initialHref;
  let currentTitle = "Sample Video - YouTube";
  let fullscreenElement: MockNode | null = null;
  let pictureInPictureElement: MockNode | null = null;
  let activeElement: MockNode | null = null;

  const refs: { doc?: Document; win?: Window; docElement?: MockNode } = {};

  const notifyMutation = (
    target: MockNode,
    addedNodes: readonly MockNode[],
    removedNodes: readonly MockNode[],
  ): void => {
    for (const obs of mutationObservers) {
      let matches = false;
      for (const [observedNode, opts] of obs.targets.entries()) {
        if (!opts.childList) continue;
        if (observedNode === target || (opts.subtree && observedNode.contains(target))) {
          matches = true;
          break;
        }
      }
      if (matches) {
        obs.cb(
          [
            {
              type: "childList",
              target: target as unknown as Node,
              addedNodes: addedNodes as unknown as NodeList,
              removedNodes: removedNodes as unknown as NodeList,
            } as MutationRecord,
          ],
          {} as MutationObserver,
        );
      }
    }
  };

  const hooks: EnvRuntimeHooks = {
    getDocElement: () => refs.docElement as MockNode,
    getDocument: () => refs.doc as Document,
    getWindow: () => refs.win as Window,
    getDocListeners: (type, capture) =>
      (docListeners.get(type) ?? []).filter((e) => e.capture === capture),
    getWinListeners: (type, capture) =>
      (winListeners.get(type) ?? []).filter((e) => e.capture === capture),
    onAttachShadow: (host, mode, root) => {
      capturedShadowRoots.push({ host, mode, root });
    },
    notifyMutation,
    setActiveElement: (el) => {
      activeElement = el;
    },
  };

  const docElement = new MockNode("html", hooks);
  docElement.clientWidth = viewportWidth;
  docElement.clientHeight = viewportHeight;
  refs.docElement = docElement;

  const body = new MockNode("body", hooks);
  docElement.append(body);

  class FakeIntersectionObserver {
    private readonly record: {
      readonly cb: IntersectionObserverCallback;
      readonly targets: Set<MockNode>;
    };

    public constructor(cb: IntersectionObserverCallback) {
      this.record = { cb, targets: new Set<MockNode>() };
      intersectionObservers.push(this.record);
    }

    public observe(target: Element): void {
      this.record.targets.add(target as unknown as MockNode);
    }

    public unobserve(target: Element): void {
      this.record.targets.delete(target as unknown as MockNode);
    }

    public disconnect(): void {
      this.record.targets.clear();
    }
  }

  class FakeResizeObserver {
    private readonly record: {
      readonly cb: ResizeObserverCallback;
      readonly targets: Set<MockNode>;
    };

    public constructor(cb: ResizeObserverCallback) {
      this.record = { cb, targets: new Set<MockNode>() };
      resizeObservers.push(this.record);
    }

    public observe(target: Element): void {
      this.record.targets.add(target as unknown as MockNode);
    }

    public unobserve(target: Element): void {
      this.record.targets.delete(target as unknown as MockNode);
    }

    public disconnect(): void {
      this.record.targets.clear();
    }
  }

  class FakeMutationObserver {
    private readonly record: MutationObserverRecord;

    public constructor(cb: MutationCallback) {
      this.record = { cb, targets: new Map() };
      mutationObservers.add(this.record);
    }

    public observe(target: Node, options?: MutationObserverInit): void {
      this.record.targets.set(target as unknown as MockNode, {
        childList: options?.childList !== false,
        subtree: options?.subtree === true,
      });
    }

    public disconnect(): void {
      this.record.targets.clear();
      mutationObservers.delete(this.record);
    }
  }

  const addMapListener = (
    map: Map<string, ListenerEntry[]>,
    type: string,
    fn: ListenerFn,
    options?: boolean | AddEventListenerOptions,
  ): void => {
    const { capture, once } = parseListenerOptions(options);
    const list = map.get(type) ?? [];
    list.push({ fn, capture, once });
    map.set(type, list);
  };

  const removeMapListener = (
    map: Map<string, ListenerEntry[]>,
    type: string,
    fn: ListenerFn,
    options?: boolean | EventListenerOptions,
  ): void => {
    const capture = typeof options === "boolean" ? options : options?.capture === true;
    const list = map.get(type);
    if (list === undefined) return;
    const idx = list.findIndex((entry) => entry.fn === fn && entry.capture === capture);
    if (idx >= 0) list.splice(idx, 1);
  };

  const doc = {
    documentElement: docElement,
    body,
    get title() {
      return currentTitle;
    },
    set title(v: string) {
      currentTitle = v;
    },
    get fullscreenElement() {
      return fullscreenElement;
    },
    get pictureInPictureElement() {
      return pictureInPictureElement;
    },
    get activeElement() {
      return activeElement;
    },
    createElement: (tag: string) => new MockNode(tag, hooks),
    createElementNS: (_ns: string, tag: string) => new MockNode(tag, hooks),
    createDocumentFragment: () => new MockNode("#document-fragment", hooks),
    getElementById: (id: string) => docElement.getElementById(id),
    querySelector: (selector: string) => docElement.querySelector(selector),
    querySelectorAll: (selector: string) => docElement.querySelectorAll(selector),
    addEventListener: (type: string, fn: ListenerFn, options?: boolean | AddEventListenerOptions) =>
      addMapListener(docListeners, type, fn, options),
    removeEventListener: (type: string, fn: ListenerFn, options?: boolean | EventListenerOptions) =>
      removeMapListener(docListeners, type, fn, options),
  } as unknown as Document;
  refs.doc = doc;

  const visualViewport = {
    addEventListener: (type: string, fn: ListenerFn, options?: boolean | AddEventListenerOptions) =>
      addMapListener(vvListeners, type, fn, options),
    removeEventListener: (type: string, fn: ListenerFn, options?: boolean | EventListenerOptions) =>
      removeMapListener(vvListeners, type, fn, options),
  };

  const win = {
    innerWidth: viewportWidth,
    innerHeight: viewportHeight,
    visualViewport,
    get location() {
      return { href: currentHref };
    },
    getComputedStyle: (el: Element) => {
      const node = el as unknown as MockNode;
      return {
        display: node.style.display || "block",
        visibility: node.style.visibility || "visible",
        opacity: node.style.opacity || "1",
      };
    },
    IntersectionObserver: FakeIntersectionObserver,
    ResizeObserver: FakeResizeObserver,
    MutationObserver: FakeMutationObserver,
    requestAnimationFrame: (cb: FrameRequestCallback) =>
      setTimeout(() => cb(Date.now()), 0) as unknown as number,
    cancelAnimationFrame: (id: number) =>
      clearTimeout(id as unknown as ReturnType<typeof setTimeout>),
    setTimeout,
    addEventListener: (type: string, fn: ListenerFn, options?: boolean | AddEventListenerOptions) =>
      addMapListener(winListeners, type, fn, options),
    removeEventListener: (type: string, fn: ListenerFn, options?: boolean | EventListenerOptions) =>
      removeMapListener(winListeners, type, fn, options),
  } as unknown as Window;
  refs.win = win;

  const countListeners = (map: Map<string, ListenerEntry[]>, type?: string): number => {
    if (type !== undefined) {
      return map.get(type)?.length ?? 0;
    }
    let total = 0;
    for (const entries of map.values()) {
      total += entries.length;
    }
    return total;
  };

  return {
    win,
    doc,
    docElement,
    body,
    capturedShadowRoots,
    createVideo: (rect: VideoRectLike, src = "") => {
      const video = new MockNode("video", hooks);
      video.setRect(rect);
      video.src = src;
      video.currentSrc = src;
      body.append(video);
      return video;
    },
    emitIntersection: (
      target: MockNode,
      isIntersecting: boolean,
      ratio = isIntersecting ? 0.8 : 0,
    ) => {
      for (const obs of intersectionObservers) {
        if (obs.targets.has(target)) {
          obs.cb(
            [
              {
                target: target as unknown as Element,
                isIntersecting,
                intersectionRatio: ratio,
              } as IntersectionObserverEntry,
            ],
            {} as IntersectionObserver,
          );
        }
      }
    },
    emitResize: (target: MockNode) => {
      for (const obs of resizeObservers) {
        if (obs.targets.has(target)) {
          obs.cb(
            [{ target: target as unknown as Element } as ResizeObserverEntry],
            {} as ResizeObserver,
          );
        }
      }
    },
    setFullscreenElement: (el) => {
      fullscreenElement = el;
    },
    setPictureInPictureElement: (el) => {
      pictureInPictureElement = el;
    },
    setTitle: (title) => {
      currentTitle = title;
    },
    setLocationHref: (href) => {
      currentHref = href;
    },
    setClientDimensions: (width, height) => {
      docElement.clientWidth = width;
      docElement.clientHeight = height;
    },
    getWindowListenerCount: (type) => countListeners(winListeners, type),
    getDocumentListenerCount: (type) => countListeners(docListeners, type),
    dispatchWindowEvent: (event: MockDomEvent) => {
      for (const entry of [...(winListeners.get(event.type) ?? [])]) {
        entry.fn(event);
      }
    },
    dispatchDocumentEvent: (event: MockDomEvent) => {
      for (const entry of [...(docListeners.get(event.type) ?? [])]) {
        entry.fn(event);
      }
    },
  };
}
