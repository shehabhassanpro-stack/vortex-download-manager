/**
 * Standards-faithful lightweight DOM harness for Vitest Closed Shadow DOM tests (`P2-T10`).
 *
 * Strictly enforces `host.shadowRoot === null` when `attachShadow({ mode: "closed" })` is
 * invoked and sets `event.isTrusted = false` by default on synthetic events (`TH-13`).
 */

import type { VideoRectLike } from "../src/index";

export interface MockEventInit {
  readonly isTrusted?: boolean;
  readonly bubbles?: boolean;
  readonly key?: string;
  readonly clientX?: number;
  readonly clientY?: number;
}

export class MockDomEvent {
  public readonly type: string;
  public readonly isTrusted: boolean;
  public readonly bubbles: boolean;
  public readonly key: string;
  public readonly clientX: number;
  public readonly clientY: number;
  public target: unknown = null;
  public defaultPrevented = false;
  public propagationStopped = false;

  public constructor(type: string, init: MockEventInit = {}) {
    this.type = type;
    this.isTrusted = init.isTrusted ?? false;
    this.bubbles = init.bubbles ?? true;
    this.key = init.key ?? "";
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
  private readonly props = new Map<string, string>();

  public setProperty(name: string, value: string): void {
    this.props.set(name, value);
  }

  public getPropertyValue(name: string): string {
    return this.props.get(name) ?? "";
  }
}

type ListenerFn = (event: MockDomEvent) => void;

export class MockNode {
  public readonly tagName: string;
  public parentNode: MockNode | null = null;
  public readonly children: MockNode[] = [];
  public readonly dataset: Record<string, string> = {};
  public readonly style = new MockStyleDeclaration();
  public readonly attributes = new Map<string, string>();
  public className = "";
  public lang = "";
  public dir = "";
  public hidden = false;
  public disabled = false;
  public type = "";
  public value = "";
  public checked = false;
  public src = "";
  public currentSrc = "";
  public shadowRoot: MockShadowRoot | null = null;

  private ownText = "";
  private rect: VideoRectLike = { top: 0, bottom: 0, left: 0, right: 0, width: 0, height: 0 };
  private readonly listeners = new Map<string, ListenerFn[]>();
  private readonly onAttachShadow:
    ((host: MockNode, mode: "open" | "closed", root: MockShadowRoot) => void) | undefined;

  public constructor(
    tagName: string,
    onAttachShadow?: (host: MockNode, mode: "open" | "closed", root: MockShadowRoot) => void,
  ) {
    this.tagName = tagName.toUpperCase();
    this.onAttachShadow = onAttachShadow;
  }

  public get textContent(): string {
    if (this.children.length === 0) {
      return this.ownText;
    }
    return this.ownText + this.children.map((c) => c.textContent).join("");
  }

  public set textContent(val: string) {
    this.ownText = val;
    this.children.length = 0;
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
    }
  }

  public getAttribute(name: string): string | null {
    return this.attributes.get(name) ?? null;
  }

  public append(...nodes: MockNode[]): void {
    for (const node of nodes) {
      if (node.parentNode !== null) {
        node.remove();
      }
      node.parentNode = this;
      this.children.push(node);
    }
  }

  public replaceChildren(...nodes: MockNode[]): void {
    for (const child of this.children) {
      child.parentNode = null;
    }
    this.children.length = 0;
    this.ownText = "";
    this.append(...nodes);
  }

  public remove(): void {
    if (this.parentNode === null) {
      return;
    }
    const idx = this.parentNode.children.indexOf(this);
    if (idx >= 0) {
      this.parentNode.children.splice(idx, 1);
    }
    this.parentNode = null;
  }

  public attachShadow(init: { readonly mode: "open" | "closed" }): MockShadowRoot {
    const root = new MockShadowRoot(this, init.mode);
    // Strict DOM standard: closed shadow roots MUST leave `host.shadowRoot === null`!
    this.shadowRoot = init.mode === "open" ? root : null;
    this.onAttachShadow?.(this, init.mode, root);
    return root;
  }

  public focus(): void {
    // No-op in mock
  }

  public addEventListener(type: string, listener: ListenerFn): void {
    const list = this.listeners.get(type) ?? [];
    list.push(listener);
    this.listeners.set(type, list);
  }

  public removeEventListener(type: string, listener: ListenerFn): void {
    const list = this.listeners.get(type);
    if (list === undefined) {
      return;
    }
    const idx = list.indexOf(listener);
    if (idx >= 0) {
      list.splice(idx, 1);
    }
  }

  public dispatchEvent(event: MockDomEvent): boolean {
    return dispatchDomEvent(this, event);
  }

  public getListeners(type: string): readonly ListenerFn[] {
    return this.listeners.get(type) ?? [];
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
}

export class MockShadowRoot extends MockNode {
  public readonly host: MockNode;
  public readonly mode: "open" | "closed";

  public constructor(host: MockNode, mode: "open" | "closed") {
    super("#shadow-root");
    this.host = host;
    this.mode = mode;
  }
}

function dispatchDomEvent(start: MockNode, event: MockDomEvent): boolean {
  if (event.target === null) {
    event.target = start;
  }
  let cursor: MockNode | null = start;
  while (cursor !== null) {
    for (const fn of [...cursor.getListeners(event.type)]) {
      fn(event);
    }
    if (!event.bubbles || event.propagationStopped) {
      break;
    }
    cursor = cursor.parentNode;
  }
  return !event.defaultPrevented;
}

function matchesSimpleSelector(node: MockNode, selector: string): boolean {
  const s = selector.trim();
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
  const tagAttr = /^([a-zA-Z0-9_-]+)\[([a-zA-Z0-9_-]+)\]$/.exec(s);
  if (tagAttr !== null) {
    const [, tag, attr] = tagAttr;
    if (tag !== undefined && node.tagName !== tag.toUpperCase()) {
      return false;
    }
    return attr === "src"
      ? node.src.length > 0
      : attr !== undefined && node.getAttribute(attr) !== null;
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

  const onAttachShadow = (host: MockNode, mode: "open" | "closed", root: MockShadowRoot): void => {
    capturedShadowRoots.push({ host, mode, root });
  };

  const docElement = new MockNode("html", onAttachShadow);
  const body = new MockNode("body", onAttachShadow);
  docElement.append(body);

  const docListeners = new Map<string, ListenerFn[]>();
  const winListeners = new Map<string, ListenerFn[]>();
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
    public observe(): void {
      // Controlled directly in tests via rescan/append
    }
    public disconnect(): void {
      // No-op
    }
  }

  const doc = {
    documentElement: docElement,
    body,
    get title() {
      return currentTitle;
    },
    get fullscreenElement() {
      return fullscreenElement;
    },
    get pictureInPictureElement() {
      return pictureInPictureElement;
    },
    createElement: (tag: string) => new MockNode(tag, onAttachShadow),
    createElementNS: (_ns: string, tag: string) => new MockNode(tag, onAttachShadow),
    querySelectorAll: (selector: string) => docElement.querySelectorAll(selector),
    addEventListener: (type: string, fn: ListenerFn) => {
      const list = docListeners.get(type) ?? [];
      list.push(fn);
      docListeners.set(type, list);
    },
    removeEventListener: (type: string, fn: ListenerFn) => {
      const list = docListeners.get(type);
      if (list !== undefined) {
        const idx = list.indexOf(fn);
        if (idx >= 0) list.splice(idx, 1);
      }
    },
  } as unknown as Document;

  const win = {
    innerWidth: viewportWidth,
    innerHeight: viewportHeight,
    get location() {
      return { href: currentHref };
    },
    IntersectionObserver: FakeIntersectionObserver,
    ResizeObserver: FakeResizeObserver,
    MutationObserver: FakeMutationObserver,
    requestAnimationFrame: (cb: FrameRequestCallback) =>
      setTimeout(() => cb(Date.now()), 0) as unknown as number,
    cancelAnimationFrame: (id: number) =>
      clearTimeout(id as unknown as ReturnType<typeof setTimeout>),
    setTimeout,
    addEventListener: (type: string, fn: ListenerFn) => {
      const list = winListeners.get(type) ?? [];
      list.push(fn);
      winListeners.set(type, list);
    },
    removeEventListener: (type: string, fn: ListenerFn) => {
      const list = winListeners.get(type);
      if (list !== undefined) {
        const idx = list.indexOf(fn);
        if (idx >= 0) list.splice(idx, 1);
      }
    },
  } as unknown as Window;

  return {
    win,
    doc,
    docElement,
    body,
    capturedShadowRoots,
    createVideo: (rect: VideoRectLike, src = "") => {
      const video = new MockNode("video", onAttachShadow);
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
    dispatchWindowEvent: (event: MockDomEvent) => {
      for (const fn of [...(winListeners.get(event.type) ?? [])]) {
        fn(event);
      }
    },
    dispatchDocumentEvent: (event: MockDomEvent) => {
      for (const fn of [...(docListeners.get(event.type) ?? [])]) {
        fn(event);
      }
    },
  };
}
