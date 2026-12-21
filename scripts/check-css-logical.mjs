/* global console, process */
/**
 * Zero-dependency CSS Logical Properties & Embedded Shadow-CSS RTL Linter (`C5-006`).
 *
 * Scans:
 * 1. Every tracked `*.css` file in the repository (`git ls-files "*.css"`).
 * 2. Embedded Shadow DOM / inline CSS TypeScript files:
 *    - `extension/src/lib/video-pill/pill-styles.ts`
 *    - `extension/src/lib/link-refresh-banner.ts`
 *
 * Fails (`exit 1`) with `file:line` diagnostics on any physical horizontal property
 * (`margin-left`, `margin-right`, `padding-left`, `padding-right`, `border-left*`,
 * `border-right*`, `border-*-left-radius`, `border-*-right-radius`,
 * `scroll-margin-left/right`, `scroll-padding-left/right`, `left`, `right`) or
 * physical horizontal value (`text-align: left|right`, `float: left|right`,
 * `clear: left|right`), permitting ONLY explicit viewport-anchor exceptions tagged
 * with `/* rtl-ignore: viewport-anchor *\/`.
 */

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const BANNED_PHYSICAL_PROPS = new Set([
  "margin-left",
  "margin-right",
  "padding-left",
  "padding-right",
  "border-left",
  "border-right",
  "border-left-width",
  "border-right-width",
  "border-left-style",
  "border-right-style",
  "border-left-color",
  "border-right-color",
  "border-top-left-radius",
  "border-top-right-radius",
  "border-bottom-left-radius",
  "border-bottom-right-radius",
  "scroll-margin-left",
  "scroll-margin-right",
  "scroll-padding-left",
  "scroll-padding-right",
  "left",
  "right",
]);

const BANNED_VALUE_PROPS = new Set(["text-align", "float", "clear"]);
const BANNED_DIRECTION_VALUES = new Set(["left", "right"]);
const ALLOWED_IGNORE_DIRECTIVE = "rtl-ignore: viewport-anchor";

const EMBEDDED_TS_CSS_FILES = [
  "extension/src/lib/video-pill/pill-styles.ts",
  "extension/src/lib/link-refresh-banner.ts",
];

/**
 * Parses CSS text via a comment- and string-aware state machine and returns any
 * physical horizontal property/value violations with 1-based line numbers.
 */
export function checkCssText(cssText, filePath, options = {}) {
  const { lineOffset = 0, inlineOnly = false } = options;
  const violations = [];
  const ignoredLines = new Set();

  // Pass 1: Strip /* ... */ comments while preserving exact newlines and recording
  // explicitly justified `/* rtl-ignore: viewport-anchor */` lines.
  let cleaned = "";
  let line = 1;
  let inString = null;
  for (let i = 0; i < cssText.length; i += 1) {
    const ch = cssText[i];
    const next = cssText[i + 1];

    if (inString !== null) {
      cleaned += ch;
      if (ch === "\\" && i + 1 < cssText.length) {
        cleaned += next;
        if (next === "\n") line += 1;
        i += 1;
      } else if (ch === inString) {
        inString = null;
      } else if (ch === "\n") {
        line += 1;
      }
      continue;
    }

    if (ch === '"' || ch === "'") {
      inString = ch;
      cleaned += ch;
      continue;
    }

    if (ch === "/" && next === "*") {
      const startLine = line;
      let commentBody = "";
      cleaned += "  ";
      i += 2;
      while (i < cssText.length) {
        if (cssText[i] === "*" && cssText[i + 1] === "/") {
          cleaned += "  ";
          i += 1;
          break;
        }
        if (cssText[i] === "\n") {
          line += 1;
          cleaned += "\n";
        } else {
          cleaned += " ";
        }
        commentBody += cssText[i];
        i += 1;
      }
      if (commentBody.trim() === ALLOWED_IGNORE_DIRECTIVE) {
        ignoredLines.add(startLine);
        ignoredLines.add(line);
        ignoredLines.add(line + 1);
      }
      continue;
    }

    if (ch === "\n") {
      line += 1;
    }
    cleaned += ch;
  }

  // Pass 2: Walk cleaned CSS tracking brace depth and strings to inspect every
  // declaration (`property: value;`) inside rule blocks (or top-level for inline CSS).
  let depth = 0;
  let stmt = "";
  let stmtStartLine = 1;
  let curLine = 1;
  let strQuote = null;

  const flushDeclaration = () => {
    const trimmed = stmt.trim();
    const declLine = stmtStartLine;
    stmt = "";
    if (trimmed.length === 0) return;
    if (!inlineOnly && depth <= 0) return;
    if (trimmed.startsWith("@")) return;

    const colonIdx = trimmed.indexOf(":");
    if (colonIdx === -1) return;

    const rawProp = trimmed.slice(0, colonIdx).trim();
    const rawVal = trimmed.slice(colonIdx + 1).trim();
    if (!/^[a-z-][a-z0-9-]*$/i.test(rawProp)) return;

    const prop = rawProp.toLowerCase();
    const normalizedVal = rawVal
      .replace(/!important\s*$/i, "")
      .trim()
      .toLowerCase();

    if (ignoredLines.has(declLine)) {
      return;
    }

    if (BANNED_PHYSICAL_PROPS.has(prop)) {
      violations.push({
        file: filePath,
        line: declLine + lineOffset,
        property: prop,
        value: rawVal,
        message: `Physical CSS property '${prop}' is forbidden; use CSS Logical Properties (e.g., inset-inline-start/end, margin-inline-start/end, padding-inline-start/end, border-inline-start/end).`,
      });
    } else if (BANNED_VALUE_PROPS.has(prop) && BANNED_DIRECTION_VALUES.has(normalizedVal)) {
      violations.push({
        file: filePath,
        line: declLine + lineOffset,
        property: prop,
        value: rawVal,
        message: `Physical CSS value '${prop}: ${normalizedVal}' is forbidden; use logical 'start'/'end' or 'inline-start'/'inline-end'.`,
      });
    }
  };

  for (let i = 0; i < cleaned.length; i += 1) {
    const ch = cleaned[i];
    const next = cleaned[i + 1];

    if (strQuote !== null) {
      if (stmt.length === 0) stmtStartLine = curLine;
      stmt += ch;
      if (ch === "\\" && i + 1 < cleaned.length) {
        stmt += next;
        if (next === "\n") curLine += 1;
        i += 1;
      } else if (ch === strQuote) {
        strQuote = null;
      } else if (ch === "\n") {
        curLine += 1;
      }
      continue;
    }

    if (ch === '"' || ch === "'") {
      if (stmt.length === 0) stmtStartLine = curLine;
      strQuote = ch;
      stmt += ch;
      continue;
    }

    if (ch === "{") {
      stmt = "";
      depth += 1;
      continue;
    }

    if (ch === "}") {
      flushDeclaration();
      depth = Math.max(0, depth - 1);
      continue;
    }

    if (ch === ";") {
      flushDeclaration();
      continue;
    }

    if (ch === "\n") {
      curLine += 1;
    }

    if (stmt.length === 0) {
      if (!/\s/.test(ch)) {
        stmtStartLine = curLine;
        stmt += ch;
      }
    } else {
      stmt += ch;
    }
  }
  flushDeclaration();

  return violations;
}

/**
 * Extracts CSS template literals and inline style string literals from embedded TS
 * Shadow-DOM / banner files (`pill-styles.ts`, `link-refresh-banner.ts`) and checks them.
 */
export function checkEmbeddedTsCss(tsSource, filePath) {
  const violations = [];
  let line = 1;
  let i = 0;

  while (i < tsSource.length) {
    const ch = tsSource[i];
    const next = tsSource[i + 1];

    // Skip line comments
    if (ch === "/" && next === "/") {
      i += 2;
      while (i < tsSource.length && tsSource[i] !== "\n") i += 1;
      continue;
    }
    // Skip block comments
    if (ch === "/" && next === "*") {
      i += 2;
      while (i < tsSource.length && !(tsSource[i] === "*" && tsSource[i + 1] === "/")) {
        if (tsSource[i] === "\n") line += 1;
        i += 1;
      }
      i += 2;
      continue;
    }

    // Template literal: inspect as CSS stylesheet if it contains `{` and `:`, or as inline CSS if CSS-like
    if (ch === "`") {
      const startLine = line;
      let content = "";
      i += 1;
      while (i < tsSource.length && tsSource[i] !== "`") {
        if (tsSource[i] === "\\" && i + 1 < tsSource.length) {
          if (tsSource[i + 1] === "\n") line += 1;
          content += tsSource[i] + tsSource[i + 1];
          i += 2;
          continue;
        }
        if (tsSource[i] === "$" && tsSource[i + 1] === "{") {
          // Replace template interpolation with inert placeholder preserving newlines
          i += 2;
          let exprDepth = 1;
          content += "var(--vtx-expr)";
          while (i < tsSource.length && exprDepth > 0) {
            if (tsSource[i] === "{") exprDepth += 1;
            else if (tsSource[i] === "}") exprDepth -= 1;
            else if (tsSource[i] === "\n") {
              line += 1;
              content += "\n";
            }
            i += 1;
          }
          continue;
        }
        if (tsSource[i] === "\n") line += 1;
        content += tsSource[i];
        i += 1;
      }
      i += 1;

      if (content.includes(":") && content.includes("{")) {
        violations.push(...checkCssText(content, filePath, { lineOffset: startLine - 1 }));
      } else if (content.includes(":") && content.includes(";")) {
        violations.push(
          ...checkCssText(content, filePath, { lineOffset: startLine - 1, inlineOnly: true }),
        );
      }
      continue;
    }

    // Quoted string literal: inspect inline CSS declarations (e.g. `VIDEO_PILL_HOST_CSS = "all: initial; ..."`)
    if (ch === '"' || ch === "'") {
      const quote = ch;
      const startLine = line;
      let content = "";
      i += 1;
      while (i < tsSource.length && tsSource[i] !== quote) {
        if (tsSource[i] === "\\" && i + 1 < tsSource.length) {
          if (tsSource[i + 1] === "\n") line += 1;
          content += tsSource[i] + tsSource[i + 1];
          i += 2;
          continue;
        }
        if (tsSource[i] === "\n") line += 1;
        content += tsSource[i];
        i += 1;
      }
      i += 1;

      if (content.includes(":") && content.includes(";")) {
        violations.push(
          ...checkCssText(content, filePath, { lineOffset: startLine - 1, inlineOnly: true }),
        );
      }
      continue;
    }

    if (ch === "\n") line += 1;
    i += 1;
  }

  return violations;
}

function discoverCssFiles(rootDir) {
  try {
    const out = execFileSync("git", ["ls-files", "*.css"], {
      cwd: rootDir,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    });
    return out
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter((s) => s.length > 0 && fs.existsSync(path.join(rootDir, s)));
  } catch {
    return [];
  }
}

export function runWorkspaceCssLogicalCheck(rootDir) {
  const cssFiles = discoverCssFiles(rootDir);
  const allViolations = [];
  let scannedFiles = 0;

  for (const relPath of cssFiles) {
    const absPath = path.join(rootDir, relPath);
    const content = fs.readFileSync(absPath, "utf8");
    allViolations.push(...checkCssText(content, relPath));
    scannedFiles += 1;
  }

  for (const relPath of EMBEDDED_TS_CSS_FILES) {
    const absPath = path.join(rootDir, relPath);
    if (!fs.existsSync(absPath)) continue;
    const content = fs.readFileSync(absPath, "utf8");
    allViolations.push(...checkEmbeddedTsCss(content, relPath));
    scannedFiles += 1;
  }

  return {
    scannedFiles,
    cssFiles,
    embeddedFiles: EMBEDDED_TS_CSS_FILES,
    violations: allViolations,
  };
}

const isMainModule =
  process.argv[1] !== undefined &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isMainModule) {
  const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
  const { scannedFiles, violations } = runWorkspaceCssLogicalCheck(rootDir);

  if (violations.length > 0) {
    console.error(
      `[check-css-logical] FAILED: ${violations.length} physical CSS direction violation(s) found:`,
    );
    for (const v of violations) {
      console.error(`  ${v.file}:${v.line} — ${v.message} (found: ${v.property}: ${v.value})`);
    }
    process.exit(1);
  }

  console.log(
    `[check-css-logical] OK: ${scannedFiles} CSS & embedded Shadow-CSS file(s) passed 100% Logical Properties check.`,
  );
}
