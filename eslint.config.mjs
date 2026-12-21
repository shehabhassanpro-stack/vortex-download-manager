import js from "@eslint/js";
import { defineConfig } from "eslint/config";
import tseslint from "typescript-eslint";

/**
 * Shared `@tauri-apps/api/core` raw `invoke()` prohibition (`C5-005` / `Engineering-Standards.md` §1.2).
 * Spread explicitly into EVERY `no-restricted-imports` override so ESLint flat config never clobbers it.
 */
const TAURI_INVOKE_BAN_PATH = {
  name: "@tauri-apps/api/core",
  importNames: ["invoke"],
  message:
    "Raw Tauri invoke() is prohibited in UI components (Engineering-Standards.md §1.2). Use auto-generated typed functions in src/bindings/ instead.",
};

const FEATURE_SLICES = ["capture", "diagnostics", "downloads", "progress", "settings"];

/**
 * Custom RTL-First ESLint Plugin (`Engineering-Standards.md` §3.3 / `P0-T04` / `C5-006`).
 * Bans physical horizontal CSS utility classes (`ml-*`, `mr-*`, `pl-*`, `pr-*`,
 * `left-*`, `right-*`, `text-left`, `text-right`, `float-left`, `float-right`,
 * `clear-left`, `clear-right`, `border-l*`, `border-r*`, `rounded-l*`, `rounded-r*`,
 * `rounded-tl*`, `rounded-tr*`, `rounded-bl*`, `rounded-br*`, `inset-l-*`, `inset-r-*`,
 * `scroll-ml-*`, `scroll-mr-*`, `scroll-pl-*`, `scroll-pr-*`), physical JS/CSS style
 * properties (`22` properties) & physical values (`textAlign`/`float`/`clear` = `"left"`|`"right"`),
 * extracted `CSSProperties` objects, dynamic `className` expressions, and vanilla DOM
 * (`el.style.*`, `el.style.setProperty`, `el.classList.*`, `el.className`, `el.setAttribute`).
 */
const PHYSICAL_CLASS_RE =
  /(?:^|[\s:'"`])(?:[a-z0-9-]+:)*-?(?:ml|mr|pl|pr|left|right|border-l|border-r|rounded-l|rounded-r|rounded-tl|rounded-tr|rounded-bl|rounded-br|inset-l|inset-r|scroll-ml|scroll-mr|scroll-pl|scroll-pr)-[a-z0-9[\]./%-]+|(?:^|[\s:'"`])(?:[a-z0-9-]+:)*(?:text-left|text-right|float-left|float-right|clear-left|clear-right|border-l|border-r|rounded-l|rounded-r|rounded-tl|rounded-tr|rounded-bl|rounded-br)(?=$|[\s'"`])/g;

const UNAMBIGUOUS_PHYSICAL_STYLE_PROPS = new Set([
  "marginLeft",
  "marginRight",
  "paddingLeft",
  "paddingRight",
  "borderLeft",
  "borderRight",
  "borderLeftWidth",
  "borderRightWidth",
  "borderLeftStyle",
  "borderRightStyle",
  "borderLeftColor",
  "borderRightColor",
  "borderTopLeftRadius",
  "borderTopRightRadius",
  "borderBottomLeftRadius",
  "borderBottomRightRadius",
  "scrollMarginLeft",
  "scrollMarginRight",
  "scrollPaddingLeft",
  "scrollPaddingRight",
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
]);

const AMBIGUOUS_PHYSICAL_STYLE_PROPS = new Set(["left", "right"]);

const ALL_PHYSICAL_STYLE_PROPS = new Set([
  ...UNAMBIGUOUS_PHYSICAL_STYLE_PROPS,
  ...AMBIGUOUS_PHYSICAL_STYLE_PROPS,
]);

const PHYSICAL_CSS_PROPS = new Set([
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

const UNAMBIGUOUS_PHYSICAL_VALUE_PROPS = new Set(["textAlign", "text-align"]);
const AMBIGUOUS_PHYSICAL_VALUE_PROPS = new Set(["float", "clear"]);
const ALL_PHYSICAL_VALUE_PROPS = new Set([
  ...UNAMBIGUOUS_PHYSICAL_VALUE_PROPS,
  ...AMBIGUOUS_PHYSICAL_VALUE_PROPS,
]);
const PHYSICAL_DIRECTION_VALUES = new Set(["left", "right"]);

const CSS_SIBLING_HINT_PROPS = new Set([
  "position",
  "display",
  "zIndex",
  "inset",
  "insetBlock",
  "insetBlockStart",
  "insetBlockEnd",
  "insetInline",
  "insetInlineStart",
  "insetInlineEnd",
  "margin",
  "marginTop",
  "marginBottom",
  "marginBlock",
  "marginInline",
  "padding",
  "paddingTop",
  "paddingBottom",
  "paddingBlock",
  "paddingInline",
  "color",
  "background",
  "backgroundColor",
  "border",
  "borderRadius",
  "fontSize",
  "fontWeight",
  "textAlign",
  "transform",
  "opacity",
  "pointerEvents",
  "flexDirection",
  "alignItems",
  "justifyContent",
  "gap",
  "overflow",
]);

function getStaticKeyName(node, computed) {
  if (!node) return null;
  if (!computed && node.type === "Identifier") return node.name;
  if (node.type === "Literal" && typeof node.value === "string") return node.value;
  if (
    node.type === "TemplateLiteral" &&
    node.expressions.length === 0 &&
    node.quasis.length === 1
  ) {
    return node.quasis[0].value.cooked ?? node.quasis[0].value.raw;
  }
  return null;
}

function collectStaticStrings(expr, out) {
  if (!expr) return;
  switch (expr.type) {
    case "Literal":
      if (typeof expr.value === "string") out.push({ node: expr, value: expr.value });
      break;
    case "TemplateLiteral":
      if (expr.expressions.length === 0 && expr.quasis.length === 1) {
        out.push({ node: expr, value: expr.quasis[0].value.cooked ?? expr.quasis[0].value.raw });
      } else {
        for (const q of expr.quasis) {
          out.push({ node: q, value: q.value.raw });
        }
        for (const sub of expr.expressions) {
          collectStaticStrings(sub, out);
        }
      }
      break;
    case "ConditionalExpression":
      collectStaticStrings(expr.consequent, out);
      collectStaticStrings(expr.alternate, out);
      break;
    case "LogicalExpression":
      collectStaticStrings(expr.left, out);
      collectStaticStrings(expr.right, out);
      break;
    case "BinaryExpression":
      if (expr.operator === "+") {
        collectStaticStrings(expr.left, out);
        collectStaticStrings(expr.right, out);
      }
      break;
    case "TSAsExpression":
    case "TSSatisfiesExpression":
    case "TSNonNullExpression":
    case "TSTypeAssertion":
      collectStaticStrings(expr.expression, out);
      break;
    default:
      break;
  }
}

function typeAnnotationMentionsStyle(typeNode) {
  if (!typeNode) return false;
  switch (typeNode.type) {
    case "TSTypeAnnotation":
      return typeAnnotationMentionsStyle(typeNode.typeAnnotation);
    case "TSTypeReference": {
      const name = typeNode.typeName;
      if (name?.type === "Identifier") {
        return /CSSProperties|CSSStyleDeclaration|StyleProp/i.test(name.name);
      }
      if (name?.type === "TSQualifiedName" && name.right?.type === "Identifier") {
        return /CSSProperties|CSSStyleDeclaration|StyleProp/i.test(name.right.name);
      }
      if (typeNode.typeArguments?.params) {
        return typeNode.typeArguments.params.some(typeAnnotationMentionsStyle);
      }
      return false;
    }
    case "TSUnionType":
    case "TSIntersectionType":
      return typeNode.types.some(typeAnnotationMentionsStyle);
    case "TSArrayType":
      return typeAnnotationMentionsStyle(typeNode.elementType);
    default:
      return false;
  }
}

function isStyleObjectContext(objNode) {
  if (!objNode || objNode.type !== "ObjectExpression") return false;

  for (const prop of objNode.properties) {
    if (prop.type === "Property") {
      const key = getStaticKeyName(prop.key, prop.computed);
      if (
        key !== null &&
        (CSS_SIBLING_HINT_PROPS.has(key) || UNAMBIGUOUS_PHYSICAL_STYLE_PROPS.has(key))
      ) {
        return true;
      }
    }
  }

  let cur = objNode.parent;
  while (cur) {
    if (cur.type === "JSXAttribute" && cur.name?.name === "style") {
      return true;
    }
    if (
      (cur.type === "TSAsExpression" ||
        cur.type === "TSSatisfiesExpression" ||
        cur.type === "TSTypeAssertion") &&
      typeAnnotationMentionsStyle(cur.typeAnnotation)
    ) {
      return true;
    }
    if (cur.type === "VariableDeclarator") {
      if (cur.id?.type === "Identifier") {
        if (/style/i.test(cur.id.name)) return true;
        if (typeAnnotationMentionsStyle(cur.id.typeAnnotation)) return true;
      }
      return false;
    }
    if (cur.type === "Property") {
      const parentKey = getStaticKeyName(cur.key, cur.computed);
      if (parentKey !== null && /style/i.test(parentKey)) return true;
    }
    if (
      cur.type === "FunctionDeclaration" ||
      cur.type === "FunctionExpression" ||
      cur.type === "ArrowFunctionExpression" ||
      cur.type === "Program"
    ) {
      return false;
    }
    cur = cur.parent;
  }
  return false;
}

function isDomStyleTarget(node) {
  if (!node) return false;
  if (node.type === "Identifier") return node.name === "style";
  if (node.type === "MemberExpression") {
    const prop = getStaticKeyName(node.property, node.computed);
    return prop === "style";
  }
  return false;
}

function isDomClassListTarget(node) {
  if (!node) return false;
  if (node.type === "MemberExpression") {
    const prop = getStaticKeyName(node.property, node.computed);
    return prop === "classList";
  }
  return false;
}

const vortexRtlPlugin = {
  rules: {
    "no-physical-directions": {
      meta: {
        type: "problem",
        docs: {
          description:
            "Enforce CSS Logical Properties instead of physical left/right utilities, inline/extracted styles, and DOM style mutations for first-class Arabic RTL support.",
        },
        schema: [],
        messages: {
          physicalClass:
            "Avoid physical horizontal class '{{token}}'. Use CSS Logical Properties (ms-*, me-*, ps-*, pe-*, start-*, end-*, text-start, text-end, border-s, rounded-s-*) instead.",
          physicalStyle:
            "Avoid physical CSS property '{{prop}}'. Use logical inlineStart/inlineEnd equivalents instead.",
          physicalValue:
            "Avoid physical direction value '{{value}}' for '{{prop}}'. Use logical 'start'/'end' or 'inline-start'/'inline-end' instead.",
        },
      },
      create(context) {
        function inspectClassString(node, value) {
          if (typeof value !== "string") return;
          PHYSICAL_CLASS_RE.lastIndex = 0;
          let match;
          while ((match = PHYSICAL_CLASS_RE.exec(value)) !== null) {
            const token = match[0].trim().replace(/^['"`]+|['"`]+$/g, "");
            context.report({
              node,
              messageId: "physicalClass",
              data: { token },
            });
          }
        }

        function inspectClassExpr(expr) {
          if (!expr) return;
          switch (expr.type) {
            case "Literal":
              if (typeof expr.value === "string") {
                inspectClassString(expr, expr.value);
              }
              break;
            case "TemplateLiteral":
              for (const q of expr.quasis) {
                inspectClassString(q, q.value.raw);
              }
              for (const sub of expr.expressions) {
                inspectClassExpr(sub);
              }
              break;
            case "ConditionalExpression":
              inspectClassExpr(expr.consequent);
              inspectClassExpr(expr.alternate);
              break;
            case "LogicalExpression":
              inspectClassExpr(expr.left);
              inspectClassExpr(expr.right);
              break;
            case "BinaryExpression":
              inspectClassExpr(expr.left);
              inspectClassExpr(expr.right);
              break;
            case "ArrayExpression":
              for (const elem of expr.elements) {
                if (elem) inspectClassExpr(elem);
              }
              break;
            case "SpreadElement":
              inspectClassExpr(expr.argument);
              break;
            case "ObjectExpression":
              for (const prop of expr.properties) {
                if (prop.type === "Property") {
                  const key = getStaticKeyName(prop.key, prop.computed);
                  if (key !== null) inspectClassString(prop.key, key);
                } else if (prop.type === "SpreadElement") {
                  inspectClassExpr(prop.argument);
                }
              }
              break;
            case "CallExpression":
              if (expr.callee?.type === "MemberExpression") {
                inspectClassExpr(expr.callee.object);
              }
              for (const arg of expr.arguments) {
                inspectClassExpr(arg);
              }
              break;
            case "TSAsExpression":
            case "TSSatisfiesExpression":
            case "TSNonNullExpression":
            case "TSTypeAssertion":
              inspectClassExpr(expr.expression);
              break;
            default:
              break;
          }
        }

        function inspectCssDeclarationString(node, cssStr) {
          if (typeof cssStr !== "string") return;
          for (const decl of cssStr.split(";")) {
            const colonIdx = decl.indexOf(":");
            if (colonIdx === -1) continue;
            const prop = decl.slice(0, colonIdx).trim().toLowerCase();
            const val = decl
              .slice(colonIdx + 1)
              .replace(/!important\s*$/i, "")
              .trim()
              .toLowerCase();
            if (PHYSICAL_CSS_PROPS.has(prop)) {
              context.report({ node, messageId: "physicalStyle", data: { prop } });
            } else if (
              (prop === "text-align" || prop === "float" || prop === "clear") &&
              PHYSICAL_DIRECTION_VALUES.has(val)
            ) {
              context.report({ node, messageId: "physicalValue", data: { prop, value: val } });
            }
          }
        }

        function inspectPhysicalValue(propName, valueExpr) {
          const candidates = [];
          collectStaticStrings(valueExpr, candidates);
          for (const { node, value } of candidates) {
            const normalized = value
              .replace(/!important\s*$/i, "")
              .trim()
              .toLowerCase();
            if (PHYSICAL_DIRECTION_VALUES.has(normalized)) {
              context.report({
                node,
                messageId: "physicalValue",
                data: { prop: propName, value: normalized },
              });
            }
          }
        }

        return {
          JSXAttribute(node) {
            if (node.name?.name !== "className" && node.name?.name !== "class") return;
            if (node.value?.type === "Literal") {
              inspectClassExpr(node.value);
            } else if (node.value?.type === "JSXExpressionContainer") {
              inspectClassExpr(node.value.expression);
            }
          },

          Property(node) {
            if (node.parent?.type !== "ObjectExpression") return;
            const key = getStaticKeyName(node.key, node.computed);
            if (key === null) return;

            if (UNAMBIGUOUS_PHYSICAL_STYLE_PROPS.has(key)) {
              context.report({
                node: node.key,
                messageId: "physicalStyle",
                data: { prop: key },
              });
              return;
            }

            if (UNAMBIGUOUS_PHYSICAL_VALUE_PROPS.has(key)) {
              inspectPhysicalValue(key, node.value);
              return;
            }

            if (AMBIGUOUS_PHYSICAL_STYLE_PROPS.has(key) && isStyleObjectContext(node.parent)) {
              context.report({
                node: node.key,
                messageId: "physicalStyle",
                data: { prop: key },
              });
              return;
            }

            if (AMBIGUOUS_PHYSICAL_VALUE_PROPS.has(key) && isStyleObjectContext(node.parent)) {
              inspectPhysicalValue(key, node.value);
            }
          },

          AssignmentExpression(node) {
            if (node.left?.type !== "MemberExpression") return;
            const propName = getStaticKeyName(node.left.property, node.left.computed);
            if (propName === null) return;

            if (propName === "className") {
              inspectClassExpr(node.right);
              return;
            }

            if (isDomStyleTarget(node.left.object)) {
              if (ALL_PHYSICAL_STYLE_PROPS.has(propName)) {
                context.report({
                  node: node.left.property,
                  messageId: "physicalStyle",
                  data: { prop: propName },
                });
              } else if (ALL_PHYSICAL_VALUE_PROPS.has(propName)) {
                inspectPhysicalValue(propName, node.right);
              }
            }
          },

          CallExpression(node) {
            if (node.callee?.type !== "MemberExpression") return;
            const method = getStaticKeyName(node.callee.property, node.callee.computed);
            if (method === null) return;

            if (method === "setProperty" && isDomStyleTarget(node.callee.object)) {
              const propArg = node.arguments[0];
              const propCandidates = [];
              collectStaticStrings(propArg, propCandidates);
              for (const { node: propNode, value } of propCandidates) {
                const cssProp = value.trim().toLowerCase();
                if (PHYSICAL_CSS_PROPS.has(cssProp)) {
                  context.report({
                    node: propNode,
                    messageId: "physicalStyle",
                    data: { prop: cssProp },
                  });
                } else if (
                  (cssProp === "text-align" || cssProp === "float" || cssProp === "clear") &&
                  node.arguments[1]
                ) {
                  inspectPhysicalValue(cssProp, node.arguments[1]);
                }
              }
              return;
            }

            if (isDomClassListTarget(node.callee.object)) {
              if (method === "add" || method === "replace") {
                for (const arg of node.arguments) {
                  inspectClassExpr(arg);
                }
              } else if (method === "toggle" && node.arguments[0]) {
                inspectClassExpr(node.arguments[0]);
              }
              return;
            }

            if (method === "setAttribute" && node.arguments.length >= 2) {
              const attrName = getStaticKeyName(node.arguments[0], false);
              if (attrName === "class") {
                inspectClassExpr(node.arguments[1]);
              } else if (attrName === "style") {
                const styleValues = [];
                collectStaticStrings(node.arguments[1], styleValues);
                for (const { node: valNode, value } of styleValues) {
                  inspectCssDeclarationString(valNode, value);
                }
              }
            }
          },
        };
      },
    },
  },
};

export default defineConfig([
  {
    ignores: [
      "**/node_modules/**",
      "**/dist/**",
      "**/build/**",
      "**/.output/**",
      "**/.wxt/**",
      "**/target/**",
      "**/storybook-static/**",
      "**/coverage/**",
      "**/src/bindings/generated.ts",
    ],
  },
  js.configs.recommended,
  ...tseslint.configs.strict,
  {
    files: ["**/*.{ts,tsx,mts,cts,mjs,js}"],
    plugins: {
      "vortex-rtl": vortexRtlPlugin,
    },
    rules: {
      "@typescript-eslint/no-explicit-any": "error",
      "@typescript-eslint/ban-ts-comment": [
        "error",
        {
          "ts-ignore": true,
          "ts-nocheck": true,
          "ts-expect-error": "allow-with-description",
          minimumDescriptionLength: 10,
        },
      ],
      "no-console": ["warn", { allow: ["warn", "error"] }],
      "vortex-rtl/no-physical-directions": "error",
      "no-restricted-imports": [
        "error",
        {
          paths: [TAURI_INVOKE_BAN_PATH],
        },
      ],
    },
  },
  {
    files: ["scripts/**/*.{mjs,js}"],
    rules: {
      "no-console": "off",
    },
  },
  {
    files: ["apps/desktop/ui/src/shared/**/*.{ts,tsx}"],
    rules: {
      "no-restricted-imports": [
        "error",
        {
          paths: [TAURI_INVOKE_BAN_PATH],
          patterns: [
            {
              group: [
                "**/features/**",
                "../features/**",
                "../../features/**",
                "**/app/**",
                "../app/**",
                "**/App",
                "**/App.*",
                "../App",
                "../App.*",
                "../../App",
                "../../App.*",
              ],
              message:
                "Feature-Sliced Design invariant (Engineering-Standards.md §1.2): shared/ must never import from features/ or root App shell.",
            },
          ],
        },
      ],
    },
  },
  ...FEATURE_SLICES.map((slice) => {
    const otherSlices = FEATURE_SLICES.filter((s) => s !== slice);
    return {
      files: [`apps/desktop/ui/src/features/${slice}/**/*.{ts,tsx}`],
      rules: {
        "no-restricted-imports": [
          "error",
          {
            paths: [TAURI_INVOKE_BAN_PATH],
            patterns: [
              {
                group: otherSlices.flatMap((other) => [
                  `../${other}/*`,
                  `../${other}/**`,
                  `**/features/${other}/*`,
                  `**/features/${other}/**`,
                  `!../${other}/index`,
                  `!../${other}/index.*`,
                  `!**/features/${other}/index`,
                  `!**/features/${other}/index.*`,
                ]),
                message:
                  "Feature-Sliced Design invariant (Engineering-Standards.md §1.2): cross-feature imports must use the target feature's public index.ts barrel only.",
              },
              {
                group: ["**/App", "**/App.*", "../App", "../App.*", "../../App", "../../App.*"],
                message:
                  "Feature-Sliced Design invariant (Engineering-Standards.md §1.2): features/ must never import upward from root App shell.",
              },
            ],
          },
        ],
      },
    };
  }),
  {
    files: ["apps/desktop/ui/src/bindings/**/*.{ts,tsx}"],
    rules: {
      "no-restricted-imports": "off",
    },
  },
]);
