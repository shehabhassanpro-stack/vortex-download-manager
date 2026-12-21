export interface CssLogicalViolation {
  readonly file: string;
  readonly line: number;
  readonly property: string;
  readonly value: string;
  readonly message: string;
}

export interface CheckCssTextOptions {
  readonly lineOffset?: number;
  readonly inlineOnly?: boolean;
}

export function checkCssText(
  cssText: string,
  filePath: string,
  options?: CheckCssTextOptions,
): CssLogicalViolation[];

export function checkEmbeddedTsCss(tsSource: string, filePath: string): CssLogicalViolation[];

export function runWorkspaceCssLogicalCheck(rootDir: string): {
  readonly scannedFiles: number;
  readonly cssFiles: string[];
  readonly embeddedFiles: string[];
  readonly violations: CssLogicalViolation[];
};
