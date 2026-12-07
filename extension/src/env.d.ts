interface ImportMetaEnv {
  readonly BROWSER?: string;
  readonly MANIFEST_VERSION?: number;
  readonly MODE?: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}
