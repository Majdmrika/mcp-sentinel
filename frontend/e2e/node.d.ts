/** Le peu de Node dont les essais se servent. Évite d'ajouter une bibliothèque de types. */
declare const process: { env: Record<string, string | undefined> };

declare module "node:fs" {
  export function readFileSync(path: string, encoding: "utf8"): string;
}

declare module "node:zlib" {
  export function gzipSync(content: Uint8Array): Uint8Array;
}
