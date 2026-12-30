import { createHash } from "node:crypto";
import type {
  ManifestArrayShape,
  ManifestEnvelopeShape,
  ManifestFingerprint,
} from "./types.js";

const MAX_MANIFEST_BYTES = 2 * 1024 * 1024; // 2 MiB safety cap
const MAX_DEPTH = 3;
const MAX_NESTED_PATHS = 128;
const MAX_ARRAY_SHAPES = 32;
const MAX_ARRAY_SAMPLE_ITEMS = 20;
const MAX_KEYS_PER_OBJECT = 64;

function isJsonContentType(contentType: string | undefined): boolean {
  if (!contentType) return false;
  const mime = contentType.split(";")[0]?.trim().toLowerCase() ?? "";
  return mime === "application/json" || mime === "text/json" || mime.endsWith("+json");
}

function looksLikeJsonBytes(bytes: Uint8Array): boolean {
  const limit = Math.min(bytes.length, 64);
  for (let i = 0; i < limit; i++) {
    const b = bytes[i];
    // Skip UTF-8 BOM if present at start
    if (i === 0 && bytes.length >= 3 && b === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) {
      i += 2;
      continue;
    }
    // Skip whitespace
    if (b === 0x20 || b === 0x09 || b === 0x0a || b === 0x0d) {
      continue;
    }
    return b === 0x7b || b === 0x5b; // '{' or '['
  }
  return false;
}

function valueTypeOf(value: unknown): string {
  if (value === null) return "null";
  if (Array.isArray(value)) return "array";
  return typeof value;
}

function getEnvelopeShape(value: unknown): ManifestEnvelopeShape {
  if (value === null) return "null";
  if (Array.isArray(value)) return "array";
  if (typeof value === "object") return "object";
  return "primitive";
}

/**
 * Pure, zero-dependency JSON/manifest structural fingerprinter.
 *
 * Captures structural shape metadata ONLY (envelope shape, top-level keys,
 * shallow nested key paths, array lengths/item key sets, and a canonical
 * structural hash). Never retains raw response values or sensitive tokens.
 */
export function fingerprintJsonValue(value: unknown): ManifestFingerprint {
  const envelopeShape = getEnvelopeShape(value);
  const topLevelKeys: string[] =
    envelopeShape === "object"
      ? Object.keys(value as Record<string, unknown>)
          .sort()
          .slice(0, MAX_KEYS_PER_OBJECT)
      : [];

  const pathTypeMap = new Map<string, Set<string>>();
  const arrayMap = new Map<
    string,
    { length: number; itemTypes: Set<string>; itemKeys: Set<string> }
  >();

  const recordPathType = (pathKey: string, typeName: string): void => {
    if (!pathTypeMap.has(pathKey) && pathTypeMap.size >= MAX_NESTED_PATHS) {
      return;
    }
    let set = pathTypeMap.get(pathKey);
    if (!set) {
      set = new Set<string>();
      pathTypeMap.set(pathKey, set);
    }
    set.add(typeName);
  };

  const visit = (node: unknown, prefix: string, depth: number): void => {
    if (node === null || typeof node !== "object") {
      return;
    }

    if (Array.isArray(node)) {
      const arrayPath = prefix || "$";
      if (arrayMap.has(arrayPath) || arrayMap.size < MAX_ARRAY_SHAPES) {
        let entry = arrayMap.get(arrayPath);
        if (!entry) {
          entry = {
            length: node.length,
            itemTypes: new Set<string>(),
            itemKeys: new Set<string>(),
          };
          arrayMap.set(arrayPath, entry);
        }
        const sampleCount = Math.min(node.length, MAX_ARRAY_SAMPLE_ITEMS);
        for (let i = 0; i < sampleCount; i++) {
          const item = node[i];
          const itemType = valueTypeOf(item);
          entry.itemTypes.add(itemType);
          if (item !== null && typeof item === "object" && !Array.isArray(item)) {
            const keys = Object.keys(item as Record<string, unknown>)
              .sort()
              .slice(0, MAX_KEYS_PER_OBJECT);
            for (const k of keys) {
              entry.itemKeys.add(k);
              if (depth < MAX_DEPTH) {
                const childPath = prefix ? `${prefix}[].${k}` : `$[].${k}`;
                const childVal = (item as Record<string, unknown>)[k];
                recordPathType(childPath, valueTypeOf(childVal));
                if (
                  depth + 1 < MAX_DEPTH &&
                  childVal !== null &&
                  typeof childVal === "object"
                ) {
                  visit(childVal, childPath, depth + 1);
                }
              }
            }
          }
        }
      }
      return;
    }

    const record = node as Record<string, unknown>;
    const keys = Object.keys(record).sort().slice(0, MAX_KEYS_PER_OBJECT);
    for (const k of keys) {
      const nextPath = prefix ? `${prefix}.${k}` : k;
      const child = record[k];
      recordPathType(nextPath, valueTypeOf(child));
      if (depth < MAX_DEPTH && child !== null && typeof child === "object") {
        visit(child, nextPath, depth + 1);
      }
    }
  };

  visit(value, "", 0);

  const nestedKeyPaths = [...pathTypeMap.keys()].sort();
  const arrays: ManifestArrayShape[] = [...arrayMap.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([arrayPath, info]) => ({
      path: arrayPath,
      length: info.length,
      itemTypes: [...info.itemTypes].sort(),
      itemKeys: [...info.itemKeys].sort().slice(0, MAX_KEYS_PER_OBJECT),
    }));

  // Structural hash intentionally hashes schema shape (keys, types, array item shapes)
  // rather than raw values or fluctuating pagination counts.
  const canonicalShape = {
    envelopeShape,
    topLevelKeys,
    pathTypes: nestedKeyPaths.map((p) => [
      p,
      [...(pathTypeMap.get(p) ?? [])].sort(),
    ]),
    arrays: arrays.map((a) => ({
      path: a.path,
      itemTypes: a.itemTypes,
      itemKeys: a.itemKeys,
    })),
  };

  const structuralHash = createHash("sha256")
    .update(JSON.stringify(canonicalShape))
    .digest("hex");

  return {
    envelopeShape,
    topLevelKeys,
    nestedKeyPaths,
    arrays,
    structuralHash,
  };
}

/**
 * Attempts to fingerprint a raw HTTP response buffer as a JSON manifest.
 * Returns `undefined` if the response is not JSON or cannot be parsed safely.
 */
export function inspectManifestBuffer(params: {
  bytes: Uint8Array;
  contentType?: string;
}): ManifestFingerprint | undefined {
  const { bytes, contentType } = params;
  if (bytes.byteLength === 0 || bytes.byteLength > MAX_MANIFEST_BYTES) {
    return undefined;
  }

  const declaredJson = isJsonContentType(contentType);
  if (!declaredJson && !looksLikeJsonBytes(bytes)) {
    return undefined;
  }

  try {
    const text = new TextDecoder("utf-8", { fatal: false }).decode(bytes);
    const parsed: unknown = JSON.parse(text);
    return fingerprintJsonValue(parsed);
  } catch {
    return undefined;
  }
}
