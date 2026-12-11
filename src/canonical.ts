/**
 * Deterministic JSON: object keys sorted, no whitespace. Two logically equal
 * records always serialize to the same bytes, so their hashes match.
 * Rejects values JSON can't represent faithfully (undefined, NaN, Infinity,
 * functions, BigInt) instead of silently dropping or changing them.
 */
export function canonicalize(value: unknown): string {
  if (value === null) return "null";
  switch (typeof value) {
    case "boolean":
      return value ? "true" : "false";
    case "string":
      return JSON.stringify(value);
    case "number":
      if (!Number.isFinite(value)) throw new TypeError(`non-finite number: ${value}`);
      return JSON.stringify(value);
    case "object": {
      if (value instanceof Date) return JSON.stringify(value.toISOString());
      if (Array.isArray(value)) return `[${value.map(canonicalize).join(",")}]`;
      const obj = value as Record<string, unknown>;
      const keys = Object.keys(obj).sort();
      const parts: string[] = [];
      for (const k of keys) {
        if (obj[k] === undefined) throw new TypeError(`undefined value at key "${k}"`);
        parts.push(`${JSON.stringify(k)}:${canonicalize(obj[k])}`);
      }
      return `{${parts.join(",")}}`;
    }
    default:
      throw new TypeError(`cannot canonicalize ${typeof value}`);
  }
}
