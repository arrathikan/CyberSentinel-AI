import type { Features } from "./api";

export const maxFileSize = 256 * 1024;
const numeric = /^[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:e[+-]?\d+)?$/i;

export function parseNumber(value: string, feature: string) {
  const input = value.trim();
  if (!input || input.toLowerCase() === "null") return null;
  const parsed = Number(input);
  if (!numeric.test(input) || !Number.isFinite(parsed)) {
    throw new Error(`${feature} must be a finite number or null.`);
  }
  return parsed;
}

export function parseJson(value: string, names: string[]): Features {
  if (value.length > maxFileSize)
    throw new Error("JSON must be at most 256 KB.");
  let decoded: unknown;
  try {
    decoded = JSON.parse(value);
  } catch {
    throw new Error("Enter a valid JSON object.");
  }
  if (!decoded || typeof decoded !== "object" || Array.isArray(decoded)) {
    throw new Error("Enter a JSON object containing the model features.");
  }
  const values = decoded as Record<string, unknown>;
  const source =
    Object.keys(values).length === 1 &&
    values.features &&
    typeof values.features === "object" &&
    !Array.isArray(values.features)
      ? (values.features as Record<string, unknown>)
      : values;
  const missing = names.filter((name) => !Object.hasOwn(source, name));
  if (missing.length) throw new Error(`Missing model feature: ${missing[0]}.`);
  if (Object.keys(source).length !== names.length)
    throw new Error("Remove fields outside the required model schema.");
  return Object.fromEntries(
    names.map((name) => {
      const value = source[name];
      if (
        value !== null &&
        (typeof value !== "number" || !Number.isFinite(value))
      ) {
        throw new Error(`${name} must be a finite number or null.`);
      }
      return [name, value];
    }),
  );
}
