import type { Features } from "./api";
import benchmark from "./examples/benchmark-flow.json";

const maxJsonBytes = 256 * 1024;
const maxFeatureValue = 3.4028234663852886e38;
const numeric = /^[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:e[+-]?\d+)?$/i;

export function benchmarkFeatures(names: string[]): Features | undefined {
  const features: Features = benchmark.features;
  if (
    names.length !== Object.keys(features).length ||
    !names.every((name) => Object.hasOwn(features, name))
  )
    return;
  return Object.fromEntries(names.map((name) => [name, features[name]]));
}

function requireNumber(value: unknown, feature: string) {
  if (typeof value !== "number" || !Number.isFinite(value)) {
    throw new Error(`${feature} must be a finite number.`);
  }
  if (Math.abs(value) > maxFeatureValue) {
    throw new Error(`${feature} exceeds the supported numeric range.`);
  }
  return value;
}

export function parseNumber(value: string, feature: string) {
  const input = value.trim();
  if (!input) throw new Error(`${feature} is required.`);
  return requireNumber(numeric.test(input) ? Number(input) : NaN, feature);
}

export function parseJson(value: string, names: string[]): Features {
  if (new TextEncoder().encode(value).length > maxJsonBytes)
    throw new Error("JSON must be at most 256 KiB.");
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
    names.map((name) => [name, requireNumber(source[name], name)]),
  );
}
