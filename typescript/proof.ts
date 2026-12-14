import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

export const utf8 = new TextEncoder();
export const encode = (fields: unknown[]) => utf8.encode(JSON.stringify(fields));
export const fingerprint = (value: unknown): value is string =>
  typeof value === "string" && /^[a-f0-9]{64}$/.test(value);
export const hex = (bytes: Uint8Array) => Array.from(bytes, b => b.toString(16).padStart(2, "0")).join("");
export const b64 = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes));

export function check(value: unknown): asserts value {
  if (!value) throw Error("cannot confirm posting permission");
}

export function record(value: unknown): asserts value is Record<string, unknown> {
  check(value && typeof value === "object" && !Array.isArray(value));
}

export function decode(value: unknown, size: number) {
  check(typeof value === "string" && value.length === 4 * Math.ceil(size / 3));
  const bytes = Uint8Array.from(atob(value), c => c.charCodeAt(0));
  check(bytes.length === size && b64(bytes) === value);
  return bytes;
}

export function signed(key: unknown, signature: unknown, data: Uint8Array) {
  check(ml_dsa65.verify(decode(signature, 3309), data, decode(key, 1952)));
}

export async function digest(data: Uint8Array<ArrayBuffer>) {
  return hex(new Uint8Array(await crypto.subtle.digest("SHA-256", data)));
}

export const signingID = (key: unknown) => digest(decode(key, 1952));
