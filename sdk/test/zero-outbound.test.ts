import { test } from "node:test";
import assert from "node:assert/strict";
import { fixture } from "./helpers.ts";
import {
  checkAnnouncement,
  decodeMetaAddress,
  deriveStealthAddress,
  encodeMetaAddress,
  metaOf,
  providerKeysFromSeed,
} from "../src/index.ts";

type Counter = { calls: string[] };

function installSpies(): { c: Counter; restore: () => void } {
  const c: Counter = { calls: [] };
  const g = globalThis as Record<string, unknown>;
  const saved = new Map<string, PropertyDescriptor | undefined>();
  const spy = (name: string, value: unknown) => {
    saved.set(name, Object.getOwnPropertyDescriptor(g, name));
    Object.defineProperty(g, name, { value, configurable: true, writable: true });
  };
  spy("fetch", async (...a: unknown[]) => { c.calls.push("fetch:" + String(a[0])); throw new Error("outbound fetch"); });
  spy("XMLHttpRequest", class { open() { c.calls.push("xhr"); } send() { c.calls.push("xhr"); } });
  spy("WebSocket", class { constructor(u: unknown) { c.calls.push("ws:" + String(u)); } });
  spy("indexedDB", { open: () => { c.calls.push("indexedDB.open"); }, deleteDatabase: () => { c.calls.push("indexedDB.delete"); } });
  const storage = () => ({
    getItem: (k: string) => { c.calls.push("storage.get:" + k); return null; },
    setItem: (k: string) => { c.calls.push("storage.set:" + k); },
    removeItem: (k: string) => { c.calls.push("storage.remove:" + k); },
  });
  spy("localStorage", storage());
  spy("sessionStorage", storage());
  spy("navigator", {
    clipboard: { writeText: async () => { c.calls.push("clipboard.write"); }, readText: async () => { c.calls.push("clipboard.read"); return ""; } },
    sendBeacon: () => { c.calls.push("beacon"); return true; },
  });
  return {
    c,
    restore: () => {
      for (const [k, d] of saved) {
        if (d) Object.defineProperty(g, k, d);
        else delete g[k];
      }
    },
  };
}

test("agent stealth address derivation makes 0 outbound calls and 0 writes", () => {
  const f = fixture();
  const c = f.issue();
  const spies = installSpies();
  const derived: string[] = [];
  try {
    for (let i = 0; i < 8; i++) derived.push(f.agent.deriveForChallenge(c).stealthAddress);
  } finally {
    spies.restore();
  }
  assert.equal(derived.length, 8);
  assert.equal(new Set(derived).size, 8, "each derivation is a fresh address");
  assert.deepEqual(spies.c.calls, []);
});

test("derived stealth address is recoverable by the provider viewing key only", () => {
  const provider = providerKeysFromSeed(new TextEncoder().encode("p1"));
  const foreign = providerKeysFromSeed(new TextEncoder().encode("p2"));
  const meta = decodeMetaAddress(encodeMetaAddress(metaOf(provider)));
  const d = deriveStealthAddress(meta);
  const m = checkAnnouncement(provider, d.announcementPubKey, d.stealthAddress);
  assert.ok(m);
  assert.equal(m.viewTag, d.viewTag);
  assert.equal(checkAnnouncement(foreign, d.announcementPubKey, d.stealthAddress), null);
});

test("meta-address parser rejects malformed input", () => {
  assert.throws(() => decodeMetaAddress("st:eth:0x1234"));
  assert.throws(() => decodeMetaAddress("0x" + "02".repeat(66)));
});
