import "@testing-library/jest-dom/vitest";
import { cleanup } from "@testing-library/react";
import { afterEach } from "vitest";

// Unmount React trees after each test — ensures no render bleed between tests.
afterEach(cleanup);

// Node 26 exposes `localStorage` as undefined even inside jsdom (experimental API
// without --localstorage-file shadows jsdom's Storage implementation). Provide a
// simple in-memory Storage polyfill so tests can use localStorage normally.
if (typeof window !== "undefined" && !window.localStorage) {
  const store: Record<string, string> = {};
  const storage: Storage = {
    get length() { return Object.keys(store).length; },
    key(i: number) { return Object.keys(store)[i] ?? null; },
    getItem(k: string) { return k in store ? store[k] : null; },
    setItem(k: string, v: string) { store[k] = String(v); },
    removeItem(k: string) { delete store[k]; },
    clear() { for (const k of Object.keys(store)) delete store[k]; },
  };
  Object.defineProperty(window, "localStorage", {
    value: storage,
    writable: true,
    configurable: true,
  });
  Object.defineProperty(globalThis, "localStorage", {
    value: storage,
    writable: true,
    configurable: true,
  });
}
