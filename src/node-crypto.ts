import { setSubtleFallback } from "./bytes.js";

/** Node 18 has no globalThis.crypto by default: register node:crypto as the source. Called by the main entry only; the helpers entry does not use it. */
export function useNodeCrypto(): void {
  setSubtleFallback(async () => {
    const spec = "node:crypto";
    const m = (await import(/* @vite-ignore */ /* webpackIgnore: true */ spec)) as { webcrypto: Crypto };
    return m.webcrypto.subtle;
  });
}
