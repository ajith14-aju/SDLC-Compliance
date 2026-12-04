// @req REQ-017
import { resolve } from "node:path";

export default {
  root: resolve(import.meta.dirname, "webview"),
  build: {
    outDir: resolve(import.meta.dirname, "dist/webview"),
    emptyOutDir: true,
    lib: {
      entry: resolve(import.meta.dirname, "webview/main.ts"),
      formats: ["es"],
      fileName: () => "webview.js"
    },
    rollupOptions: {
      output: {
        inlineDynamicImports: true
      }
    }
  }
};
