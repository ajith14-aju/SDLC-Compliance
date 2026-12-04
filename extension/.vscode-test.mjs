// @req REQ-017
import { defineConfig } from "@vscode/test-cli";

export default defineConfig({
  files: "test/integration/**/*.test.js",
  version: "1.101.0",
  mocha: {
    ui: "tdd",
    timeout: 20000
  }
});
