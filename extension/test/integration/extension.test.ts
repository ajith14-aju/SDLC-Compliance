// @req REQ-017
import * as assert from "node:assert/strict";
import * as vscode from "vscode";

suite("Council SDLC Integration Suite", () => {
  test("activates the council-sdlc extension", async () => {
    const extension = vscode.extensions.getExtension("sdlc-publisher-placeholder.council-sdlc");
    assert.ok(extension, "Extension should be discovered by VS Code");
    await extension.activate();
    assert.equal(extension.isActive, true);
  });
});
