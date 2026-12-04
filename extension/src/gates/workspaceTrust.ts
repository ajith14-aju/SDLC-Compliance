/** Keep restricted workspaces free of commands, scanning, and network activity. @req REQ-017 */
export function initializeIfTrusted(isTrusted: boolean, initialize: () => void): boolean {
  if (!isTrusted) {
    return false;
  }
  initialize();
  return true;
}