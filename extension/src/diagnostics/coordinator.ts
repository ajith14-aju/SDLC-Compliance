/** Pure content-hash cache and stale-request sequence coordinator. @req REQ-017 */
import { createHash } from "node:crypto";

export function sha256Content(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

export class InlineDiagnosticsCoordinator<TResult> {
  private readonly cache = new Map<string, { readonly hash: string; readonly result: TResult }>();
  private readonly latestSeq = new Map<string, number>();
  private seqCounter = 0;

  beginRequest(uriKey: string, contentHash: string): {
    readonly seq: number;
    readonly cached: TResult | undefined;
  } {
    this.seqCounter += 1;
    const seq = this.seqCounter;
    this.latestSeq.set(uriKey, seq);

    const hit = this.cache.get(uriKey);
    if (hit && hit.hash === contentHash) {
      return { seq, cached: hit.result };
    }
    return { seq, cached: undefined };
  }

  commitIfCurrent(uriKey: string, seq: number, contentHash: string, result: TResult): boolean {
    if (this.latestSeq.get(uriKey) !== seq) {
      return false;
    }
    this.cache.set(uriKey, { hash: contentHash, result });
    return true;
  }

  invalidate(uriKey: string): void {
    this.cache.delete(uriKey);
  }
}
