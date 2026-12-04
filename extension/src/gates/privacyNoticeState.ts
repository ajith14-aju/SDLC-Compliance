/** Pure first-run notice visibility rule. @req REQ-023 */
export function shouldShowPrivacyNotice(isTrusted: boolean, acknowledged: boolean): boolean {
  return isTrusted && !acknowledged;
}
