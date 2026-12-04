/** Localized UI strings for TreeViews and Webviews. @req REQ-017 */

export const UI_STRINGS = {
  containerTitle: "SDLC Governance",
  restrictedMode: "Restricted Mode — Trust workspace to enable governance views",
  views: {
    gates: "Gate Status",
    findings: "Findings",
    traceability: "Traceability",
    exceptions: "Exceptions",
    councils: "Councils Activity"
  },
  stages: {
    requirements: "Requirements",
    design: "Design",
    code: "Code",
    testSecurity: "Test & Security",
    cicd: "CI/CD",
    release: "Release"
  },
  exceptionBuckets: {
    active: "Active",
    expiringSoon: "Expiring Soon",
    expired: "Expired"
  },
  webviews: {
    goNoGoTitle: "SDLC Go / No-Go Report",
    traceabilityTitle: "SDLC Traceability Matrix",
    evidenceBundleTitle: "SDLC Evidence Bundle Viewer",
    catalogBrowserTitle: "SDLC Control Catalog (Read-Only)"
  }
} as const;
