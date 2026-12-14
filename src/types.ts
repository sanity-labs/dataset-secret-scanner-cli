export type Severity = 'critical' | 'high' | 'medium' | 'low'
export type VerificationStatus = 'verified' | 'invalid' | 'error' | 'skipped'

export interface DetectionRule {
  id: string
  name: string
  pattern: RegExp
  severity: Severity
  /** Drop matches whose first capture group is a placeholder such as `<YOUR_API_KEY>`. */
  skipPlaceholders?: boolean
}

export interface Finding {
  ruleId: string
  ruleName: string
  severity: Severity
  documentId: string
  documentType: string
  fieldPath: string
  matchedValue: string
  maskedValue: string
  verified: VerificationStatus
  verificationDetails?: string
}
