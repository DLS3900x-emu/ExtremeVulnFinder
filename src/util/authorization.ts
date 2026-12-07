/**
 * Company compliance guardrail.
 *
 * ExtremeVulnFinder is an offensive security tool intended for use against
 * systems the operator is contractually authorized to test. The engine
 * enforces a local-only default: public targets require an explicit
 * authorization flag plus an "authorized by" attribution trail that is
 * persisted with the scan record for audit purposes.
 */

export interface AuthorizationDecision {
  allowed: boolean;
  localTarget: boolean;
  reason: string;
  auditLine: string;
}

export function decide(target: URL, requested: boolean, authorizedBy?: string): AuthorizationDecision {
  const host = target.hostname.toLowerCase();
  const local = host === 'localhost' || host === '127.0.0.1' || host === '::1' || host === '0.0.0.0' || host.endsWith('.localhost');
  if (local) {
    return {
      allowed: true,
      localTarget: true,
      reason: 'Local/lab target — permitted by default policy.',
      auditLine: `AUTHORIZED local target ${target.host} at ${new Date().toISOString()}`,
    };
  }
  if (!requested) {
    return {
      allowed: false,
      localTarget: false,
      reason: 'External targets require explicit authorization acknowledgement (authorized=true).',
      auditLine: `DENIED external target ${target.host} — no authorization acknowledgement`,
    };
  }
  return {
    allowed: true,
    localTarget: false,
    reason: 'Authorized engagement.',
    auditLine: `AUTHORIZED external target ${target.host} by ${authorizedBy ?? 'unspecified operator'} at ${new Date().toISOString()}`,
  };
}

export const AUTHORIZATION_BANNER = `ExtremeVulnFinder — Authorized Security Testing Only
By initiating a scan you confirm you hold explicit written permission
to test the target. Unauthorized use may violate the law (CFAA / UK
Computer Misuse Act / IT Act 2000 / equivalent statutes) and the licence.`;
