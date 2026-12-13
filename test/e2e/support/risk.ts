import { expect } from '@playwright/test';
import { auditEvents, type AuditEvent } from './admin-api.ts';

// The expected decisions of the risk engine for each attack of the attack
// simulator. The scope of release 1 has velocity signals for each IP address
// and each identifier, the actions allow, delay and block, and cause codes.
//
// The contract (api/openapi/admin.yaml and events.yaml):
// - A block gives the problem `rate_limited` (HTTP 429) with Retry-After.
//   The problem has no cause codes.
// - Each decision other than allow writes an audit event with the action
//   `risk.decision`. The event has `cause_codes`, and `details.action`.
// - Cause codes: ip_velocity, identifier_velocity, ip_identifiers,
//   code_guessing, identity_locked, refresh_token_reuse.

/** The action of the audit events of the risk engine. */
export const RISK_AUDIT_ACTION = process.env.OATHID_RISK_AUDIT_ACTION ?? 'risk.decision';

export interface Expected {
  /** The actions that are correct for this attack. */
  actions: string[];
  /** Each of these cause codes must be in the decision. */
  causeCodes: string[];
}

export const expected: Record<'codeGuessing' | 'identifiersFromOneIp' | 'refreshTokenReuse', Expected> = {
  // Rule code_guessing: after 5 incorrect codes, the engine locks the identity.
  codeGuessing: { actions: ['block'], causeCodes: ['code_guessing'] },
  // Rule ip_identifiers: from 10 different identifiers from one IP address
  // in 600 seconds, the engine blocks the IP address.
  identifiersFromOneIp: { actions: ['block'], causeCodes: ['ip_identifiers'] },
  // A used refresh token comes back: the engine revokes the session.
  refreshTokenReuse: { actions: ['block'], causeCodes: ['refresh_token_reuse'] },
};

export interface Decision {
  action?: string;
  cause_codes: string[];
}

/** Reads the decision from an audit event of the risk engine. */
export function decisionFromEvent(event: AuditEvent): Decision {
  const details = (event.details ?? {}) as Record<string, unknown>;
  const action = typeof details.action === 'string' ? details.action : undefined;
  return { action, cause_codes: Array.isArray(event.cause_codes) ? (event.cause_codes as string[]) : [] };
}

/** Gives the IDs of the risk decision events that exist at this time. */
export async function riskEventIds(): Promise<Set<string>> {
  return new Set((await auditEvents(RISK_AUDIT_ACTION)).map((e) => e.id));
}

/**
 * Waits for a new audit event of a risk decision with the expected cause
 * codes and a correct action. Events in `before` are not new.
 */
export async function expectRiskEvent(want: Expected, before: Set<string>, timeoutMs = 15_000): Promise<Decision> {
  let found: Decision | undefined;
  let seen: Decision[] = [];
  try {
    await expect
      .poll(
        async () => {
          const fresh = (await auditEvents(RISK_AUDIT_ACTION)).filter((e) => !before.has(e.id));
          seen = fresh.map(decisionFromEvent);
          found = seen.find(
            (d) =>
              d.action !== undefined &&
              want.actions.includes(d.action) &&
              want.causeCodes.every((c) => d.cause_codes.includes(c)),
          );
          return found !== undefined;
        },
        { timeout: timeoutMs, message: `a new ${RISK_AUDIT_ACTION} audit event with ${JSON.stringify(want)}` },
      )
      .toBe(true);
  } catch (err) {
    throw new Error(`${(err as Error).message}\nNew risk decisions: ${JSON.stringify(seen)}`);
  }
  return found!;
}
