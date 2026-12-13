import { expect } from '@playwright/test';
import { auditEvents, type AuditEvent } from './admin-api.ts';
import type { Problem } from './flow-api.ts';

// The expected decisions of the risk engine for each attack of the attack
// simulator. The scope of release 1 has velocity signals for
// each IP address and each identifier, the actions allow, delay and block,
// cause codes, and oathid.risk.decision events.

export const RISK_EVENT = 'oathid.risk.decision';

export interface Expected {
  /** The actions that are correct for this attack. */
  actions: string[];
  /** Each of these cause codes must be in the decision. */
  causeCodes: string[];
}

export const expected: Record<'codeGuessing' | 'identifiersFromOneIp' | 'refreshTokenReuse', Expected> = {
  codeGuessing: { actions: ['block'], causeCodes: ['identifier_code_velocity'] },
  identifiersFromOneIp: { actions: ['block', 'delay'], causeCodes: ['ip_identifier_velocity'] },
  refreshTokenReuse: { actions: ['block'], causeCodes: ['refresh_token_reuse'] },
};

export interface Decision {
  action?: string;
  cause_codes?: string[];
}

/** Reads the decision of the risk engine from a 429 problem, if it has one. */
export function decisionFromProblem(problem: Problem): Decision {
  const risk = (problem.risk ?? problem.decision ?? problem) as Record<string, unknown>;
  return {
    action: typeof risk.action === 'string' ? risk.action : undefined,
    cause_codes: Array.isArray(risk.cause_codes) ? (risk.cause_codes as string[]) : undefined,
  };
}

/** Reads the decision from an audit event of the action oathid.risk.decision. */
export function decisionFromEvent(event: AuditEvent): Decision {
  const data = (event.data ?? event) as Record<string, unknown>;
  return {
    action: typeof data.action === 'string' ? data.action : undefined,
    cause_codes: Array.isArray(data.cause_codes) ? (data.cause_codes as string[]) : undefined,
  };
}

/**
 * Waits for an audit event of a risk decision that has the expected cause
 * codes and a correct action, and that is not in `before`.
 */
export async function expectRiskEvent(want: Expected, before: Set<string>, timeoutMs = 15_000): Promise<Decision> {
  let found: Decision | undefined;
  await expect
    .poll(
      async () => {
        const events = await auditEvents(RISK_EVENT);
        for (const e of events) {
          if (before.has(e.id)) continue;
          const d = decisionFromEvent(e);
          const codes = d.cause_codes ?? [];
          if (d.action && want.actions.includes(d.action) && want.causeCodes.every((c) => codes.includes(c))) {
            found = d;
            return true;
          }
        }
        return false;
      },
      { timeout: timeoutMs, message: `an ${RISK_EVENT} audit event with ${JSON.stringify(want)}` },
    )
    .toBe(true);
  return found!;
}

/** Gives the IDs of the risk decision events that exist at this time. */
export async function riskEventIds(): Promise<Set<string>> {
  return new Set((await auditEvents(RISK_EVENT)).map((e) => e.id));
}

/** Makes sure that a decision has a correct action and the expected cause codes. */
export function expectDecision(d: Decision, want: Expected): void {
  expect(want.actions, `action of ${JSON.stringify(d)}`).toContain(d.action);
  expect(d.cause_codes ?? []).toEqual(expect.arrayContaining(want.causeCodes));
}
