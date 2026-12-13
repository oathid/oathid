import { createRequire } from 'node:module';
import type { Page } from '@playwright/test';

// Runs axe-core in the page. The test injects the unmodified upstream file
// axe.min.js from the npm package as a separate script. The repository does
// not copy or change axe-core. This is the condition of the CNCF license
// exception for axe-core (MPL-2.0), see .github/license-policy.json.

const axePath = createRequire(import.meta.url).resolve('axe-core/axe.min.js');

/** The axe-core tags of WCAG 2.2 level AA, with the levels A and AA of 2.0 and 2.1. */
export const WCAG_22_AA = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'];

export interface Violation {
  rule: string;
  impact: string | null;
  help: string;
  targets: string[];
}

interface AxeResult {
  violations: {
    id: string;
    impact: string | null;
    help: string;
    nodes: { target: unknown[] }[];
  }[];
}

/** Gives the violations of the WCAG 2.2 AA rules on the current page. */
export async function axeViolations(page: Page, tags: string[] = WCAG_22_AA): Promise<Violation[]> {
  await page.addScriptTag({ path: axePath });
  const result = await page.evaluate(async (values) => {
    const axe = (window as unknown as { axe: { run: (ctx: Document, opts: unknown) => Promise<unknown> } }).axe;
    return axe.run(document, { runOnly: { type: 'tag', values }, resultTypes: ['violations'] });
  }, tags);
  return (result as AxeResult).violations.map((v) => ({
    rule: v.id,
    impact: v.impact,
    help: v.help,
    targets: v.nodes.map((n) => n.target.map(String).join(' ')),
  }));
}
