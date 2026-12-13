import { env } from './env.ts';

// A small client of the Admin API, with the API key of the dev stack.
// The contract is api/openapi/admin.yaml.

export interface AuditEvent {
  id: string;
  time: string;
  action: string;
  actor: { type: string; id: string | null };
  target: { type: string; id: string | null };
  cause_codes: string[];
  details?: Record<string, unknown>;
  ip_address?: string | null;
  trace_id?: string | null;
}

async function admin<T>(path: string, init: RequestInit = {}): Promise<{ status: number; headers: Headers; body: T }> {
  const res = await fetch(`${env.adminUrl}/admin/v1${path}`, {
    ...init,
    headers: {
      Accept: 'application/json',
      Authorization: `Bearer ${env.adminKey}`,
      ...(init.body ? { 'Content-Type': 'application/json' } : {}),
      ...(init.headers as Record<string, string> | undefined),
    },
  });
  const text = await res.text();
  return { status: res.status, headers: res.headers, body: (text ? JSON.parse(text) : null) as T };
}

let tenantId: string | undefined;

/** Gives the ID of the dev tenant. */
export async function devTenantId(): Promise<string> {
  if (tenantId) return tenantId;
  const res = await admin<{ data: { id: string; slug?: string }[] }>('/tenants?limit=200');
  if (res.status !== 200) throw new Error(`GET /admin/v1/tenants: HTTP ${res.status}`);
  const tenant = res.body.data.find((t) => t.slug === env.tenantSlug);
  if (!tenant) throw new Error(`No tenant with the slug "${env.tenantSlug}"`);
  tenantId = tenant.id;
  return tenantId;
}

/** Lists the audit events of the dev tenant for one action, newest first. */
export async function auditEvents(action: string, limit = 200): Promise<AuditEvent[]> {
  const t = await devTenantId();
  const res = await admin<{ data: AuditEvent[] }>(
    `/tenants/${t}/audit-events?action=${encodeURIComponent(action)}&limit=${limit}`,
  );
  if (res.status !== 200) throw new Error(`GET audit-events: HTTP ${res.status}`);
  return res.body.data;
}

export { admin };
