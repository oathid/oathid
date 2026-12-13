import { env } from './env.ts';

// A small client of the Flow API in browser mode, for the attack simulator.
// It keeps the cookies of oathid, and sends the CSRF token of the flow in the
// X-OathId-CSRF header. It sends the Origin of the account app, as a browser
// does. The contract is api/openapi/flow.yaml.

export interface FlowNode {
  type: string;
  name?: string;
  value?: string;
  input_type?: string;
  messages?: unknown[];
}

export interface Flow {
  id: string;
  type: string;
  state: 'active' | 'completed' | 'failed' | 'expired';
  csrf_token?: string;
  step?: { name: string; nodes: FlowNode[]; messages?: unknown[] };
  result?: Record<string, unknown> | null;
}

export interface ApiResponse<T = unknown> {
  status: number;
  headers: Headers;
  body: T;
}

export class FlowClient {
  private cookies = new Map<string, string>();
  private readonly base: string;
  private readonly origin: string;

  constructor(base = env.issuer, origin = env.issuer) {
    this.base = base;
    this.origin = origin;
  }

  private keepCookies(res: Response): void {
    for (const raw of res.headers.getSetCookie()) {
      const [pair, ...attrs] = raw.split(';');
      const i = pair.indexOf('=');
      const name = pair.slice(0, i).trim();
      const value = pair.slice(i + 1).trim();
      const expired = attrs.some((a) => /^\s*max-age=0\s*$/i.test(a));
      if (expired || value === '') this.cookies.delete(name);
      else this.cookies.set(name, value);
    }
  }

  async request<T = unknown>(method: string, path: string, body?: unknown, headers: Record<string, string> = {}): Promise<ApiResponse<T>> {
    const h: Record<string, string> = { Accept: 'application/json', Origin: this.origin, ...headers };
    if (body !== undefined) h['Content-Type'] = 'application/json';
    if (this.cookies.size > 0) {
      h.Cookie = [...this.cookies].map(([k, v]) => `${k}=${v}`).join('; ');
    }
    const res = await fetch(`${this.base}${path}`, {
      method,
      headers: h,
      body: body === undefined ? undefined : JSON.stringify(body),
      redirect: 'manual',
    });
    this.keepCookies(res);
    const text = await res.text();
    let parsed: unknown = text;
    try {
      parsed = text ? JSON.parse(text) : null;
    } catch {
      // Keep the text.
    }
    return { status: res.status, headers: res.headers, body: parsed as T };
  }

  async start(type = 'sign_in', extra: Record<string, unknown> = {}): Promise<ApiResponse<Flow>> {
    return this.request<Flow>('POST', '/v1/flows', { type, mode: 'browser', client_id: env.clientId, ...extra });
  }

  async read(flow: Flow): Promise<ApiResponse<Flow>> {
    return this.request<Flow>('GET', `/v1/flows/${flow.id}`);
  }

  async submit(flow: Flow, values: Record<string, unknown>, step = flow.step?.name ?? ''): Promise<ApiResponse<Flow & Problem>> {
    return this.request<Flow & Problem>('POST', `/v1/flows/${flow.id}/submit`, { step, values }, {
      'X-OathId-CSRF': flow.csrf_token ?? '',
    });
  }
}

/** A Problem Details body (RFC 9457) with the OathId extension members. */
export interface Problem {
  type?: string;
  title?: string;
  status?: number;
  code?: string;
  trace_id?: string;
  [member: string]: unknown;
}
