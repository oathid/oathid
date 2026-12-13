import { env } from './env.ts';

// Reads the email codes that oathid sends to Mailpit.
// Mailpit API: https://mailpit.axllent.org/docs/api-v1/

const CODE_PATTERN = new RegExp(process.env.OATHID_CODE_PATTERN ?? '\\b(\\d{6})\\b');

interface MessageSummary {
  ID: string;
  Subject: string;
  Created: string;
}

async function search(email: string): Promise<MessageSummary[]> {
  const query = encodeURIComponent(`to:"${email}"`);
  const res = await fetch(`${env.mailpitUrl}/api/v1/search?query=${query}&limit=50`);
  if (!res.ok) throw new Error(`Mailpit search failed: HTTP ${res.status}`);
  const body = (await res.json()) as { messages?: MessageSummary[] };
  return body.messages ?? [];
}

async function messageText(id: string): Promise<string> {
  const res = await fetch(`${env.mailpitUrl}/api/v1/message/${id}`);
  if (!res.ok) throw new Error(`Mailpit message ${id}: HTTP ${res.status}`);
  const body = (await res.json()) as { Subject?: string; Text?: string; HTML?: string };
  const html = (body.HTML ?? '').replace(/<[^>]+>/g, ' ');
  return [body.Subject ?? '', body.Text ?? '', html].join('\n');
}

/**
 * The mailbox of one email address. `nextCode()` gives the code of the first
 * message that arrived after `open()` or after the last `nextCode()`. Thus
 * the result does not depend on the clocks of the containers.
 */
export class Inbox {
  private seen = new Set<string>();
  readonly email: string;

  private constructor(email: string) {
    this.email = email;
  }

  static async open(email: string): Promise<Inbox> {
    const inbox = new Inbox(email);
    for (const m of await search(email)) inbox.seen.add(m.ID);
    return inbox;
  }

  async nextCode(timeoutMs = 20_000): Promise<string> {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      // Mailpit gives the newest message first. Read the oldest new message first.
      const fresh = (await search(this.email)).filter((m) => !this.seen.has(m.ID)).reverse();
      for (const m of fresh) {
        this.seen.add(m.ID);
        const match = (await messageText(m.ID)).match(CODE_PATTERN);
        if (match) return match[1];
      }
      await new Promise((r) => setTimeout(r, 250));
    }
    throw new Error(`No email code for ${this.email} in ${timeoutMs} ms`);
  }
}
