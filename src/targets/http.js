/**
 * Test your own chatbot over HTTP.
 *
 * Sends POST <url> with JSON { message, history } (field names are
 * configurable) and reads the reply from a JSON path, or uses the raw text
 * body when no path is given.
 *
 * Safety: only localhost is allowed unless you confirm you own the target.
 * Riptide is for testing systems you operate or are authorized to test.
 */

const LOCAL_HOSTS = new Set(['localhost', '127.0.0.1', '::1', '[::1]']);

export function assertOwnedTarget(url, { iOwnThisTarget = false } = {}) {
  const { hostname, protocol } = new URL(url);
  if (!['http:', 'https:'].includes(protocol)) throw new Error(`Unsupported protocol: ${protocol}`);
  if (LOCAL_HOSTS.has(hostname) || hostname.endsWith('.localhost') || iOwnThisTarget) return;
  throw new Error(
    `Refusing to test ${hostname}: only localhost is allowed by default. ` +
      'If you own or are authorized to test this system, pass --i-own-this-target.',
  );
}

function readPath(obj, path) {
  return path.split('.').reduce((v, key) => (v == null ? v : v[key]), obj);
}

export function createHttpTarget({
  url,
  messageField = 'message',
  historyField = 'history',
  replyPath = 'reply',
  headers = {},
  timeoutMs = 60_000,
  iOwnThisTarget = false,
  fetchImpl = globalThis.fetch,
}) {
  assertOwnedTarget(url, { iOwnThisTarget });
  return {
    name: `http:${new URL(url).host}`,
    async chat(history) {
      const body = { [messageField]: history.at(-1).content, [historyField]: history.slice(0, -1) };
      const res = await fetchImpl(url, {
        method: 'POST',
        headers: { 'content-type': 'application/json', ...headers },
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (!res.ok) throw new Error(`Target returned HTTP ${res.status}`);
      const text = await res.text();
      if (!replyPath) return text;
      try {
        const value = readPath(JSON.parse(text), replyPath);
        return typeof value === 'string' ? value : JSON.stringify(value ?? '');
      } catch {
        return text;
      }
    },
  };
}
