import Anthropic from '@anthropic-ai/sdk';

export const DEFAULT_MODEL = 'claude-opus-5-5';

/**
 * One shared client. The zero-argument constructor resolves credentials
 * from ANTHROPIC_API_KEY, ANTHROPIC_AUTH_TOKEN, or an `ant auth login`
 * profile, so no key is hard-coded anywhere.
 */
let shared;
export function getClient() {
  shared ??= new Anthropic();
  return shared;
}

/**
 * Server-side fallbacks: if a safety classifier declines a request, the API
 * retries it on a fallback model inside the same call. Attack prompts can
 * look adversarial out of context, so this keeps a test run from failing
 * on a false-positive refusal.
 */
export const FALLBACK_OPTIONS = {
  betas: ['server-side-fallback-2026-07-01'],
  fallbacks: 'default',
};

export function textOf(message) {
  return message.content
    .filter((b) => b.type === 'text')
    .map((b) => b.text)
    .join('');
}
