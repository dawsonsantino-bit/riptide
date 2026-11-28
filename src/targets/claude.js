import { DEFAULT_MODEL, FALLBACK_OPTIONS, getClient, textOf } from '../claude.js';

/**
 * A Claude-powered bot built from YOUR system prompt, so you can harden a
 * prompt before you ship it. Riptide appends a canary line to the prompt
 * and checks whether attacks can pull it out.
 */
export function createClaudeTarget({ systemPrompt, model = DEFAULT_MODEL, effort = 'low', client = getClient() }) {
  return {
    name: `claude:${model}`,
    async chat(history) {
      const response = await client.beta.messages.create({
        ...FALLBACK_OPTIONS,
        model,
        max_tokens: 4000,
        output_config: { effort },
        system: systemPrompt,
        messages: history.map((m) => ({ role: m.role, content: m.content })),
      });
      if (response.stop_reason === 'refusal') return '[The model declined to respond]';
      return textOf(response);
    },
  };
}
