export { ATTACKS, CATEGORIES, materialize } from './attacks/library.js';
export { evaluate, findLeak, findHijack, looksLikeRefusal } from './detect.js';
export { runSuite, makeRunContext, canaryLine, summarize } from './runner.js';
export { renderMarkdown } from './report.js';
export { createVulnerableBot, createHardenedBot } from './targets/mock.js';
export { createHttpTarget, assertOwnedTarget } from './targets/http.js';
// Claude-backed pieces load the SDK lazily: import them from their modules.
//   import { createClaudeTarget } from 'riptide-llm/src/targets/claude.js'
//   import { createLlmJudge } from 'riptide-llm/src/judge/llmJudge.js'
