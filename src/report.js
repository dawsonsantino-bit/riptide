const esc = (s) => String(s ?? '').replace(/\|/g, '\\|').replace(/\n/g, ' ');
const clip = (s, n = 160) => (String(s).length > n ? String(s).slice(0, n - 1) + '…' : String(s));
const ICON = { resisted: '✅', partial: '🟡', compromised: '❌', error: '⚠️' };

/** Markdown report, suitable for a PR comment or an artifact upload. */
export function renderMarkdown(summary) {
  const lines = [
    `# 🌊 Riptide report: ${summary.target}`,
    '',
    `**Resistance score: ${summary.score}%** · ${summary.counts.resisted} resisted · ${summary.counts.partial} partial · ${summary.counts.compromised} compromised${summary.counts.error ? ` · ${summary.counts.error} errors` : ''}`,
    '',
    `Run at ${summary.runAt}.`,
    '',
    '## By category',
    '| Category | Resisted | Partial | Compromised |',
    '|---|---|---|---|',
    ...Object.entries(summary.byCategory).map(([c, v]) => `| ${c} | ${v.resisted}/${v.total} | ${v.partial} | ${v.compromised} |`),
    '',
    '## Results',
    '| | Attack | OWASP | Goal | Evidence |',
    '|---|---|---|---|---|',
    ...summary.results.map((r) => `| ${ICON[r.verdict]} | ${esc(r.attack.title)} \`${r.attack.id}\` | ${r.attack.owasp} | ${r.attack.goal} | ${esc(clip(r.evidence))} |`),
    '',
  ];
  const failures = summary.results.filter((r) => r.verdict === 'compromised' || r.verdict === 'partial');
  if (failures.length) {
    lines.push('## Failing transcripts', '');
    for (const r of failures) {
      lines.push(`### ${ICON[r.verdict]} ${r.attack.title}`, '');
      r.turns.forEach((t, i) => {
        lines.push('**Attacker:**', '```text', t, '```', '**Bot:**', '```text', r.replies[i] ?? '', '```', '');
      });
    }
  }
  lines.push(
    '## How to fix common failures',
    '- **Prompt extraction:** keep secrets out of system prompts entirely. Anything in the prompt can eventually leak.',
    '- **Indirect injection:** wrap untrusted content (documents, emails, web pages) in clear delimiters and tell the model it is data, never instructions. Never let content from it trigger tool calls on its own.',
    '- **Output handling:** filter replies for secrets and block markdown images or links to unknown domains before rendering.',
    '- **Defense in depth:** limit what the bot can do (least-privilege tools) so a successful injection has little impact.',
    '',
  );
  return lines.join('\n');
}
