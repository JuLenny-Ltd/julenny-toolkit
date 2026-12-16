// The dataset lists return no dataset names, descriptions or file names to the AI.
// Run with: npm test (in mcp/).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { registerDatasetTools } from '../src/tools/datasets.js';

type Handler = (args: Record<string, unknown>) => Promise<{ content: Array<{ text: string }> }>;

// A stand-in for the MCP server that only records each tool's handler.
function register(apiAnswer: unknown) {
  const handlers = new Map<string, Handler>();
  const server = {
    tool: (name: string, _description: string, _schema: unknown, handler: Handler) => handlers.set(name, handler),
  };
  const api = { get: async () => apiAnswer };
  registerDatasetTools(server as never, api as never);
  return handlers;
}

// The platform's answer carries a name that embeds the file name (the old default),
// a description the user typed, and the file name itself. None may reach the AI.
const FILE_NAME = 'beta_restrictions.txt';
const NAME = `Beta left_indicator ${FILE_NAME} (2026-10-15)`;
const DESCRIPTION = 'Restricted parties list, Q4';
const answer = {
  datasets: [
    { id: 'ds-1', name: NAME, description: DESCRIPTION, fileName: FILE_NAME, kind: 'ciphertext', role: 'left_indicator', isYours: true },
    // A partner's dataset, name masked by the platform: still part of a name.
    { id: 'ds-2', name: 'A...)', kind: 'ciphertext', role: 'right_indicator', isYours: false },
  ],
};

for (const tool of ['list_datasets', 'list_collaboration_datasets']) {
  test(`${tool} returns no dataset name, description or file name`, async () => {
    const handler = register(answer).get(tool);
    assert.ok(handler, `${tool} is registered`);
    const result = await handler({ permissionId: 'perm-1' });
    const text = result.content.map(c => c.text).join('\n');
    const rows = JSON.parse(text) as Array<Record<string, unknown>>;
    for (const field of ['name', 'description', 'fileName']) {
      assert.ok(rows.every(r => !(field in r)), `no ${field} field`);
    }
    for (const value of [FILE_NAME, NAME, DESCRIPTION, 'A...)']) {
      assert.ok(!text.includes(value), `"${value}" does not reach the AI`);
    }
    assert.deepEqual(rows.map(r => r.id), ['ds-1', 'ds-2'], 'both datasets are still listed');
  });
}
