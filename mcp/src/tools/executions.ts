import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import { JulennyApiClient } from '../api-client.js';
import { priceCheckForAgent } from './lib/run-price.js';

export function registerExecutionTools(server: McpServer, api: JulennyApiClient) {
  server.tool(
    'list_executions',
    'List executions for a permission, showing state and when each was started and finished',
    { permissionId: z.string().describe('Permission ID') },
    async ({ permissionId }) => {
      const data = await api.get(`/api/fhe-permissions/${permissionId}/executions`);
      // No duration: the platform does not return one.
      const execs = (data.executions || []).map((e: Record<string, unknown>) => ({
        id: e.id,
        state: e.state,
        triggeredAt: e.triggeredAt,
        completedAt: e.completedAt,
        yourRole: e.yourRole,
        triggeredBy: e.triggeredBy,
        resultVisibility: e.resultVisibility,
      }));
      return { content: [{ type: 'text' as const, text: JSON.stringify(execs, null, 2) }] };
    },
  );

  server.tool(
    'estimate_execution',
    'Get the fixed price of this run, per engine you may use, when the user asks what it costs. '
    + 'priceCredits is the price that is charged: for a free self-test it is 0 and freeSelfTest is true. '
    + 'Each option also carries a quoteToken that locks the price for 5 minutes; if the user then runs it, '
    + 'pass it to trigger_execution. If the platform refuses (no price set, not enough credits), '
    + 'its message says why: tell the user as it is.',
    {
      permissionId: z.string().describe('Permission (grant) ID'),
      inputDatasetIds: z.array(z.string()).describe('Array of dataset IDs to use as inputs'),
      engine: z.string().optional().describe('Engine to price (e.g. "openfhe-cpu", "fideslib-ckks-gpu")'),
    },
    async ({ permissionId, inputDatasetIds, engine }) => {
      const body: Record<string, unknown> = { inputDatasetIds };
      if (engine) body.engine = engine;
      const data = await api.post(`/api/grants/${permissionId}/estimate`, body);
      return { content: [{ type: 'text' as const, text: JSON.stringify(priceCheckForAgent(data), null, 2) }] };
    },
  );

  server.tool(
    'trigger_execution',
    'Trigger an FHE computation. Requires dataset IDs and optionally the quote token from estimate_execution. '
    + 'If the platform refuses the run (for example not enough credits), its message says why: tell the user as it is.',
    {
      permissionId: z.string().describe('Permission (grant) ID'),
      inputDatasetIds: z.array(z.string()).describe('Array of dataset IDs'),
      quoteToken: z.string().optional().describe('Quote token from estimate_execution (locks the price for 5 minutes)'),
      engine: z.string().optional().describe('Engine override (e.g. "fideslib-ckks-gpu")'),
    },
    async ({ permissionId, inputDatasetIds, quoteToken, engine }) => {
      const body: Record<string, unknown> = { inputDatasetIds };
      if (quoteToken) body.quoteToken = quoteToken;
      if (engine) body.engine = engine;
      const data = await api.post(`/api/grants/${permissionId}/execute`, body);
      return { content: [{ type: 'text' as const, text: JSON.stringify(data, null, 2) }] };
    },
  );

  server.tool(
    'get_execution_status',
    'Check the current state of an execution',
    { executionId: z.string().describe('Execution ID') },
    async ({ executionId }) => {
      const data = await api.get(`/api/executions/${executionId}`);
      return { content: [{ type: 'text' as const, text: JSON.stringify(data, null, 2) }] };
    },
  );
}
