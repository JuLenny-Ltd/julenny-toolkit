import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import { JulennyApiClient } from '../api-client.js';

export function registerDatasetTools(server: McpServer, api: JulennyApiClient) {
  server.tool(
    'list_datasets',
    'List your uploaded encrypted datasets',
    {},
    async () => {
      const data = await api.get('/api/fhe-datasets');
      const datasets = (data.datasets || []).map((d: Record<string, unknown>) => ({
        // No name, description or fileName: a dataset's name can carry its file name,
        // the description is free text the user typed, and either can reveal what is
        // in the data. The AI never needs them: datasets are picked by id, and told
        // apart by kind and upload time.
        id: d.id,
        kind: d.kind || 'ciphertext',
        sizeBytes: d.sizeBytes,
        status: d.status,
        projectId: d.projectId,
        createdAt: d.createdAt,
        expiresAt: d.expiresAt,
      }));
      return { content: [{ type: 'text' as const, text: JSON.stringify(datasets, null, 2) }] };
    },
  );

  server.tool(
    'list_collaboration_datasets',
    'List all datasets in a collaboration (yours and your partner\'s)',
    { permissionId: z.string().describe('Permission ID to list datasets for') },
    async ({ permissionId }) => {
      const data = await api.get(`/api/fhe-permissions/${permissionId}/datasets`);
      const datasets = (data.datasets || []).map((d: Record<string, unknown>) => ({
        // No name, as in list_datasets. The partner's arrives masked, but it is still
        // part of their dataset's name. Datasets are told apart by role and upload time.
        id: d.id,
        role: d.role,
        isYours: d.isYours,
        kind: d.kind,
        createdAt: d.createdAt,
      }));
      return { content: [{ type: 'text' as const, text: JSON.stringify(datasets, null, 2) }] };
    },
  );
}
