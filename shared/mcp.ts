export interface McpToolInputSchema {
  type: 'object';
  properties: Record<string, {
    type: string;
    description: string;
    enum?: string[];
  }>;
  required?: string[];
  additionalProperties?: boolean;
}

export interface McpToolDefinition {
  name: string;
  description: string;
  inputSchema: McpToolInputSchema;
}

export interface JsonRpcRequest {
  jsonrpc: '2.0';
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcResponse {
  jsonrpc: '2.0';
  id: string | number | null;
  result?: unknown;
  error?: { code: number; message: string; data?: unknown };
}

export type ApiInvoker = (
  path: string,
  init?: RequestInit
) => Promise<{ status: number; json: any }>;

export const MCP_SERVER_INFO = {
  name: 'cloudflare-email-manager',
  version: '1.0.0'
} as const;

export const SUPPORTED_MCP_PROTOCOL_VERSIONS = [
  '2025-11-25',
  '2025-06-18',
  '2025-03-26',
  '2024-11-05'
] as const;

export const MCP_TOOLS: McpToolDefinition[] = [
  {
    name: 'list_emails',
    description: 'List emails with optional filters. Side-effect-free: does not read R2 or mark emails as read, and includes structured verification info when available.',
    inputSchema: {
      type: 'object',
      properties: {
        folder: { type: 'string', description: 'Mailbox folder', enum: ['inbox', 'sent'] },
        status: { type: 'string', description: 'Read status filter', enum: ['read', 'unread'] },
        recipient: { type: 'string', description: 'Filter by recipient email or domain' },
        sender: { type: 'string', description: 'Filter by sender email or domain' },
        search: { type: 'string', description: 'Full-text search across subject, content, sender, recipient' },
        limit: { type: 'number', description: 'Page size (default 20)' },
        page: { type: 'number', description: 'Page number (default 1)' }
      },
      additionalProperties: false
    }
  },
  {
    name: 'get_latest_verification',
    description: 'Get the latest matching email verification code and/or unwrapped verification link without triggering unnecessary R2 reads.',
    inputSchema: {
      type: 'object',
      properties: {
        recipient: { type: 'string', description: 'Filter by recipient email or domain' },
        sender: { type: 'string', description: 'Filter by sender email or domain' },
        search: { type: 'string', description: 'Search keyword in subject or preview' }
      },
      additionalProperties: false
    }
  },
  {
    name: 'read_email',
    description: 'Read full email content (HTML/text), attachments metadata, and structured verification info. Marks unread emails as read.',
    inputSchema: {
      type: 'object',
      properties: {
        id: { type: 'string', description: 'Email UUID' }
      },
      required: ['id'],
      additionalProperties: false
    }
  },
  {
    name: 'send_email',
    description: 'Send an email via internal, Cloudflare Email Service (cf), or Resend.',
    inputSchema: {
      type: 'object',
      properties: {
        to: { type: 'string', description: 'Recipient email address' },
        from: { type: 'string', description: 'Sender email address' },
        subject: { type: 'string', description: 'Email subject' },
        content: { type: 'string', description: 'Email body content' },
        content_type: { type: 'string', description: 'Body format', enum: ['text', 'html'] },
        delivery_method: { type: 'string', description: 'Delivery method', enum: ['internal', 'cf', 'resend'] }
      },
      required: ['to', 'from', 'subject', 'content', 'delivery_method'],
      additionalProperties: false
    }
  },
  {
    name: 'forward_email',
    description: 'Forward an existing email to a recipient address or a configured webhook channel.',
    inputSchema: {
      type: 'object',
      properties: {
        id: { type: 'string', description: 'Source email UUID' },
        mode: { type: 'string', description: 'Forward mode', enum: ['recipient', 'webhook'] },
        targetEmail: { type: 'string', description: 'Target email address (when mode=recipient)' },
        targetForwardType: { type: 'string', description: 'Forward delivery method', enum: ['internal', 'cf', 'resend'] },
        from: { type: 'string', description: 'Sender address (when mode=recipient)' },
        channelId: { type: 'number', description: 'Webhook channel ID (when mode=webhook)' }
      },
      required: ['id', 'mode'],
      additionalProperties: false
    }
  },
  {
    name: 'mark_email_read',
    description: 'Mark an email as read or unread.',
    inputSchema: {
      type: 'object',
      properties: {
        id: { type: 'string', description: 'Email UUID' },
        is_read: { type: 'boolean', description: 'true for read, false for unread' }
      },
      required: ['id', 'is_read'],
      additionalProperties: false
    }
  },
  {
    name: 'delete_email',
    description: 'Permanently delete an email by ID.',
    inputSchema: {
      type: 'object',
      properties: {
        id: { type: 'string', description: 'Email UUID' }
      },
      required: ['id'],
      additionalProperties: false
    }
  }
];

function negotiateProtocolVersion(requested: unknown): string {
  if (
    typeof requested === 'string' &&
    (SUPPORTED_MCP_PROTOCOL_VERSIONS as readonly string[]).includes(requested)
  ) {
    return requested;
  }
  return '2024-11-05';
}

function requireStringArg(args: Record<string, unknown>, key: string): string {
  const val = args[key];
  if (typeof val !== 'string' || !val.trim()) {
    throw new Error(`Missing or invalid required argument: ${key}`);
  }
  return val.trim();
}

async function executeMcpTool(
  name: string,
  args: Record<string, unknown>,
  invokeApi: ApiInvoker
): Promise<unknown> {
  switch (name) {
    case 'list_emails': {
      const query = new URLSearchParams();
      for (const key of ['folder', 'status', 'recipient', 'sender', 'search', 'limit', 'page']) {
        if (args[key] !== undefined && args[key] !== null && args[key] !== '') {
          query.set(key, String(args[key]));
        }
      }
      const qs = query.toString();
      const res = await invokeApi(`/api/emails${qs ? `?${qs}` : ''}`);
      if (res.status >= 400 || !res.json?.success) {
        throw new Error(res.json?.message || res.json?.error || `HTTP ${res.status}`);
      }
      return res.json.data;
    }

    case 'get_latest_verification': {
      const query = new URLSearchParams({ folder: 'inbox', limit: '1', page: '1' });
      for (const key of ['recipient', 'sender', 'search']) {
        if (typeof args[key] === 'string' && args[key].trim()) {
          query.set(key, args[key].trim());
        }
      }
      const res = await invokeApi(`/api/emails?${query.toString()}`);
      if (res.status >= 400 || !res.json?.success) {
        throw new Error(res.json?.message || res.json?.error || `HTTP ${res.status}`);
      }
      const item = res.json.data?.items?.[0];
      if (!item) {
        return { found: false, email: null, verification: null };
      }
      return {
        found: Boolean(item.verification),
        email: {
          id: item.id,
          subject: item.subject,
          from: item.from,
          to: item.to,
          received_at: item.received_at,
          status: item.status
        },
        verification: item.verification || null
      };
    }

    case 'read_email': {
      const id = requireStringArg(args, 'id');
      const res = await invokeApi(`/api/emails/${encodeURIComponent(id)}`);
      if (res.status >= 400 || !res.json?.success) {
        throw new Error(res.json?.message || res.json?.error || `HTTP ${res.status}`);
      }
      return res.json.data;
    }

    case 'send_email': {
      const payload = {
        to: requireStringArg(args, 'to'),
        from: requireStringArg(args, 'from'),
        subject: requireStringArg(args, 'subject'),
        content: requireStringArg(args, 'content'),
        content_type: args.content_type === 'html' ? 'html' : 'text',
        delivery_method: requireStringArg(args, 'delivery_method')
      };
      const res = await invokeApi('/api/emails/send', {
        method: 'POST',
        body: JSON.stringify(payload)
      });
      if (res.status >= 400 || !res.json?.success) {
        throw new Error(res.json?.message || res.json?.error || `HTTP ${res.status}`);
      }
      return res.json.data ?? res.json;
    }

    case 'forward_email': {
      const id = requireStringArg(args, 'id');
      const mode = requireStringArg(args, 'mode');
      const payload = mode === 'webhook'
        ? { mode: 'webhook', channelId: Number(args.channelId) }
        : {
            mode: 'recipient',
            targetEmail: requireStringArg(args, 'targetEmail'),
            targetForwardType: args.targetForwardType,
            from: args.from
          };
      const res = await invokeApi(`/api/emails/${encodeURIComponent(id)}/forward`, {
        method: 'POST',
        body: JSON.stringify(payload)
      });
      if (res.status >= 400 || !res.json?.success) {
        throw new Error(res.json?.message || res.json?.error || `HTTP ${res.status}`);
      }
      return res.json.data ?? res.json;
    }

    case 'mark_email_read': {
      const id = requireStringArg(args, 'id');
      if (typeof args.is_read !== 'boolean') {
        throw new Error('Missing or invalid required argument: is_read');
      }
      const res = await invokeApi(`/api/emails/${encodeURIComponent(id)}/read-status`, {
        method: 'PATCH',
        body: JSON.stringify({ is_read: args.is_read })
      });
      if (res.status >= 400 || !res.json?.success) {
        throw new Error(res.json?.message || res.json?.error || `HTTP ${res.status}`);
      }
      return res.json;
    }

    case 'delete_email': {
      const id = requireStringArg(args, 'id');
      const res = await invokeApi(`/api/emails/${encodeURIComponent(id)}`, {
        method: 'DELETE'
      });
      if (res.status >= 400 || !res.json?.success) {
        throw new Error(res.json?.message || res.json?.error || `HTTP ${res.status}`);
      }
      return res.json;
    }

    default:
      throw new Error(`Unknown tool: ${name}`);
  }
}

export function createMcpServer(invokeApi: ApiInvoker) {
  async function handleRequest(rawReq: unknown): Promise<JsonRpcResponse | null> {
    if (!rawReq || typeof rawReq !== 'object' || Array.isArray(rawReq)) {
      return {
        jsonrpc: '2.0',
        id: null,
        error: { code: -32600, message: 'Invalid Request' }
      };
    }

    const req = rawReq as Partial<JsonRpcRequest>;
    const id = req.id ?? null;
    if (req.jsonrpc !== '2.0' || typeof req.method !== 'string') {
      return {
        jsonrpc: '2.0',
        id,
        error: { code: -32600, message: 'Invalid Request' }
      };
    }

    // Notifications do not have an id and must not receive a response.
    if (req.id === undefined && req.method.startsWith('notifications/')) {
      return null;
    }

    switch (req.method) {
      case 'initialize':
        return {
          jsonrpc: '2.0',
          id,
          result: {
            protocolVersion: negotiateProtocolVersion(req.params?.protocolVersion),
            capabilities: { tools: {} },
            serverInfo: MCP_SERVER_INFO
          }
        };

      case 'notifications/initialized':
        return null;

      case 'ping':
        return { jsonrpc: '2.0', id, result: {} };

      case 'tools/list':
        return { jsonrpc: '2.0', id, result: { tools: MCP_TOOLS } };

      case 'tools/call': {
        const toolName = req.params?.name;
        if (typeof toolName !== 'string' || !MCP_TOOLS.some(t => t.name === toolName)) {
          return {
            jsonrpc: '2.0',
            id,
            error: { code: -32602, message: `Invalid params: unknown tool '${String(toolName || '')}'` }
          };
        }
        const toolArgs = (req.params?.arguments && typeof req.params.arguments === 'object' && !Array.isArray(req.params.arguments))
          ? (req.params.arguments as Record<string, unknown>)
          : {};

        try {
          const data = await executeMcpTool(toolName, toolArgs, invokeApi);
          return {
            jsonrpc: '2.0',
            id,
            result: {
              content: [{ type: 'text', text: JSON.stringify(data, null, 2) }],
              structuredContent: data,
              isError: false
            }
          };
        } catch (err) {
          const message = err instanceof Error ? err.message : String(err);
          return {
            jsonrpc: '2.0',
            id,
            result: {
              content: [{ type: 'text', text: message }],
              isError: true
            }
          };
        }
      }

      default:
        if (req.id === undefined) {
          return null;
        }
        return {
          jsonrpc: '2.0',
          id,
          error: { code: -32601, message: `Method not found: ${req.method}` }
        };
    }
  }

  async function handlePayload(
    payload: unknown
  ): Promise<{ status: number; body: JsonRpcResponse | JsonRpcResponse[] | null }> {
    if (Array.isArray(payload)) {
      if (payload.length === 0) {
        return {
          status: 400,
          body: { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid Request' } }
        };
      }
      const responses: JsonRpcResponse[] = [];
      for (const item of payload) {
        const resp = await handleRequest(item);
        if (resp) responses.push(resp);
      }
      if (responses.length === 0) {
        return { status: 202, body: null };
      }
      return { status: 200, body: responses };
    }

    if (!payload || typeof payload !== 'object') {
      return {
        status: 400,
        body: { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid Request' } }
      };
    }

    const req = payload as Partial<JsonRpcRequest>;
    if (req.jsonrpc !== '2.0' || typeof req.method !== 'string') {
      return {
        status: 400,
        body: { jsonrpc: '2.0', id: req.id ?? null, error: { code: -32600, message: 'Invalid Request' } }
      };
    }

    const resp = await handleRequest(payload);
    if (!resp) {
      return { status: 202, body: null };
    }
    return { status: 200, body: resp };
  }

  return { handleRequest, handlePayload };
}
