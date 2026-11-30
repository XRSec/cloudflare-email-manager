import { Hono, type Context, type MiddlewareHandler } from 'hono';
import {
  createMcpServer,
  MCP_SERVER_INFO,
  MCP_TOOLS,
  SUPPORTED_MCP_PROTOCOL_VERSIONS,
  type ApiInvoker,
  type JsonRpcResponse
} from '../../../shared/mcp.ts';
import type { Env } from '../types';

export type { ApiInvoker };

const MCP_CORS_HEADERS: Record<string, string> = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Authorization, Mcp-Session-Id, MCP-Protocol-Version'
};

export const MCP_DISCOVERY_PATHS = [
  '/.well-known/mcp.json',
  '/.well-known/mcp',
  '/.well-known/mcp/server-card.json'
] as const;

function applyCorsHeaders(c: Context<{ Bindings: Env }>): void {
  for (const [key, val] of Object.entries(MCP_CORS_HEADERS)) {
    c.header(key, val);
  }
}

function buildServerCard(origin: string) {
  const endpoint = `${origin}/mcp`;
  return {
    version: '1.0',
    name: 'Cloudflare Email Manager',
    description:
      'Read emails, extract verification codes/links, and send or forward emails hosted on Cloudflare Email Manager.',
    serverInfo: MCP_SERVER_INFO,
    protocolVersions: SUPPORTED_MCP_PROTOCOL_VERSIONS,
    transport: {
      type: 'streamable-http',
      endpoint
    },
    remotes: [
      {
        type: 'streamable-http',
        url: endpoint
      }
    ],
    authentication: {
      required: true,
      type: 'bearer',
      schemes: ['bearer'],
      headers: ['Authorization'],
      format: 'Bearer <api_token>',
      instructions: 'Create or copy your API Token in System Settings -> API Token.'
    },
    capabilities: {
      tools: {}
    },
    tools: MCP_TOOLS
  };
}

export function handleMcpJsonRpc(
  rawBody: unknown,
  invokeApi: ApiInvoker
): Promise<{ status: number; body: JsonRpcResponse | JsonRpcResponse[] | null }> {
  return createMcpServer(invokeApi).handlePayload(rawBody);
}

export function createMcpRouter(
  appFetcher: (req: Request, env: Env, ctx?: any) => Promise<Response> | Response,
  authMiddleware: MiddlewareHandler<{ Bindings: Env }>
) {
  const mcp = new Hono<{ Bindings: Env }>();

  const serveDiscovery = (c: Context<{ Bindings: Env }>) => {
    const origin = new URL(c.req.url).origin;
    return c.json(buildServerCard(origin), 200, {
      ...MCP_CORS_HEADERS,
      'Cache-Control': 'public, max-age=300, no-transform'
    });
  };

  for (const path of MCP_DISCOVERY_PATHS) {
    mcp.get(path, serveDiscovery);
    mcp.options(path, (c) => c.body(null, 204, MCP_CORS_HEADERS));
  }

  const endpoint = new Hono<{ Bindings: Env }>();
  endpoint.options('/', (c) => c.body(null, 204, MCP_CORS_HEADERS));

  endpoint.use('*', async (c, next) => {
    applyCorsHeaders(c);
    c.header('Cache-Control', 'no-store');
    return next();
  });

  endpoint.use('*', authMiddleware);

  endpoint.get('/', (c) => {
    c.header('Allow', 'POST, OPTIONS');
    return c.json(
      {
        jsonrpc: '2.0',
        id: null,
        error: {
          code: -32000,
          message: 'Method Not Allowed: send JSON-RPC requests via POST /mcp'
        }
      },
      405
    );
  });

  endpoint.delete('/', (c) => {
    c.header('Allow', 'POST, OPTIONS');
    return c.body(null, 405);
  });

  endpoint.post('/', async (c) => {
    let rawBody: unknown;
    try {
      rawBody = await c.req.json();
    } catch {
      return c.json(
        {
          jsonrpc: '2.0',
          id: null,
          error: { code: -32700, message: 'Parse error' }
        },
        400
      );
    }

    const authHeader = c.req.header('Authorization') || '';
    const invokeApi: ApiInvoker = async (path, init = {}) => {
      const headers = new Headers(init.headers);
      if (authHeader) headers.set('Authorization', authHeader);
      if (init.body && !headers.has('Content-Type')) {
        headers.set('Content-Type', 'application/json');
      }
      const internalReq = new Request(`http://internal${path}`, {
        ...init,
        headers
      });
      const res = await appFetcher(internalReq, c.env, c.executionCtx);
      const json = await res.json().catch(() => null);
      return { status: res.status, json };
    };

    const result = await handleMcpJsonRpc(rawBody, invokeApi);
    if (result.body === null) {
      return c.body(null, 202);
    }
    return c.json(result.body, result.status as 200 | 400);
  });

  mcp.route('/mcp', endpoint);
  return mcp;
}
