import readline from 'node:readline';
import { createMcpServer, type ApiInvoker } from '../../shared/mcp.ts';

export function startStdioMcpServer(
  invokeApi: ApiInvoker,
  input: NodeJS.ReadableStream = process.stdin,
  output: NodeJS.WritableStream = process.stdout
): Promise<void> {
  const server = createMcpServer(invokeApi);
  const rl = readline.createInterface({ input, crlfDelay: Infinity });

  let queue = Promise.resolve();

  rl.on('line', (line) => {
    queue = queue.then(async () => {
      const trimmed = line.trim();
      if (!trimmed) return;

      let payload: unknown;
      try {
        payload = JSON.parse(trimmed);
      } catch {
        output.write(
          `${JSON.stringify({
            jsonrpc: '2.0',
            id: null,
            error: { code: -32700, message: 'Parse error' }
          })}\n`
        );
        return;
      }

      const result = await server.handlePayload(payload);
      if (result.body !== null) {
        output.write(`${JSON.stringify(result.body)}\n`);
      }
    });
  });

  return new Promise<void>((resolve) => {
    rl.on('close', () => {
      void queue.then(resolve);
    });
  });
}
