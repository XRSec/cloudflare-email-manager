#!/usr/bin/env node
import { runCli } from './commands.ts';
import { checkForCliUpdate } from './version.ts';

async function main() {
  const args = process.argv.slice(2);
  if (args[0] !== 'mcp') {
    await checkForCliUpdate();
  }
  await runCli(args);
}

main().catch((error) => {
  const message = error instanceof Error ? error.message : String(error);
  process.stderr.write(`Error: ${message}\n`);
  process.exit(1);
});
