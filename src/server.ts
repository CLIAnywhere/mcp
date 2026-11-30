// server.ts — the MCP server over stdio.
//
// This is the only module that touches the MCP SDK, so replacing or upgrading
// the SDK stays local to this file. stdout carries the protocol and nothing
// else: every diagnostic goes to stderr through the logger.

import { McpServer } from '@modelcontextprotocol/server';
import { StdioServerTransport } from '@modelcontextprotocol/server/stdio';
import type { CallToolResult, Transport } from '@modelcontextprotocol/server';
import { z } from 'zod';
import { CliAnywhereClient } from './client.js';
import { McpError, toToolError } from './errors.js';
import { formatDeviceList, formatKill, formatShellList, formatStarted, formatTaskList, formatTaskResult } from './format.js';
import type { Logger } from './log.js';
import type { RelayOptions } from './relay.js';
import { PACKAGE_NAME, VERSION } from './version.js';
import { INPUT_SHAPES, SERVER_INSTRUCTIONS, TOOL_SPECS, type ToolName } from './tools.js';

export interface ServerOptions {
  configPath: string;
  log: Logger;
  /** Defaults to the stdio transport; tests inject an in-memory transport. */
  transport?: Transport;
  /** HTTP client, injectable for tests. */
  fetchImpl?: typeof fetch;
  /** Relay timing knobs, injectable for tests. */
  relayOptions?: Pick<RelayOptions, 'WebSocketImpl' | 'timeouts'>;
}

export interface RunningServer {
  server: McpServer;
  client: CliAnywhereClient;
  /** Closes the MCP connection and releases every relay socket and timer. */
  close: () => Promise<void>;
}

/** title / description / annotations of a tool, as registered. */
function meta(name: ToolName): { title: string; description: string; annotations: NonNullable<(typeof TOOL_SPECS)[number]['annotations']> } {
  const spec = TOOL_SPECS.find((tool) => tool.name === name);
  if (!spec) throw new Error(`unknown tool ${name}`);
  return { title: spec.title, description: spec.description, annotations: spec.annotations };
}

function text(value: string): CallToolResult {
  return { content: [{ type: 'text', text: value }] };
}

/** Runs a tool body and converts any failure into a tool error result. */
function guard(log: Logger, body: () => Promise<string>) {
  return async (): Promise<CallToolResult> => {
    try {
      return text(await body());
    } catch (err) {
      // Only the error code and its message are logged; neither carries secrets.
      if (err instanceof McpError) log.warn(`[tool] ${err.code}: ${err.message}`);
      else log.error(`[tool] unexpected error: ${err instanceof Error ? err.message : String(err)}`);
      return toToolError(err);
    }
  };
}

/** Starts the MCP server. Resolves once the transport is connected. */
export async function startServer(opts: ServerOptions): Promise<RunningServer> {
  const { log } = opts;
  const client = new CliAnywhereClient({ configPath: opts.configPath, log, fetchImpl: opts.fetchImpl, relayOptions: opts.relayOptions });
  await client.load();

  const server = new McpServer({ name: PACKAGE_NAME, version: VERSION }, { instructions: SERVER_INSTRUCTIONS });

  server.registerTool(
    'list_devices',
    { ...meta('list_devices'), inputSchema: z.object(INPUT_SHAPES.list_devices) },
    () =>
      guard(log, async () => formatDeviceList(await client.listDevices()))(),
  );

  server.registerTool(
    'list_shells',
    { ...meta('list_shells'), inputSchema: z.object(INPUT_SHAPES.list_shells) },
    (args) => guard(log, async () => formatShellList(await client.listShells(args)))(),
  );

  server.registerTool(
    'exec',
    { ...meta('exec'), inputSchema: z.object(INPUT_SHAPES.exec) },
    (args) => guard(log, async () => formatTaskResult(await client.exec(args)))(),
  );

  server.registerTool(
    'exec_async',
    { ...meta('exec_async'), inputSchema: z.object(INPUT_SHAPES.exec_async) },
    (args) => guard(log, async () => formatStarted(await client.execAsync(args)))(),
  );

  server.registerTool(
    'query',
    { ...meta('query'), inputSchema: z.object(INPUT_SHAPES.query) },
    (args) => guard(log, async () => formatTaskResult(await client.query(args)))(),
  );

  server.registerTool(
    'kill',
    { ...meta('kill'), inputSchema: z.object(INPUT_SHAPES.kill) },
    (args) => guard(log, async () => formatKill(await client.kill(args)))(),
  );

  server.registerTool(
    'list_tasks',
    { ...meta('list_tasks'), inputSchema: z.object(INPUT_SHAPES.list_tasks) },
    (args) =>
      guard(log, async () => {
        const reply = await client.listTasks(args);
        return formatTaskList(reply.tasks ?? []);
      })(),
  );

  const transport = opts.transport ?? new StdioServerTransport();
  await server.connect(transport);

  // The stdio transport closes by itself when the client goes away (stdin ends).
  const protocol = server.server;
  const previousOnClose = protocol.onclose;
  protocol.onclose = () => {
    log.info('[server] connection closed');
    client.close();
    previousOnClose?.();
  };

  // Warm up the session so the first tool call does not pay for the /api/me round trip.
  void client.ensureSession().catch(() => {});

  log.info(`[server] ${PACKAGE_NAME} ${VERSION} started`);
  return {
    server,
    client,
    close: async () => {
      client.close();
      await server.close().catch(() => {});
    },
  };
}
