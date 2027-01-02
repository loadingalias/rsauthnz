// A shop on the official MCP server. It writes its port, and then each call.
import { createServer } from 'node:http';
import { Readable } from 'node:stream';
import { McpServer, createMcpHandler } from '@modelcontextprotocol/server';
import { z } from 'zod';

const handler = createMcpHandler(() => {
  const server = new McpServer({ name: 'shop', version: '1.0.0' });
  const tool = (name, config, text) =>
    server.registerTool(name, config, (args) => {
      console.log(`RUN ${name} ${JSON.stringify(args)}`);
      return { content: [{ type: 'text', text }] };
    });
  const query = z.string().describe('The words to find');
  const found = { description: 'Finds orders.', inputSchema: z.object({ query }), annotations: { readOnlyHint: true } };
  tool('search_orders', found, '2 orders');
  const order = z.object({ article: z.string(), price: z.number(), gift: z.boolean().optional(), note: z.string().optional() });
  tool('place_order', { description: 'Places an order.', inputSchema: order }, 'Order 7');
  return server;
});
const listener = createServer(async (request, response) => {
  const { method, headers } = request;
  const body = method === 'POST' ? Readable.toWeb(request) : undefined;
  const answer = await handler.fetch(new Request(`http://localhost${request.url}`, { method, headers, body, duplex: 'half' }));
  response.writeHead(answer.status, Object.fromEntries(answer.headers));
  response.end(Buffer.from(await answer.arrayBuffer()));
});
listener.listen(0, 'localhost', () => console.log(listener.address().port));
