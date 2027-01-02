// The official MCP client at the endpoint of a site. It writes each address that its person must open, and the result of a call
// of each tool. It names itself with the public document of Claude Code. Argument: the address of the endpoint.
import { createServer } from 'node:http';
import { Client, StreamableHTTPClientTransport, UnauthorizedError } from '@modelcontextprotocol/client';

const ORDER = { article: 'shoes', price: 20.5, gift: true, note: 'Ring twice.\n\nThen wait.' };
const ARGUMENTS = { search_orders: { query: 'shoes' }, place_order: ORDER };

let arrived;
const code = new Promise((done) => (arrived = done));
const listener = createServer((request, response) => {
  arrived(new URL(request.url, 'http://localhost').searchParams);
  response.end();
});
await new Promise((done) => listener.listen(0, '127.0.0.1', done));
const redirect = `http://localhost:${listener.address().port}/callback`;
const saved = {};
const authProvider = {
  redirectUrl: redirect,
  clientMetadataUrl: 'https://claude.ai/oauth/claude-code-client-metadata',
  clientMetadata: { client_name: 'Claude Code', redirect_uris: [redirect], token_endpoint_auth_method: 'none' },
  clientInformation: () => saved.client,
  saveClientInformation: (client) => (saved.client = client),
  tokens: () => saved.tokens,
  saveTokens: (tokens) => (saved.tokens = tokens),
  redirectToAuthorization: (address) => console.log(`OPEN ${address}`),
  saveCodeVerifier: (verifier) => (saved.verifier = verifier),
  codeVerifier: () => saved.verifier,
  saveDiscoveryState: (state) => (saved.discovery = state),
  discoveryState: () => saved.discovery,
};
const transport = () => new StreamableHTTPClientTransport(new URL(process.argv[2]), { authProvider });
const client = new Client(
  { name: 'interop', version: '1.0.0' },
  { capabilities: { elicitation: { url: {} } }, versionNegotiation: { mode: 'auto' } },
);
client.setRequestHandler('elicitation/create', ({ params }) => {
  console.log(`OPEN ${params.url}`);
  return { action: 'accept' };
});
const first = transport();
await client.connect(first).catch((error) => {
  if (!(error instanceof UnauthorizedError)) throw error;
});
await first.finishAuth(await code);
await client.connect(transport());
console.log(`REVISION ${client.getNegotiatedProtocolVersion()}`);
for (const { name } of (await client.listTools()).tools) {
  const { content } = await client.callTool({ name, arguments: ARGUMENTS[name] });
  console.log(`RESULT ${name} ${content[0].text}`);
}
process.exit(0);
