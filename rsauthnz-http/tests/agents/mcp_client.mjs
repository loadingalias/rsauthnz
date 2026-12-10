// The MCP client of the interop run (A449): `@modelcontextprotocol/client` finds the bridge from the `401` of the
// resource, names its metadata document, and calls the resource with its token. A TLS server of this process ends
// HTTPS with the test certificate and passes each connection to the host of the route set.
// Arguments: the port of the host, the directory of `key.pem` and `cert.pem`, and the path of the metadata document.
import https from 'node:https';
import net from 'node:net';
import tls from 'node:tls';
import { readFileSync, writeFileSync } from 'node:fs';
import { createInterface } from 'node:readline';
import { Client, StreamableHTTPClientTransport, UnauthorizedError } from '@modelcontextprotocol/client';

const [port, certs, documentPath] = process.argv.slice(2);
const DOCUMENT = 'https://agent.example/client.json';
const REDIRECT = 'http://127.0.0.1:4711/callback';
const MCP = new URL('https://app.example/mcp');

const terminator = tls.createServer(
    { key: readFileSync(`${certs}/key.pem`), cert: readFileSync(`${certs}/cert.pem`) },
    (socket) => socket.pipe(net.connect(Number(port), '127.0.0.1')).pipe(socket),
);
await new Promise((done) => terminator.listen(0, '127.0.0.1', done));

// Each request goes to the TLS server, which presents the certificate of the host of its URL.
const fetch = (url, init = {}) =>
    new Promise((resolve, reject) => {
        const target = new URL(url);
        const method = init.method ?? 'GET';
        const request = https.request(
            {
                host: '127.0.0.1',
                port: terminator.address().port,
                servername: target.hostname,
                path: target.pathname + target.search,
                method,
                headers: { ...Object.fromEntries(new Headers(init.headers)), host: target.host },
                agent: false,
            },
            (response) => {
                const chunks = [];
                response.on('data', (chunk) => chunks.push(chunk));
                response.on('end', () => {
                    console.error(`${method} ${url} ${response.statusCode}`);
                    const body = Buffer.concat(chunks);
                    resolve(new Response(body.length ? body : null, { status: response.statusCode, headers: response.headers }));
                });
            },
        );
        request.on('error', reject);
        request.end(init.body?.toString());
    });

const metadata = {
    client_name: 'MCP TypeScript SDK',
    redirect_uris: [REDIRECT],
    grant_types: ['authorization_code', 'refresh_token'],
    response_types: ['code'],
    token_endpoint_auth_method: 'none',
};
writeFileSync(documentPath, JSON.stringify({ client_id: DOCUMENT, ...metadata }));
const saved = {};
const provider = {
    get redirectUrl() {
        return REDIRECT;
    },
    clientMetadataUrl: DOCUMENT,
    get clientMetadata() {
        return metadata;
    },
    clientInformation: () => saved.client,
    saveClientInformation: (client) => (saved.client = client),
    tokens: () => saved.tokens,
    saveTokens: (tokens) => (saved.tokens = tokens),
    redirectToAuthorization: (url) => console.log(`AUTHORIZE ${url}`),
    saveCodeVerifier: (verifier) => (saved.verifier = verifier),
    codeVerifier: () => saved.verifier,
    saveDiscoveryState: (state) => (saved.discovery = state),
    discoveryState: () => saved.discovery,
};

const lines = createInterface({ input: process.stdin })[Symbol.asyncIterator]();
const transport = () => new StreamableHTTPClientTransport(MCP, { authProvider: provider, fetch });
const client = new Client({ name: 'rsauthnz-interop', version: '1.0.0' });
try {
    await client.connect(transport());
    throw new Error('the resource served a request with no token');
} catch (error) {
    if (!(error instanceof UnauthorizedError)) throw error;
}
// The host approves as the owner and gives the redirect to the client.
const callback = transport();
await callback.finishAuth(new URL((await lines.next()).value).searchParams);
await client.connect(callback);
console.log(`TOOLS ${JSON.stringify((await client.listTools()).tools.map((tool) => tool.name))}`);
console.log(`RESULT ${JSON.stringify(await client.callTool({ name: 'read', arguments: {} }))}`);
await client.close();
terminator.close();
process.exit(0);
