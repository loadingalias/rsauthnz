// The verifier of the interop run: `web-bot-auth` of Cloudflare, with the keys that the address of the signature gives.
// Arguments: the address of the request, its fields as JSON, the JWK set, and the time in seconds.
import { verify } from 'web-bot-auth';
import { verifierFromJWK } from 'web-bot-auth/crypto';

const [url, fields, set, seconds] = process.argv.slice(2);
const keys = await Promise.all(JSON.parse(set).keys.map((key) => verifierFromJWK(key)));
try {
    const { signatureAgent } = await verify(new Request(url, { headers: JSON.parse(fields) }), {
        now: new Date(Number(seconds) * 1000),
        resolver: ({ keyid }) => keys.find((key) => key.keyid === keyid),
    });
    console.log(`accepted ${JSON.stringify(signatureAgent)}`);
} catch (error) {
    console.log(`refused ${error.message}`);
}
