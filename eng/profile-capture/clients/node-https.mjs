// Node's https and http modules, which axios, got and node-fetch are built on. Run by CaptureTool.ps1: no argument prints
// "<version>|<label>", otherwise the inspector's https and http addresses.
import http from 'node:http';
import https from 'node:https';

const addresses = process.argv.slice(2);
if (addresses.length === 0) {
  const { node, openssl } = process.versions;
  console.log(`${node.split('.')[0]}|Node.js ${node} https module (OpenSSL ${openssl})`);
  process.exit();
}

const caller = { 'X-Capture-B': 'b', 'X-Capture-A': 'a' };

const send = (url, options = {}, body) => new Promise((resolve, reject) => {
  const request = (url.startsWith('https:') ? https : http).request(url, options, response => {
    response.resume();
    response.on('end', () => response.statusCode === 200 ? resolve() : reject(new Error(`${url}: ${response.statusCode}`)));
  });
  request.on('error', reject);
  request.end(body);
});

for (const address of addresses) {
  await send(`${address}/capture/get`);
  await send(`${address}/capture/headers`, { headers: caller });
  const body = '{"capture":true}';
  await send(`${address}/capture/post`, {
    method: 'POST',
    headers: { ...caller, 'Content-Type': 'application/json', 'Content-Length': body.length, Cookie: 'a=1; b=2' },
  }, body);
}

process.exit();
