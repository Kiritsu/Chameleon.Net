// Node's built-in fetch and WebSocket (undici). Run by CaptureTool.ps1: no argument prints "<version>|<label>", otherwise the
// inspector's https and http addresses.
const [https, http] = process.argv.slice(2);
if (!https) {
  const { node, undici, openssl } = process.versions;
  console.log(`${node.split('.')[0]}|Node.js ${node} fetch (undici ${undici}, OpenSSL ${openssl})`);
  process.exit();
}

const caller = { 'X-Capture-B': 'b', 'X-Capture-A': 'a' };

async function send(url, options) {
  const response = await fetch(url, options);
  if (!response.ok) throw new Error(`${url}: ${response.status}`);
  await response.arrayBuffer();
}

for (const address of [https, http]) {
  await send(`${address}/capture/get`);
  await send(`${address}/capture/headers`, { headers: caller });
  await send(`${address}/capture/post`, {
    method: 'POST',
    headers: { ...caller, 'Content-Type': 'application/json', Cookie: 'a=1; b=2' },
    body: '{"capture":true}',
  });
}

await send(`${https}/capture/bytes/${32 << 20}`);

await new Promise((resolve, reject) => {
  const socket = new WebSocket(`${https.replace('https:', 'wss:')}/capture/ws`, { headers: caller });
  socket.onmessage = resolve;
  socket.onerror = event => reject(event.error ?? new Error('The WebSocket failed.'));
});
process.exit();
