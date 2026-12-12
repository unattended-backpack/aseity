// node server.mjs <dir> <port>: serve <dir> cross-origin isolated (shared memory needs it), print each line the page
// POSTs to /log, and exit after a line DONE (0) or one starting with "error" (1).
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { extname, join } from 'node:path';

const [root, port] = [process.argv[2], +process.argv[3]];
const types = { '.html': 'text/html', '.js': 'text/javascript', '.wasm': 'application/wasm' };
const isolated = { 'Cross-Origin-Opener-Policy': 'same-origin', 'Cross-Origin-Embedder-Policy': 'require-corp', 'Cache-Control': 'no-store' };
createServer(async (req, res) => {
  if (req.method === 'POST') {
    let line = '';
    for await (const chunk of req) line += chunk;
    console.log(line);
    res.writeHead(204, isolated).end();
    if (line === 'DONE' || line.startsWith('error')) setTimeout(() => process.exit(line === 'DONE' ? 0 : 1), 200);
    return;
  }
  const path = join(root, new URL(req.url, 'http://page').pathname.replace(/\/$/, '/index.html'));
  try {
    const body = await readFile(path);
    res.writeHead(200, { ...isolated, 'Content-Type': types[extname(path)] ?? 'application/octet-stream' }).end(body);
  } catch {
    res.writeHead(404, isolated).end();
  }
}).listen(port, '127.0.0.1');
