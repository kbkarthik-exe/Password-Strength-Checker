'use strict';

const http = require('http');
const fs = require('fs');
const path = require('path');
const { checkPassword, generatePassword, MAX_LENGTH } = require('./checker');

const PORT = process.env.PORT || 3000;
const PUBLIC_DIR = path.join(__dirname, 'public');
const MAX_BODY_BYTES = 4096;

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon',
};

function sendJson(res, status, data) {
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store', // passwords and results are never cached
  });
  res.end(JSON.stringify(data));
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    let tooLarge = false;
    req.on('data', (chunk) => {
      if (tooLarge) return;
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        tooLarge = true;
        reject(Object.assign(new Error('Request is too large.'), { status: 413 }));
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (!tooLarge) resolve(Buffer.concat(chunks).toString('utf8'));
    });
    req.on('error', reject);
  });
}

async function handleApi(req, res, pathname) {
  try {
    if (pathname === '/api/check' && req.method === 'POST') {
      const body = JSON.parse(await readBody(req));
      if (typeof body.password !== 'string') {
        return sendJson(res, 400, { error: 'Send a JSON body like {"password": "..."}.' });
      }
      if (body.password.length > MAX_LENGTH) {
        return sendJson(res, 400, { error: `Passwords can be up to ${MAX_LENGTH} characters.` });
      }
      // The password is analysed in memory only. It is never logged or stored.
      return sendJson(res, 200, checkPassword(body.password));
    }

    if (pathname === '/api/generate' && req.method === 'GET') {
      return sendJson(res, 200, { password: generatePassword(16) });
    }

    return sendJson(res, 404, { error: 'Unknown API route.' });
  } catch (err) {
    const status = err.status || 400;
    const message = err instanceof SyntaxError ? 'Request body is not valid JSON.' : err.message;
    return sendJson(res, status, { error: message });
  }
}

function serveStatic(req, res, pathname) {
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    res.writeHead(405, { Allow: 'GET, HEAD' });
    return res.end();
  }

  const relative = pathname === '/' ? '/index.html' : pathname;
  const filePath = path.normalize(path.join(PUBLIC_DIR, relative));

  // Block paths like /../server.js
  if (!filePath.startsWith(PUBLIC_DIR + path.sep)) {
    res.writeHead(403);
    return res.end('Forbidden');
  }

  fs.readFile(filePath, (err, data) => {
    if (err) {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      return res.end('Not found');
    }
    const type = MIME_TYPES[path.extname(filePath)] || 'application/octet-stream';
    res.writeHead(200, { 'Content-Type': type });
    res.end(req.method === 'HEAD' ? undefined : data);
  });
}

const server = http.createServer((req, res) => {
  let pathname;
  try {
    pathname = decodeURIComponent(new URL(req.url, 'http://localhost').pathname);
  } catch {
    res.writeHead(400);
    return res.end('Bad request');
  }

  if (pathname.startsWith('/api/')) return handleApi(req, res, pathname);
  return serveStatic(req, res, pathname);
});

server.listen(PORT, () => {
  console.log(`Password Strength Checker running at http://localhost:${PORT}`);
});
