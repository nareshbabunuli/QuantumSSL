import { defineConfig, loadEnv } from 'vite';
import react from '@vitejs/plugin-react';

function isAllowedTarget(raw, fallbackOrigin) {
  try {
    const u = new URL(raw);
    if (u.origin === fallbackOrigin) return true;
    if (u.protocol === 'https:' && (u.hostname.endsWith('.trycloudflare.com') || u.hostname.endsWith('.replanzo.com'))) return true;
    if (u.protocol === 'http:' && (u.hostname === 'localhost' || u.hostname === '127.0.0.1')) return true;
  } catch {}
  return false;
}

async function readBody(req) {
  const chunks = [];
  for await (const chunk of req) chunks.push(chunk);
  return chunks.length ? Buffer.concat(chunks) : undefined;
}

function vmProxyPlugin(defaultTarget) {
  let fallbackOrigin = '';
  try { fallbackOrigin = new URL(defaultTarget).origin; } catch {}

  const middleware = async (req, res, next) => {
    if (!req.url?.startsWith('/vm-api/')) return next();
    const target = String(req.headers['x-vm-target'] || defaultTarget).replace(/\/$/, '');
    if (!isAllowedTarget(target, fallbackOrigin)) {
      res.statusCode = 400;
      res.end('Disallowed VM target URL');
      return;
    }
    const upstream = target + req.url.slice('/vm-api'.length);
    try {
      const fetchOpts = { method: req.method, headers: {} };
      if (req.headers['content-type']) fetchOpts.headers['content-type'] = req.headers['content-type'];
      if (req.method !== 'GET' && req.method !== 'HEAD') {
        fetchOpts.body = await readBody(req);
      }
      const r = await fetch(upstream, fetchOpts);
      res.statusCode = r.status;
      res.setHeader('content-type', r.headers.get('content-type') || 'text/plain');
      res.end(Buffer.from(await r.arrayBuffer()));
    } catch (e) {
      res.statusCode = 502;
      res.end(`VM proxy error: ${e.message}`);
    }
  };

  return {
    name: 'vm-proxy',
    configureServer(server) { server.middlewares.use(middleware); },
    configurePreviewServer(server) { server.middlewares.use(middleware); },
  };
}

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), '');
  const vmTarget = (env.VITE_VM_BASE || 'https://api.replanzo.com').replace(/\/$/, '');

  return {
    plugins: [react(), vmProxyPlugin(vmTarget)],
    css: {
      postcss: { plugins: [] },
    },
  };
});
