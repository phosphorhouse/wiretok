import { sandbox } from './isolated-home.mjs';
import fs from 'node:fs';
import path from 'node:path';
import { startServer } from '../src/server/server.mjs';

export async function withV03Context(check, run) {
  const root = fs.mkdtempSync(path.join(sandbox, 'v03-'));
  async function withServer(fn) {
    const dbPath = path.join(fs.mkdtempSync(path.join(root, 'server-')), 'wiretok.sqlite');
    const server = await startServer({ port: 0, dbPath, enableSyncLoop: false, quiet: true });
    try {
      await fn({ server, db: server.db, dbPath, url: 'http://127.0.0.1:' + server.ports[0] });
    } finally {
      await server.close();
    }
  }
  try {
    await run({ check, root, withServer });
  } finally {
    fs.rmSync(root, { recursive: true, force: true, maxRetries: 5 });
  }
}
