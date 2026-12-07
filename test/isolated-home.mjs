// Import before Wiretok: the contracts module resolves its default paths at load time.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const uiCraftCli = path.join(os.homedir(), '.gemini', 'config', 'skills', 'ui-craft', 'scripts', 'ui-craft.mjs');
// Preserve access to the installed browser binaries, not to the user's browser profile.
const browserDir = process.env.LOCALAPPDATA && path.join(process.env.LOCALAPPDATA, 'ms-playwright');
if (!process.env.PLAYWRIGHT_BROWSERS_PATH && browserDir && fs.existsSync(browserDir)) {
  process.env.PLAYWRIGHT_BROWSERS_PATH = browserDir;
}
export const sandbox = fs.mkdtempSync(path.join(path.dirname(fileURLToPath(import.meta.url)), '.wiretok-test-'));
const temp = path.join(sandbox, 'tmp');
fs.mkdirSync(temp);
for (const key of Object.keys(process.env)) {
  if (key.startsWith('WIRETOK_') || key === 'ANTIGRAVITY_SIDECAR_WEB_PORT') delete process.env[key];
}
export const realUserProfile = process.env.USERPROFILE;
Object.assign(process.env, {
  HOME: sandbox, USERPROFILE: sandbox,
  APPDATA: path.join(sandbox, 'roaming'), LOCALAPPDATA: path.join(sandbox, 'local'),
  XDG_DATA_HOME: path.join(sandbox, 'data'), XDG_CONFIG_HOME: path.join(sandbox, 'config'),
  TMP: temp, TEMP: temp, TMPDIR: temp,
  WIRETOK_DATA_DIR: path.join(sandbox, '.wiretok'),
});
process.once('exit', () => fs.rmSync(sandbox, { recursive: true, force: true, maxRetries: 5 }));

/** Parse JSON with an explicit contextual error instead of an unhandled boundary parse. */
export function parseJson(raw, label = 'JSON') {
  try {
    return JSON.parse(raw);
  } catch (err) {
    throw new Error(`Invalid ${label}: ${err.message}`, { cause: err });
  }
}
