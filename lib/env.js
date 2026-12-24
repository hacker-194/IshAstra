// Loads the .env file next to server.js, whatever folder the command was started in.
// Variables that are already set win.
import fs from 'node:fs';

const envFile = new URL('../.env', import.meta.url);
try {
  process.loadEnvFile(envFile);
} catch {
  if (fs.existsSync(envFile)) console.warn('[Config] .env exists but cannot be read; only variables that are already set are used');
}
