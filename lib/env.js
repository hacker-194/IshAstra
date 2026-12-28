import fs from 'node:fs';

if (process.env.NODE_ENV !== 'test') {
  const envFile = new URL('../.env', import.meta.url);
  try {
    process.loadEnvFile(envFile);
  } catch {
    if (fs.existsSync(envFile)) console.warn('[Config] .env exists but cannot be read; only variables that are already set are used');
  }
}
