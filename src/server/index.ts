import { buildApp } from './app.js';

const PORT = Number.parseInt(process.env['PORT'] ?? '8080', 10);
const HOST = process.env['HOST'] ?? '0.0.0.0';

async function main(): Promise<void> {
  const { app } = await buildApp();

  const shutdown = async (signal: string) => {
    console.log(`[verdis] Received ${signal}, shutting down cleanly...`);
    await app.close();
    process.exit(0);
  };

  process.on('SIGINT', () => void shutdown('SIGINT'));
  process.on('SIGTERM', () => void shutdown('SIGTERM'));

  await app.listen({ port: PORT, host: HOST });
  console.log(`[verdis] Mission Control listening on http://${HOST}:${PORT}`);
}

main().catch((err) => {
  console.error('[verdis] Fatal startup error:', err);
  process.exit(1);
});
