/**
 * Standalone console entry point (`npm start`).
 *
 * Kept separate from `server/app.ts` so that importing the server as a library
 * — from the packaged binary dispatcher, the CLI or tests — never binds a port.
 * That removes any need for module-format-specific "was I run directly?" checks,
 * which differ between the ESM build and the CommonJS build used for packaging.
 */
import { startServer } from './server/app.js';

startServer();
