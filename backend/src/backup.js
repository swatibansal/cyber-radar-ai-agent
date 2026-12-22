// Consistent online backup of the current mode's database: npm run backup
import path from 'node:path';
import { loadConfig } from './config.js';
import { openStore } from './store.js';

const config = loadConfig();
const target = path.join(path.dirname(config.dbPath), `backup-${config.mode}-${new Date().toISOString().replace(/[:.]/g, '-')}.db`);
const store = openStore(config.dbPath);
store.backup(target);
store.close();
console.log(`Backup written to ${target}. Restore: stop the backend and replace ${config.dbPath} with it.`);
