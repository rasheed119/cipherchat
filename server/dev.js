// Local development: uses MONGODB_URI if set, otherwise starts a throwaway
// in-memory MongoDB (mongodb-memory-server, a dev dependency).
import { start } from './server.js';

let uri = process.env.MONGODB_URI;
if (!uri) {
  const { MongoMemoryServer } = await import('mongodb-memory-server');
  const mongo = await MongoMemoryServer.create();
  uri = mongo.getUri();
  console.log('Using an in-memory MongoDB (data is lost on exit)');
  process.on('SIGINT', async () => { await mongo.stop(); process.exit(0); });
}
await start({ mongoUri: uri });
