import { analyzeThreat } from "../client/src/threatEngine";
import { createHistoryStore } from "../client/src/lib/historyStore";
import { createFileBackend } from "../client/src/lib/fileBackend";

const [file, id, n] = process.argv.slice(2);
const store = createHistoryStore(createFileBackend({ path: file }));
for (let i = 0; i < Number(n); i++) store.save(analyzeThreat(`w${id}-${i}`), `w${id}-${i}`);
