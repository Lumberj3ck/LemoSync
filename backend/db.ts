import Database from "better-sqlite3";
import type { StoredMessage } from "../shared/types.js";

const db = new Database("lemosync.db");

db.exec(`
  CREATE TABLE IF NOT EXISTS peers (
    name TEXT PRIMARY KEY,
    last_seen INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS pending_messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    to_peer TEXT NOT NULL,
    from_peer TEXT NOT NULL,
    nonce TEXT NOT NULL,
    data TEXT NOT NULL,
    queued_at INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS message_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    from_peer TEXT NOT NULL,
    to_peer TEXT NOT NULL,
    sent_at INTEGER NOT NULL
  );
`);

const stmts = {
	upsertPeer: db.prepare(`
    INSERT INTO peers (name, last_seen) VALUES (?, ?)
    ON CONFLICT(name) DO UPDATE SET last_seen = excluded.last_seen
  `),
	getPendingMessages: db.prepare(`
    SELECT nonce, data, from_peer AS "from" FROM pending_messages WHERE to_peer = ? ORDER BY queued_at ASC
  `),
	queueMessage: db.prepare(`
    INSERT INTO pending_messages (to_peer, from_peer, nonce, data, queued_at) VALUES (?, ?, ?, ?, ?)
  `),
	deletePendingMessages: db.prepare(
		`DELETE FROM pending_messages WHERE to_peer = ?`,
	),
	logMessage: db.prepare(
		`INSERT INTO message_log (from_peer, to_peer, sent_at) VALUES (?, ?, ?)`,
	),
};

export function touchPeer(name: string): void {
	stmts.upsertPeer.run(name, Date.now());
}

export function getPendingMessages(name: string): StoredMessage[] {
	return stmts.getPendingMessages.all(name) as StoredMessage[];
}

export function queueMessage(to: string, msg: StoredMessage): void {
	stmts.queueMessage.run(to, msg.from, msg.nonce, msg.data, Date.now());
}

export function flushPendingMessages(name: string): void {
	stmts.deletePendingMessages.run(name);
}

export function logMessage(from: string, to: string): void {
	stmts.logMessage.run(from, to, Date.now());
}
