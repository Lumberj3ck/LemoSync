# LemoSync

A peer-to-peer chat app with end-to-end encryption. Messages are encrypted with ECDH + AES-GCM — the server never sees plaintext. Offline peers receive queued messages on reconnect.

## Stack

- **Frontend:** Vue 3 + Vite
- **Backend:** Node.js + Express + WebSocket
- **DB:** SQLite (via better-sqlite3)

## Run

**Backend**

```bash
npx tsx backend/server.ts
```

**Frontend** (in a separate terminal)

```bash
npm run dev
```

Open `http://localhost:5173` in multiple browser tabs or devices on the same network. Each tab gets a unique peer ID and can chat with any other connected peer.
