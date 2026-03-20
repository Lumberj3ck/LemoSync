<script setup lang="ts">
import { ref, reactive, computed, onMounted, nextTick } from "vue";
import type { Client, Message, Response } from "../shared/types.js";

// ── Types ───────────────────────────────────────────────────────────────────

interface ChatMessage {
  from: "me" | string;
  text: string;
  ts: Date;
}

type Status = "connecting" | "connected" | "disconnected";

// ── State ────────────────────────────────────────────────────────────────────

const status = ref<Status>("connecting");
const myUuid = ref("");
const peers = reactive<Record<string, Client>>({});
const selectedPeer = ref<string | null>(null);
const chatHistory = reactive<Record<string, ChatMessage[]>>({});
const messageInput = ref("");
const messagesEl = ref<HTMLElement | null>(null);

// ── Chat persistence ──────────────────────────────────────────────────────────

function historyKey() {
  return `chat_history:${myUuid.value}`;
}

function loadHistory() {
  const raw = localStorage.getItem(historyKey());
  if (!raw) return;
  const parsed: Record<string, { from: string; text: string; ts: string }[]> = JSON.parse(raw);
  for (const [peer, msgs] of Object.entries(parsed)) {
    chatHistory[peer] = msgs.map((m) => ({ ...m, ts: new Date(m.ts) }));
  }
}

function saveHistory() {
  localStorage.setItem(historyKey(), JSON.stringify(chatHistory));
}

let keyPair: CryptoKeyPair;
let signingKeyPair: CryptoKeyPair;
let publicKeyBuffer: ArrayBuffer;
let socket: WebSocket;

// ── Crypto helpers ────────────────────────────────────────────────────────────

async function loadOrGenerateKeyPair(): Promise<CryptoKeyPair> {
  const stored = localStorage.getItem("ecdh_keypair");
  if (stored) {
    const { publicKeyJwk, privateKeyJwk } = JSON.parse(stored);
    const publicKey = await crypto.subtle.importKey(
      "jwk", publicKeyJwk, { name: "ECDH", namedCurve: "P-256" }, true, []
    );
    const privateKey = await crypto.subtle.importKey(
      "jwk", privateKeyJwk, { name: "ECDH", namedCurve: "P-256" }, true, ["deriveKey"]
    );
    return { publicKey, privateKey };
  }
  const kp = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveKey"]);
  localStorage.setItem("ecdh_keypair", JSON.stringify({
    publicKeyJwk: await crypto.subtle.exportKey("jwk", kp.publicKey),
    privateKeyJwk: await crypto.subtle.exportKey("jwk", kp.privateKey),
  }));
  return kp;
}

async function loadOrGenerateSigningKeyPair(): Promise<CryptoKeyPair> {
  const stored = localStorage.getItem("ecdsa_keypair");
  if (stored) {
    const { publicKeyJwk, privateKeyJwk } = JSON.parse(stored);
    const publicKey = await crypto.subtle.importKey(
      "jwk", publicKeyJwk, { name: "ECDSA", namedCurve: "P-256" }, true, ["verify"]
    );
    const privateKey = await crypto.subtle.importKey(
      "jwk", privateKeyJwk, { name: "ECDSA", namedCurve: "P-256" }, true, ["sign"]
    );
    return { publicKey, privateKey };
  }
  const kp = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  localStorage.setItem("ecdsa_keypair", JSON.stringify({
    publicKeyJwk: await crypto.subtle.exportKey("jwk", kp.publicKey),
    privateKeyJwk: await crypto.subtle.exportKey("jwk", kp.privateKey),
  }));
  return kp;
}

function toBase64(buf: ArrayBuffer | Uint8Array): string {
  return btoa(String.fromCharCode(...new Uint8Array(buf)));
}

function fromBase64(s: string): Uint8Array {
  return Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
}

async function deriveSharedKey(peerKeyBase64: string): Promise<CryptoKey> {
  const peerPublicKey = await crypto.subtle.importKey(
    "raw", fromBase64(peerKeyBase64), { name: "ECDH", namedCurve: "P-256" }, true, []
  );
  return crypto.subtle.deriveKey(
    { name: "ECDH", public: peerPublicKey },
    keyPair.privateKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

// ── WebSocket ─────────────────────────────────────────────────────────────────

function connect() {
  socket = new WebSocket("ws://localhost:3000");

  socket.addEventListener("open", async () => {
    status.value = "connected";

    const uuid = localStorage.getItem("peer_uuid") ?? (() => {
      const id = crypto.randomUUID();
      localStorage.setItem("peer_uuid", id);
      return id;
    })();
    myUuid.value = uuid;
    loadHistory();

    const signature = await crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      signingKeyPair.privateKey,
      publicKeyBuffer,
    );
    const signingPublicKeyBuffer = await crypto.subtle.exportKey("raw", signingKeyPair.publicKey);

    const handshake: Message = {
      action: "handshake",
      data: {
        peer_name: uuid,
        key: toBase64(publicKeyBuffer),
        signing_key: toBase64(signingPublicKeyBuffer),
        signature: toBase64(signature),
      },
    };
    socket.send(JSON.stringify(handshake));
  });

  socket.addEventListener("message", async (event) => {
    const msg: Response = JSON.parse(event.data);
    switch (msg.response) {
      case "peers":
        Object.keys(peers).forEach((k) => delete peers[k]);
        for (const [uuid, client] of Object.entries(msg.data as Record<string, Client>)) {
          if (uuid !== myUuid.value) peers[uuid] = client;
        }
        // if selected peer disappeared from list, keep them selected (they may be offline)
        break;

      case "peer-message": {
        const { nonce, data: ciphertext, from } = msg.data;
        const sender = peers[from];
        if (!sender) break;
        const sharedKey = await deriveSharedKey(sender.key);
        const plaintext = await crypto.subtle.decrypt(
          { name: "AES-GCM", iv: fromBase64(nonce) },
          sharedKey,
          fromBase64(ciphertext),
        );
        const text = new TextDecoder().decode(plaintext);
        if (!chatHistory[from]) chatHistory[from] = [];
        chatHistory[from].push({ from, text, ts: new Date() });
        saveHistory();
        scrollToBottom();
        break;
      }
    }
  });

  socket.addEventListener("close", () => {
    status.value = "disconnected";
  });

  socket.addEventListener("error", () => {
    status.value = "disconnected";
  });
}

// ── Actions ───────────────────────────────────────────────────────────────────

function selectPeer(uuid: string) {
  selectedPeer.value = uuid;
  if (!chatHistory[uuid]) chatHistory[uuid] = [];
  nextTick(scrollToBottom);
}

async function sendMessage() {
  const text = messageInput.value.trim();
  const peerUuid = selectedPeer.value;
  if (!text || !peerUuid) return;

  const peer = peers[peerUuid];
  if (!peer) return;

  const sharedKey = await deriveSharedKey(peer.key);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    sharedKey,
    new TextEncoder().encode(text),
  );

  const msg: Message = {
    action: "peer-message",
    data: { nonce: toBase64(iv), data: toBase64(ciphertext), to: peer.name },
  };
  socket.send(JSON.stringify(msg));

  if (!chatHistory[peerUuid]) chatHistory[peerUuid] = [];
  chatHistory[peerUuid].push({ from: "me", text, ts: new Date() });
  saveHistory();
  messageInput.value = "";
  nextTick(scrollToBottom);
}


function scrollToBottom() {
  if (messagesEl.value) {
    messagesEl.value.scrollTop = messagesEl.value.scrollHeight;
  }
}

// ── Init ──────────────────────────────────────────────────────────────────────

onMounted(async () => {
  keyPair = await loadOrGenerateKeyPair();
  signingKeyPair = await loadOrGenerateSigningKeyPair();
  publicKeyBuffer = await crypto.subtle.exportKey("raw", keyPair.publicKey);
  connect();
});

// ── Computed ──────────────────────────────────────────────────────────────────

const selectedMessages = computed(() =>
  selectedPeer.value ? (chatHistory[selectedPeer.value] ?? []) : []
);

const selectedPeerName = computed(() =>
  selectedPeer.value ? shortId(selectedPeer.value) : ""
);

function shortId(uuid: string) {
  return uuid.slice(0, 8) + "…";
}

function formatTime(d: Date) {
  return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
}
</script>

<template>
  <div class="app">
    <!-- Sidebar -->
    <aside class="sidebar">
      <div class="sidebar-header">
        <span class="logo">🍋 LemoSync</span>
        <span class="status" :class="status">{{ status }}</span>
      </div>

      <div class="my-id">
        <span class="label">My ID</span>
        <span class="uuid" :title="myUuid">{{ myUuid ? shortId(myUuid) : "…" }}</span>
      </div>

      <div class="peers-header">
        <span>Peers</span>
      </div>

      <ul class="peer-list">
        <li
          v-for="(client, uuid) in peers"
          :key="uuid"
          class="peer-item"
          :class="{ active: selectedPeer === uuid }"
          @click="selectPeer(uuid)"
        >
          <span class="peer-avatar">{{ shortId(uuid).charAt(0).toUpperCase() }}</span>
          <span class="peer-name" :title="uuid">{{ shortId(uuid) }}</span>
          <span class="online-dot" :class="client.online ? 'on' : 'off'" :title="client.online ? 'Online' : 'Offline'"></span>
        </li>
        <li v-if="Object.keys(peers).length === 0" class="no-peers">
          No peers connected
        </li>
      </ul>
    </aside>

    <!-- Main chat area -->
    <main class="chat-area">
      <template v-if="selectedPeer">
        <header class="chat-header">
          <span class="chat-peer-name">{{ selectedPeerName }}</span>
          <span class="chat-peer-full" :title="selectedPeer ?? ''">{{ selectedPeer }}</span>
          <span
            v-if="selectedPeer && peers[selectedPeer]"
            class="peer-status-badge"
            :class="peers[selectedPeer].online ? 'badge-on' : 'badge-off'"
          >{{ peers[selectedPeer].online ? "online" : "offline" }}</span>
          <span v-else-if="selectedPeer" class="peer-status-badge badge-off">offline</span>
        </header>

        <div class="messages" ref="messagesEl">
          <div
            v-for="(msg, i) in selectedMessages"
            :key="i"
            class="message"
            :class="msg.from === 'me' ? 'mine' : 'theirs'"
          >
            <div class="bubble">{{ msg.text }}</div>
            <div class="meta">{{ formatTime(msg.ts) }}</div>
          </div>
          <div v-if="selectedMessages.length === 0" class="empty-chat">
            No messages yet. Say hello!
          </div>
        </div>

        <form class="input-bar" @submit.prevent="sendMessage">
          <input
            v-model="messageInput"
            class="msg-input"
            placeholder="Type a message…"
            autocomplete="off"
          />
          <button type="submit" class="send-btn">Send</button>
        </form>
      </template>

      <div v-else class="no-chat">
        <p>Select a peer to start chatting</p>
        <p class="hint">Messages are end-to-end encrypted with ECDH + AES-GCM</p>
      </div>
    </main>
  </div>
</template>

<style>
* { box-sizing: border-box; margin: 0; padding: 0; }

body {
  font-family: system-ui, sans-serif;
  background: #0f0f11;
  color: #e2e2e6;
  height: 100vh;
  overflow: hidden;
}

#app { height: 100vh; }

.app {
  display: flex;
  height: 100vh;
}

/* ── Sidebar ── */
.sidebar {
  width: 260px;
  min-width: 200px;
  background: #18181b;
  border-right: 1px solid #27272a;
  display: flex;
  flex-direction: column;
}

.sidebar-header {
  padding: 16px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  border-bottom: 1px solid #27272a;
}

.logo { font-weight: 700; font-size: 1rem; letter-spacing: 0.01em; }

.status {
  font-size: 0.7rem;
  padding: 2px 8px;
  border-radius: 999px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.05em;
}
.status.connected    { background: #14532d; color: #4ade80; }
.status.connecting   { background: #713f12; color: #fbbf24; }
.status.disconnected { background: #450a0a; color: #f87171; }

.my-id {
  padding: 12px 16px;
  border-bottom: 1px solid #27272a;
  display: flex;
  flex-direction: column;
  gap: 2px;
}
.my-id .label { font-size: 0.65rem; color: #71717a; text-transform: uppercase; letter-spacing: 0.08em; }
.my-id .uuid  { font-size: 0.8rem; color: #a1a1aa; font-family: monospace; }

.peers-header {
  padding: 10px 16px 6px;
  font-size: 0.7rem;
  text-transform: uppercase;
  letter-spacing: 0.08em;
  color: #71717a;
  display: flex;
  align-items: center;
  justify-content: space-between;
}


.peer-list {
  list-style: none;
  flex: 1;
  overflow-y: auto;
  padding: 4px 0;
}

.peer-item {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 10px 16px;
  cursor: pointer;
  border-radius: 6px;
  margin: 0 6px;
  transition: background 0.1s;
  position: relative;
}
.peer-item:hover   { background: #27272a; }
.peer-item.active  { background: #3f3f46; }

.peer-avatar {
  width: 32px;
  height: 32px;
  border-radius: 50%;
  background: #3f3f46;
  display: flex;
  align-items: center;
  justify-content: center;
  font-size: 0.85rem;
  font-weight: 600;
  flex-shrink: 0;
}

.peer-name { font-size: 0.85rem; font-family: monospace; flex: 1; }

.online-dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  flex-shrink: 0;
  margin-left: auto;
}
.online-dot.on  { background: #4ade80; }
.online-dot.off { background: #52525b; }

.no-peers {
  padding: 16px;
  color: #52525b;
  font-size: 0.82rem;
  text-align: center;
}

/* ── Chat area ── */
.chat-area {
  flex: 1;
  display: flex;
  flex-direction: column;
  overflow: hidden;
}

.chat-header {
  padding: 14px 20px;
  border-bottom: 1px solid #27272a;
  display: flex;
  align-items: center;
  gap: 10px;
}

.peer-status-badge {
  font-size: 0.68rem;
  padding: 2px 8px;
  border-radius: 999px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  margin-left: auto;
}
.badge-on  { background: #14532d; color: #4ade80; }
.badge-off { background: #3f3f46; color: #71717a; }
.chat-peer-name { font-weight: 600; font-family: monospace; font-size: 1rem; }
.chat-peer-full { font-size: 0.72rem; color: #52525b; font-family: monospace; }

.messages {
  flex: 1;
  overflow-y: auto;
  padding: 20px;
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.message {
  display: flex;
  flex-direction: column;
  max-width: 70%;
}
.message.mine   { align-self: flex-end; align-items: flex-end; }
.message.theirs { align-self: flex-start; align-items: flex-start; }

.bubble {
  padding: 8px 14px;
  border-radius: 16px;
  font-size: 0.9rem;
  line-height: 1.4;
  word-break: break-word;
}
.mine .bubble   { background: #2563eb; color: #fff; border-bottom-right-radius: 4px; }
.theirs .bubble { background: #27272a; color: #e4e4e7; border-bottom-left-radius: 4px; }

.meta { font-size: 0.65rem; color: #52525b; margin-top: 2px; padding: 0 4px; }

.empty-chat {
  color: #52525b;
  font-size: 0.85rem;
  text-align: center;
  margin: auto;
}

/* ── Input bar ── */
.input-bar {
  padding: 14px 20px;
  border-top: 1px solid #27272a;
  display: flex;
  gap: 10px;
}

.msg-input {
  flex: 1;
  background: #27272a;
  border: 1px solid #3f3f46;
  border-radius: 8px;
  color: #e4e4e7;
  padding: 8px 14px;
  font-size: 0.9rem;
  outline: none;
  transition: border-color 0.15s;
}
.msg-input:focus { border-color: #2563eb; }
.msg-input::placeholder { color: #52525b; }

.send-btn {
  background: #2563eb;
  color: #fff;
  border: none;
  border-radius: 8px;
  padding: 8px 18px;
  font-size: 0.9rem;
  font-weight: 600;
  cursor: pointer;
  transition: background 0.15s;
}
.send-btn:hover { background: #1d4ed8; }

/* ── Empty state ── */
.no-chat {
  flex: 1;
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  gap: 8px;
  color: #52525b;
}
.no-chat p { font-size: 0.95rem; }
.no-chat .hint { font-size: 0.78rem; }

/* ── Scrollbar ── */
::-webkit-scrollbar { width: 6px; }
::-webkit-scrollbar-track { background: transparent; }
::-webkit-scrollbar-thumb { background: #3f3f46; border-radius: 3px; }
</style>
