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
  <div class="app" :class="{ 'peer-selected': selectedPeer }">
    <!-- Sidebar -->
    <aside class="sidebar">
      <div class="sidebar-header">
        <span class="logo">LemoSync</span>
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
          <button class="back-btn" @click="selectedPeer = null">&#8592;</button>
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
