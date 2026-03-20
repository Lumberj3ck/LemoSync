import type { Client, Message, Response } from '../shared/types.js';

const chatForm = document.getElementById("chat") as HTMLFormElement;

// Generate ECDH key pair
const keyPair: CryptoKeyPair = await crypto.subtle.generateKey(
  { name: "ECDH", namedCurve: "P-256" },
  true,
  ["deriveKey"]
);

// Export public key as base64
const publicKeyBuffer: ArrayBuffer = await crypto.subtle.exportKey("raw", keyPair.publicKey);
const publicKeyBase64 = btoa(String.fromCharCode(...new Uint8Array(publicKeyBuffer)));
console.log("Public Key:", `-----BEGIN PUBLIC KEY-----\n${publicKeyBase64}\n-----END PUBLIC KEY-----`);


let peers: Record<string, Client> = {};

const socket = new WebSocket("ws://localhost:3000");

socket.addEventListener("open", (event) => {
    let uuid = crypto.randomUUID()
    const handshake: Message = { action: "handshake", data: { peer_name: uuid, key: publicKeyBase64 } }
    socket.send(JSON.stringify(handshake))
    const getPeers: Message = { action: "get_peers", data: null }
    socket.send(JSON.stringify(getPeers))
});

socket.addEventListener("message", async (event) => {
    console.log("hellO")
    const msg: Response = JSON.parse(event.data)

    console.log("received message", msg)
    switch (msg.response) {
        case "peers":
            peers = msg.data;
            console.log(peers)
            break;
        case "peer-message":
            const { nonce, data: ciphertext, to, from } = msg.data
            const sender = peers[from]
            if (sender == undefined) break

            const senderKeyBuffer = Uint8Array.from(atob(sender.key), c => c.charCodeAt(0))
            const senderPublicKey = await crypto.subtle.importKey(
                "raw",
                senderKeyBuffer,
                { name: "ECDH", namedCurve: "P-256" },
                true,
                []
            )
            const sharedKey = await crypto.subtle.deriveKey(
                { name: "ECDH", public: senderPublicKey },
                keyPair.privateKey,
                { name: "AES-GCM", length: 256 },
                false,
                ["encrypt", "decrypt"]
            )
            const iv = Uint8Array.from(atob(nonce), c => c.charCodeAt(0))
            const plaintext = await crypto.subtle.decrypt(
                { name: "AES-GCM", iv },
                sharedKey,
                Uint8Array.from(atob(ciphertext), c => c.charCodeAt(0))
            )
            console.log("Message from", from, ":", new TextDecoder().decode(plaintext))
            break
        default:
            break;
    }
})

chatForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      "ask from the server pub key of recipient" 
      const data = new FormData(event.target as HTMLFormElement);
      const message = data.get("message") as string;
      const peer_name = data.get("peer") as string;

      const peer = peers[peer_name]
      if (peer == undefined){
          alert("No such peer")
          return
      } 

      const otherPublicKeyBuffer = Uint8Array.from(atob(peer.key), c => c.charCodeAt(0));
      const peerPublicKey = await crypto.subtle.importKey(
          "raw",
          otherPublicKeyBuffer,
          { name: "ECDH", namedCurve: "P-256" },
          true,
          []  // no usages — it's just used in deriveKey
      );

      const sharedKey = await crypto.subtle.deriveKey(
          { name: "ECDH", public: peerPublicKey},
          keyPair.privateKey,
          { name: "AES-GCM", length: 256 },
          false,
          ["encrypt", "decrypt"]
      );

      const iv = crypto.getRandomValues(new Uint8Array(12));
      const ciphertext = await crypto.subtle.encrypt(
          { name: "AES-GCM", iv },
          sharedKey,
          new TextEncoder().encode(message)
      );

      const ivBase64 = btoa(String.fromCharCode(...iv));
      const ciphertextBase64 = btoa(String.fromCharCode(...new Uint8Array(ciphertext)));
      let resp: Message = {action: "peer-message", data: {nonce: ivBase64, data: ciphertextBase64, to: peer.name}}
      socket.send(JSON.stringify(resp));
    }
 )

