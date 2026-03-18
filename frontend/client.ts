import type { Client } from '../shared/types.js';

const chatForm = document.getElementById("chat") as HTMLFormElement;

const socket = new WebSocket("ws://localhost:3000");

// Generate RSA key pair
const keyPair: CryptoKeyPair = await crypto.subtle.generateKey(
  {
    name: "RSA-OAEP",
    modulusLength: 2048,
    publicExponent: new Uint8Array([1, 0, 1]),
    hash: "SHA-256",
  } as RsaHashedKeyGenParams,
  true, // extractable
  ["encrypt", "decrypt"]
);

// Export public key as base64
const publicKeyBuffer: ArrayBuffer = await crypto.subtle.exportKey("spki", keyPair.publicKey);
const publicKeyBase64 = btoa(String.fromCharCode(...new Uint8Array(publicKeyBuffer)));
console.log("Public Key:", `-----BEGIN PUBLIC KEY-----\n${publicKeyBase64}\n-----END PUBLIC KEY-----`);

// Export private key as base64
// const privateKeyBuffer = await crypto.subtle.exportKey("pkcs8", keyPair.privateKey);
// const privateKeyBase64 = btoa(String.fromCharCode(...new Uint8Array(privateKeyBuffer)));
// console.log("Private Key:", `-----BEGIN PRIVATE KEY-----\n${privateKeyBase64}\n-----END PRIVATE KEY-----`);

let peers: Record<string, Client> = {};

socket.addEventListener("open", (event) => {
    let uuid = crypto.randomUUID()
    socket.send(
        `{"action": "handshake", "peer_name": "${uuid}", "key": "${publicKeyBase64}"}`
    )
    socket.send(`{"action": "get_peers"}`)
});

socket.addEventListener("message", (event) => {
    let msg = JSON.parse(event.data)

    switch (msg.response) {
        case "peers":
            peers = JSON.parse(msg.data);
            console.log(peers)
            break;
        default:
            break;
    }

})

chatForm.addEventListener("submit", (event) => {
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

      socket.send(message);
    }
 )

