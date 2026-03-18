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

socket.addEventListener("open", (event) => {
    socket.send(
        `{"action": "handshake", "peer_name": "Alice", "key": "${publicKeyBase64}"}`
    )
    socket.send(`{"action": "get_peers"}"}`)
});

socket.addEventListener("message", (event) => {
    console.log("Message from server", event.data)
})

chatForm.addEventListener("submit", (event) => {
      event.preventDefault();
      "ask from the server pub key of recipient" 
      const data = new FormData(event.target as HTMLFormElement);
      const message = data.get("message") as string;
      socket.send(message);
    }
 )

