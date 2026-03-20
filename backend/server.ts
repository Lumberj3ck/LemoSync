import express from "express";
import { WebSocketServer } from "ws";
import http from "http";
import { webcrypto } from "crypto";
import type { WebSocket } from "ws";
import type { Client, Message, Response } from "../shared/types.js";

const app = express();
const server = http.createServer(app);
const wss = new WebSocketServer({ server });

function ErrorResponse(error_msg: string): Response {
	return { response: "error", data: error_msg };
}

const clients: Record<string, Client> = {};
const sockets: Record<string, WebSocket> = {};

wss.on("connection", (ws) => {
	let selfName: string | undefined = undefined;
	ws.on("message", async (data) => {
		try {
			var msg: Message = JSON.parse(data.toString());
		} catch (TypeError) {
			console.log("received invalid json");
			let resp = ErrorResponse("Invalid message, message must be valid json");
			ws.send(JSON.stringify(resp));
			return;
		}
		if (msg.action == undefined) {
			let resp = ErrorResponse("No action specified in message");
			ws.send(JSON.stringify(resp));
			return;
		}

		var action = msg["action"];
		switch (action) {
			case "handshake":
				if (msg.data?.peer_name == undefined || msg.data?.key == undefined || msg.data?.signing_key == undefined || msg.data?.signature == undefined) {
					let resp = ErrorResponse("Missing peer_name, key, signing_key, or signature fields");
					ws.send(JSON.stringify(resp));
					return;
				}
				let name = msg.data.peer_name;
				let pubKey = msg.data.key;
                console.log("handshake ",msg.data)

				const signingKeyBuffer = Uint8Array.from(atob(msg.data.signing_key), (c) => c.charCodeAt(0));
				const signatureBuffer = Uint8Array.from(atob(msg.data.signature), (c) => c.charCodeAt(0));
				const ecdhKeyBuffer = Uint8Array.from(atob(pubKey), (c) => c.charCodeAt(0));

				let signingPublicKey: webcrypto.CryptoKey;
				try {
					signingPublicKey = await webcrypto.subtle.importKey(
						"raw",
						signingKeyBuffer,
						{ name: "ECDSA", namedCurve: "P-256" },
						true,
						["verify"],
					);
				} catch {
					ws.send(JSON.stringify(ErrorResponse("Invalid signing key")));
					return;
				}

				const valid = await webcrypto.subtle.verify(
					{ name: "ECDSA", hash: "SHA-256" },
					signingPublicKey,
					signatureBuffer,
					ecdhKeyBuffer,
				);

				if (!valid) {
					ws.send(JSON.stringify(ErrorResponse("Invalid signature")));
					return;
				}
                console.log("valid sig handshake")

				clients[name] = { name: name, key: pubKey };
				sockets[name] = ws;
                console.log(clients)
				// remember it in clojure
				selfName = name;
				break;
			case "get_peers":
				const peersResp: Response = { response: "peers", data: clients };
				ws.send(JSON.stringify(peersResp));
				console.log("Resp with peers");
				break;
			case "peer-message":
				const to = msg.data?.to;
				if (to == undefined || sockets[to] == undefined) {
					ws.send(JSON.stringify(ErrorResponse("Recipient not found")));
					return;
				}
				const forward: Response = {
					response: "peer-message",
					data: { ...msg.data, from: selfName },
				};
				sockets[to].send(JSON.stringify(forward));
				break;
			default:
				break;
		}
	});
});

server.listen(3000);
