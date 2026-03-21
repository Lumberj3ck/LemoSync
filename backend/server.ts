import express from "express";
import { WebSocketServer } from "ws";
import http from "http";
import { webcrypto } from "crypto";
import type { WebSocket } from "ws";
import type { Client, Message, Response } from "../shared/types.js";
import {
	touchPeer,
	getPendingMessages,
	queueMessage,
	flushPendingMessages,
	logMessage,
} from "./db.js";

const app = express();
const server = http.createServer(app);
const wss = new WebSocketServer({ server });

function ErrorResponse(error_msg: string): Response {
	return { response: "error", data: error_msg };
}

const clients: Record<string, Client> = {};
const sockets: Record<string, WebSocket> = {};

function broadcastPeers() {
	const peersWithStatus: Record<string, Client> = {};
	for (const [uuid, client] of Object.entries(clients)) {
		peersWithStatus[uuid] = {
			...client,
			online: sockets[uuid]?.readyState === 1,
		};
	}
	const msg = JSON.stringify({
		response: "peers",
		data: peersWithStatus,
	} satisfies Response);
	for (const sock of Object.values(sockets)) {
		if (sock.readyState === 1) sock.send(msg);
	}
}

wss.on("connection", (ws) => {
	let selfName: string | undefined = undefined;
	ws.on("close", () => {
		if (selfName) {
			touchPeer(selfName);
			delete sockets[selfName];
			console.log(`Peer ${selfName} disconnected`);
			broadcastPeers();
		}
	});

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
				if (
					msg.data?.peer_name == undefined ||
					msg.data?.key == undefined ||
					msg.data?.signing_key == undefined ||
					msg.data?.signature == undefined
				) {
					let resp = ErrorResponse(
						"Missing peer_name, key, signing_key, or signature fields",
					);
					ws.send(JSON.stringify(resp));
					return;
				}
				let name = msg.data.peer_name;
				let pubKey = msg.data.key;
				console.log("handshake ", msg.data);

				const signingKeyBuffer = Uint8Array.from(
					atob(msg.data.signing_key),
					(c) => c.charCodeAt(0),
				);
				const signatureBuffer = Uint8Array.from(atob(msg.data.signature), (c) =>
					c.charCodeAt(0),
				);
				const ecdhKeyBuffer = Uint8Array.from(atob(pubKey), (c) =>
					c.charCodeAt(0),
				);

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
				console.log("valid sig handshake");

				clients[name] = { name: name, key: pubKey };
				sockets[name] = ws;
				selfName = name;
				touchPeer(name);
				console.log(clients);

				// broadcast updated peer list to everyone (including the new peer)
				broadcastPeers();

				// flush any messages queued while peer was offline
				const queued = getPendingMessages(name);
				if (queued.length) {
					for (const stored of queued) {
						const fwd: Response = { response: "peer-message", data: stored };
						ws.send(JSON.stringify(fwd));
					}
					flushPendingMessages(name);
					console.log(`Flushed ${queued.length} pending message(s) to ${name}`);
				}
				break;
			case "peer-message": {
				const to = msg.data?.to;
				if (to == undefined || clients[to] == undefined) {
					ws.send(JSON.stringify(ErrorResponse("Recipient not found")));
					return;
				}
				const payload = { ...msg.data, from: selfName };
				logMessage(selfName!, to);
				if (sockets[to]?.readyState === 1) {
					const forward: Response = { response: "peer-message", data: payload };
					sockets[to].send(JSON.stringify(forward));
				} else {
					queueMessage(to, {
						nonce: payload.nonce,
						data: payload.data,
						from: payload.from,
					});
					console.log(`Queued message for offline peer ${to}`);
				}
				break;
			}
			default:
				break;
		}
	});
});

server.listen(3000);
