import express from 'express';
import { WebSocketServer } from 'ws';
import http from 'http';
import type { Client, Message, Response } from '../shared/types.js';

const app = express();
const server = http.createServer(app);
const wss = new WebSocketServer({ server });

function ErrorResponse(error_msg: string): Response{
    return {response: "error", data: error_msg}
}

const clients: Record<string, Client> = {}

wss.on('connection', (ws) => {
  ws.on('message', (data) => {
        try{
            var msg: Message = JSON.parse(data.toString())
        }catch (TypeError){
            console.log('received invalid json'); 
            let resp = ErrorResponse("Invalid message, message must be valid json" )
            ws.send(JSON.stringify(resp)) 
            return
        }
        if (msg.action == undefined) {
            let resp = ErrorResponse("No action specified in message")
            ws.send(JSON.stringify(resp)) 
            return
        }

        var action = msg["action"]
        switch (action) {
            case "handshake":
                if (msg.data?.peer_name == undefined || msg.data?.key == undefined){
                    let resp = ErrorResponse("Missing peer_name or key fields")
                    ws.send(JSON.stringify(resp))
                    return
                }
                let name = msg.data.peer_name
                let pubKey = msg.data.key
                clients[name] = {name: name, key: pubKey}
                break
            case "get_peers":
                const peersResp: Response = { response: "peers", data: clients }
                ws.send(JSON.stringify(peersResp))
                console.log("Resp with peers")
                break
            default:
                break;
        }
  });
});

server.listen(3000);
