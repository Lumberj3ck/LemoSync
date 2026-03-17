import express from 'express';
import { WebSocketServer } from 'ws';
import http from 'http';

const app = express();
const server = http.createServer(app);
const wss = new WebSocketServer({ server });

wss.on('connection', (ws) => {
  ws.on('message', (data) => {
        console.log('received:', data.toString()); 
        ws.send(data.toString())
  });
  ws.send('Hello!');
});

server.listen(3000);
