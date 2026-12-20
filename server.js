#!/usr/bin/env node
// Chaos Couriers relay server - zero dependencies, Node >= 18.
//
// Rooms are keyed by the 6-digit lobby code. The host's game is the real
// authority; this server only forwards packets between the host and up to
// MAX_CLIENTS clients, so nobody needs to open or forward ports.
//
//   host   connects: ws(s)://<server>/relay?room=CODE&role=host
//   client connects: ws(s)://<server>/relay?room=CODE&role=client
//
// Control messages are text frames (relay -> game):
//   "H"     host room created            "E"  room code already in use (host)
//   "W<id>" client welcome, peer id      "N"  no lobby with that code
//   "J<id>" client joined (to host)      "F"  lobby full
//   "L<id>" client left (to host)        "K"  you were kicked (then close)
//   "X"     host closed the lobby (then close)
// Game -> relay text: "K<id>" (host kicks a client).
//
// Binary frames:
//   host   -> relay: [target][channel][mode][payload...]   target 0 = all clients
//   client -> relay: [channel][mode][payload...]
//   relay  -> host:   [from][channel][mode][payload...]
//   relay  -> client: [channel][mode][payload...]

"use strict";

const http = require("http");
const crypto = require("crypto");

const PORT = parseInt(process.env.PORT || "8787", 10);
const MAX_CLIENTS = 3; // host + 3 = 4 players
const MAX_FRAME = 256 * 1024;
const PING_MS = 25000;
const CLOSE_DELAY_MS = 250;
const WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/** room code -> { host: Conn, clients: Map<number, Conn> } */
const rooms = new Map();

class Conn {
  constructor(socket) {
    this.socket = socket;
    this.buf = Buffer.alloc(0);
    this.fragOpcode = 0;
    this.fragParts = [];
    this.dead = false;
    this.closing = false;
    this.room = "";
    this.isHost = false;
    this.clientId = 0;
    this.onText = null;
    this.onBinary = null;
    this.onClose = null;
  }

  sendFrame(opcode, payload) {
    if (this.dead || this.socket.destroyed || !this.socket.writable) return;
    const len = payload.length;
    let header;
    if (len < 126) {
      header = Buffer.alloc(2);
      header[1] = len;
    } else if (len < 65536) {
      header = Buffer.alloc(4);
      header[1] = 126;
      header.writeUInt16BE(len, 2);
    } else {
      header = Buffer.alloc(10);
      header[1] = 127;
      header.writeUInt32BE(0, 2);
      header.writeUInt32BE(len, 6);
    }
    header[0] = 0x80 | opcode;
    try {
      this.socket.write(Buffer.concat([header, payload]));
    } catch (e) {
      /* socket already gone */
    }
  }

  sendText(s) {
    this.sendFrame(0x1, Buffer.from(s, "utf8"));
  }

  sendBinary(b) {
    this.sendFrame(0x2, b);
  }

  // Send the close frame a little later: Godot's WebSocketPeer discards
  // unread messages when the close frame lands in the same poll as them.
  closeSoon(code, ms) {
    if (this.dead || this.closing) return;
    this.closing = true;
    setTimeout(() => this.close(code), ms || CLOSE_DELAY_MS);
  }

  close(code) {
    if (this.dead) return;
    const p = Buffer.alloc(2);
    p.writeUInt16BE(code || 1000, 0);
    this.sendFrame(0x8, p);
    this.dead = true;
    try {
      this.socket.end();
    } catch (e) {
      /* ignore */
    }
  }
}

function handleFrame(conn, fin, opcode, payload) {
  if (opcode === 0x8) {
    // close
    conn.close(1000);
    return;
  }
  if (opcode === 0x9) {
    // ping -> pong
    conn.sendFrame(0xa, payload);
    return;
  }
  if (opcode === 0xa) {
    return; // pong
  }
  if (opcode === 0x1 || opcode === 0x2 || opcode === 0x0) {
    if (opcode !== 0x0) {
      conn.fragOpcode = opcode;
      conn.fragParts = [];
    }
    if (payload.length) conn.fragParts.push(payload);
    if (!fin) return;
    const op = conn.fragOpcode;
    const data = conn.fragParts.length === 1 ? conn.fragParts[0] : Buffer.concat(conn.fragParts);
    conn.fragParts = [];
    conn.fragOpcode = 0;
    if (op === 0x1) {
      if (conn.onText) conn.onText(data.toString("utf8"));
    } else if (op === 0x2) {
      if (conn.onBinary) conn.onBinary(data);
    }
  }
}

function feed(conn, chunk) {
  if (conn.dead) return;
  conn.buf = conn.buf.length ? Buffer.concat([conn.buf, chunk]) : chunk;
  for (;;) {
    const b = conn.buf;
    if (b.length < 2) return;
    const fin = (b[0] & 0x80) !== 0;
    const opcode = b[0] & 0x0f;
    const masked = (b[1] & 0x80) !== 0;
    let len = b[1] & 0x7f;
    let off = 2;
    if (len === 126) {
      if (b.length < off + 2) return;
      len = b.readUInt16BE(off);
      off += 2;
    } else if (len === 127) {
      if (b.length < off + 8) return;
      const hi = b.readUInt32BE(off);
      const lo = b.readUInt32BE(off + 4);
      len = hi * 4294967296 + lo;
      off += 8;
    }
    if (len > MAX_FRAME) {
      conn.socket.destroy();
      return;
    }
    let mask = null;
    if (masked) {
      if (b.length < off + 4) return;
      mask = b.subarray(off, off + 4);
      off += 4;
    }
    if (b.length < off + len) return;
    let payload;
    if (mask) {
      payload = Buffer.allocUnsafe(len);
      for (let i = 0; i < len; i++) payload[i] = b[off + i] ^ mask[i & 3];
    } else {
      payload = Buffer.from(b.subarray(off, off + len));
    }
    conn.buf = b.subarray(off + len);
    handleFrame(conn, fin, opcode, payload);
    if (conn.dead || conn.socket.destroyed) return;
  }
}

function hostText(host, t) {
  if (t.length >= 2 && t[0] === "K") {
    const id = parseInt(t.slice(1), 10);
    const r = rooms.get(host.room);
    const c = r && r.clients.get(id);
    if (c) {
      c.sendText("K");
      c.closeSoon(1000);
    }
  }
}

function hostBinary(host, b) {
  if (b.length < 3) return;
  const r = rooms.get(host.room);
  if (!r) return;
  const target = b[0];
  const out = b.subarray(1); // [channel][mode][payload...]
  if (target === 0) {
    for (const c of r.clients.values()) c.sendBinary(out);
  } else {
    const c = r.clients.get(target);
    if (c) c.sendBinary(out);
  }
}

function clientBinary(client, b) {
  const r = rooms.get(client.room);
  if (!r || !r.host || r.host.dead) return;
  const out = Buffer.allocUnsafe(1 + b.length);
  out[0] = client.clientId;
  b.copy(out, 1);
  r.host.sendBinary(out);
}

function clientClosed(conn) {
  conn.dead = true;
  const r = rooms.get(conn.room);
  if (!r) return;
  if (r.clients.get(conn.clientId) === conn) {
    r.clients.delete(conn.clientId);
    if (r.host && !r.host.dead) r.host.sendText("L" + conn.clientId);
  }
}

function hostClosed(conn) {
  conn.dead = true;
  const r = rooms.get(conn.room);
  if (!r || r.host !== conn) return;
  rooms.delete(conn.room);
  for (const c of r.clients.values()) {
    c.sendText("X");
    c.closeSoon(1001);
  }
  r.clients.clear();
}

function setupRoom(conn, rawUrl) {
  let room = "";
  let role = "";
  try {
    const u = new URL(rawUrl, "http://localhost");
    room = (u.searchParams.get("room") || "").trim();
    role = u.searchParams.get("role") || "";
  } catch (e) {
    /* fall through to reject */
  }
  if (!/^\d{6}$/.test(room) || (role !== "host" && role !== "client")) {
    conn.sendText("E");
    conn.closeSoon(1008);
    return;
  }
  conn.room = room;
  if (role === "host") {
    if (rooms.has(room)) {
      conn.sendText("E");
      conn.closeSoon(1008);
      return;
    }
    conn.isHost = true;
    rooms.set(room, { host: conn, clients: new Map() });
    conn.onText = (t) => hostText(conn, t);
    conn.onBinary = (b) => hostBinary(conn, b);
    conn.onClose = () => hostClosed(conn);
    conn.sendText("H");
    return;
  }
  const r = rooms.get(room);
  if (!r || !r.host || r.host.dead) {
    conn.sendText("N");
    conn.closeSoon(1000);
    return;
  }
  let free = 0;
  for (let i = 2; i < 2 + MAX_CLIENTS; i++) {
    if (!r.clients.has(i)) {
      free = i;
      break;
    }
  }
  if (!free) {
    conn.sendText("F");
    conn.closeSoon(1000);
    return;
  }
  conn.isHost = false;
  conn.clientId = free;
  r.clients.set(free, conn);
  conn.onText = () => {};
  conn.onBinary = (b) => clientBinary(conn, b);
  conn.onClose = () => clientClosed(conn);
  conn.sendText("W" + free);
  r.host.sendText("J" + free);
}

const server = http.createServer((req, res) => {
  res.writeHead(200, { "content-type": "text/plain; charset=utf-8" });
  res.end("Chaos Couriers relay OK. Rooms: " + rooms.size + "\n");
});

server.on("upgrade", (req, socket, head) => {
  const key = req.headers["sec-websocket-key"];
  const upgrade = String(req.headers["upgrade"] || "").toLowerCase();
  if (!key || upgrade !== "websocket") {
    socket.destroy();
    return;
  }
  const accept = crypto.createHash("sha1").update(key + WS_GUID).digest("base64");
  socket.write(
    "HTTP/1.1 101 Switching Protocols\r\n" +
      "Upgrade: websocket\r\n" +
      "Connection: Upgrade\r\n" +
      "Sec-WebSocket-Accept: " + accept + "\r\n\r\n"
  );
  socket.setNoDelay(true);
  const conn = new Conn(socket);
  socket.on("data", (c) => feed(conn, c));
  socket.on("error", () => {});
  socket.on("close", () => {
    if (conn.onClose) conn.onClose();
  });
  socket.on("end", () => {
    try {
      socket.end();
    } catch (e) {
      /* ignore */
    }
  });
  setupRoom(conn, req.url || "/");
  if (head && head.length) feed(conn, head);
});

setInterval(() => {
  for (const r of rooms.values()) {
    if (r.host && !r.host.dead) r.host.sendFrame(0x9, Buffer.alloc(0));
    for (const c of r.clients.values()) c.sendFrame(0x9, Buffer.alloc(0));
  }
}, PING_MS);

server.listen(PORT, "0.0.0.0", () => {
  console.log("Chaos Couriers relay listening on port " + PORT);
});
