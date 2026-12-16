import { DurableObject } from "cloudflare:workers";
import html from "./index.html";

export default {
  fetch(req, env) {
    if (new URL(req.url).pathname === "/ws") {
      if (req.headers.get("Upgrade") !== "websocket") return new Response("Expected websocket", { status: 426 });
      return env.CHAT.get(env.CHAT.idFromName("main")).fetch(req);
    }
    return new Response(html, { headers: { "content-type": "text/html;charset=utf-8" } });
  }
};

const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, "0")).join("");
const random = () => hex(crypto.getRandomValues(new Uint8Array(24)));
async function hash(password, salt) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  return hex(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: enc.encode(salt), iterations: 100000 }, key, 256));
}

export class Chat extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    this.fails = new Map();
    this.sql.exec(`CREATE TABLE IF NOT EXISTS users(name TEXT PRIMARY KEY, salt TEXT, hash TEXT);
      CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, name TEXT, exp INTEGER);
      CREATE TABLE IF NOT EXISTS msgs(id INTEGER PRIMARY KEY, k TEXT, a TEXT, b TEXT, text TEXT, ts INTEGER);
      CREATE INDEX IF NOT EXISTS mk ON msgs(k, id);`);
    ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair("ping", "pong"));
  }
  rows(q, ...args) { return this.sql.exec(q, ...args).toArray(); }
  fetch() {
    const [client, server] = Object.values(new WebSocketPair());
    this.ctx.acceptWebSocket(server);
    return new Response(null, { status: 101, webSocket: client });
  }
  send(ws, data) { try { ws.send(JSON.stringify(data)); } catch {} }
  who(ws) { return ws.deserializeAttachment()?.name; }
  sockets(names) { return this.ctx.getWebSockets().filter(w => this.who(w) && (!names || names.includes(this.who(w)))); }
  presence(skip) {
    const online = [...new Set(this.sockets().filter(w => w !== skip).map(w => this.who(w)))];
    for (const w of this.sockets()) if (w !== skip) this.send(w, { t: "presence", online });
  }
  ready(ws, name, token) {
    ws.serializeAttachment({ name, token, times: [] });
    const chats = this.rows(`SELECT * FROM msgs WHERE id IN (SELECT MAX(id) FROM msgs WHERE k='general' OR a=? OR b=? GROUP BY k)`, name, name)
      .map(m => ({ peer: m.k === "general" ? "general" : m.a === name ? m.b : m.a, text: m.text, ts: m.ts }));
    this.send(ws, { t: "ready", me: name, token, chats });
    this.presence();
  }
  async webSocketMessage(ws, raw) {
    let m;
    try { m = JSON.parse(raw); } catch { return; }
    if (!m) return;
    const fail = text => this.send(ws, { t: "error", text });

    if (m.t === "register" || m.t === "login") {
      const name = String(m.u || "").toLowerCase().trim(), pass = String(m.p || "");
      if (!/^[a-z0-9_]{3,20}$/.test(name) || name === "general") return fail("Username: 3-20 letters, numbers or _");
      if (pass.length < 8 || pass.length > 100) return fail("Password needs at least 8 characters");
      const f = this.fails.get(name);
      if (f && f.n >= 5 && Date.now() - f.at < 300000) return fail("Too many tries. Wait 5 minutes.");
      if (m.t === "register") {
        const salt = random(), h = await hash(pass, salt);
        if (this.rows("SELECT 1 FROM users WHERE name=?", name).length) return fail("That username is taken");
        this.sql.exec("INSERT INTO users VALUES(?,?,?)", name, salt, h);
      } else {
        const u = this.rows("SELECT * FROM users WHERE name=?", name)[0];
        if (!u || await hash(pass, u.salt) !== u.hash) {
          this.fails.set(name, { n: f && Date.now() - f.at < 300000 ? f.n + 1 : 1, at: Date.now() });
          return fail("Wrong username or password");
        }
      }
      const token = random();
      this.sql.exec("INSERT INTO sessions VALUES(?,?,?)", token, name, Date.now() + 30 * 864e5);
      return this.ready(ws, name, token);
    }
    if (m.t === "resume") {
      const s = this.rows("SELECT * FROM sessions WHERE token=? AND exp>?", String(m.token), Date.now())[0];
      return s ? this.ready(ws, s.name, s.token) : this.send(ws, { t: "expired" });
    }

    const state = ws.deserializeAttachment();
    if (!state?.name) return;
    const me = state.name;
    if (m.t === "logout") {
      this.sql.exec("DELETE FROM sessions WHERE token=?", state.token);
      ws.serializeAttachment(null);
      this.send(ws, { t: "expired" });
      return this.presence();
    }
    if (m.t === "find") {
      const q = String(m.q || "").toLowerCase().slice(0, 20);
      const list = this.rows("SELECT name FROM users WHERE instr(name, ?) > 0 LIMIT 20", q).map(u => u.name);
      return this.send(ws, { t: "users", list });
    }
    const peer = String(m.peer);
    if (peer !== "general" && !this.rows("SELECT 1 FROM users WHERE name=?", peer).length) return;
    const k = peer === "general" ? "general" : [me, peer].sort().join("|");
    const to = peer === "general" ? null : [me, peer];

    if (m.t === "open") {
      const msgs = this.rows("SELECT id,a,text,ts FROM msgs WHERE k=? ORDER BY id DESC LIMIT 100", k).reverse();
      this.send(ws, { t: "history", peer, msgs });
    } else if (m.t === "typing") {
      for (const w of this.sockets(to)) if (this.who(w) !== me) this.send(w, { t: "typing", peer: to ? me : "general", from: me });
    } else if (m.t === "send") {
      const text = String(m.text || "").trim().slice(0, 2000);
      if (!text) return;
      const now = Date.now();
      state.times = state.times.filter(t => now - t < 10000);
      if (state.times.length >= 10) return fail("Slow down a little");
      state.times.push(now);
      ws.serializeAttachment(state);
      const id = this.rows("INSERT INTO msgs(k,a,b,text,ts) VALUES(?,?,?,?,?) RETURNING id", k, me, to ? peer : "", text, now)[0].id;
      for (const w of this.sockets(to))
        this.send(w, { t: "msg", peer: !to ? "general" : this.who(w) === me ? peer : me, msg: { id, a: me, text, ts: now } });
    }
  }
  webSocketClose(ws) { this.presence(ws); }
  webSocketError(ws) { this.presence(ws); }
}
