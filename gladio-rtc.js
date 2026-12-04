/* Gladio Mori port - browser-to-browser networking for the Mirror transport (WebRtcTransport.cs via Plugins/WebGL/WebRtcBridge.jslib).
 *
 * One browser is the host (it runs the match); the others join it by room code.
 *  - Default: WebRTC data channels. Only the first handshake (SDP offer/answer + ICE candidates) uses the free public service ntfy.sh,
 *    encrypted with a key derived from the room code and published under a hashed topic - the same scheme as the bonerooms port.
 *    Two tabs on one computer also find each other through BroadcastChannel. Game traffic then flows directly between the browsers.
 *  - Optional: if window.GLADIO_RELAY is a wss:// address (relay-config.json or ?relay=), packets go through that relay instead
 *    (see relay/relay.mjs) - for networks that block direct connections.
 * Events are queued for the C# side: kind 1 connected(id)  2 data(id)  3 disconnected(id)  4 client connect failed  5 host ready  6 host failed
 */
(function () {
  'use strict';
  var NTFY = 'https://ntfy.sh/';
  var ICE = { iceServers: [{ urls: 'stun:stun.l.google.com:19302' }, { urls: 'stun:stun1.l.google.com:19302' }, { urls: 'stun:stun.cloudflare.com:3478' }] };
  var MAX_MSG = 262144, MAX_QUEUE = 1024, MAX_BYTES = 8388608;
  var enc = new TextEncoder(), dec = new TextDecoder();

  var S = null; // current session

  function newSession(mode) {
    if (S) shutdown();
    S = { mode: mode, queue: [], bytes: 0, conns: {}, next: 1, client: null, pc: null, dc: null, signal: null, ws: null, opened: false, failed: false, timer: 0, peers: {} };
    return S;
  }
  function push(s, e) { if (S === s) s.queue.push(e); }
  function pushData(s, id, u8) {
    if (u8.length > MAX_MSG || s.bytes + u8.length > MAX_BYTES || s.queue.length >= MAX_QUEUE) return false;
    s.bytes += u8.length; push(s, { kind: 2, id: id, data: u8 }); return true;
  }
  function toU8(d) {
    if (d instanceof ArrayBuffer) return new Uint8Array(d);
    if (ArrayBuffer.isView(d)) return new Uint8Array(d.buffer.slice(d.byteOffset, d.byteOffset + d.byteLength));
    return null;
  }

  // ---------- encrypted signaling over ntfy.sh (+ BroadcastChannel for same-computer tabs) ----------
  function hex(buf) { return Array.prototype.map.call(new Uint8Array(buf), function (b) { return ('0' + b.toString(16)).slice(-2); }).join(''); }
  function b64(bytes) { var s = ''; bytes = new Uint8Array(bytes); for (var i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]); return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); }
  function unb64(str) { str = str.replace(/-/g, '+').replace(/_/g, '/'); while (str.length % 4) str += '='; var s = atob(str), out = new Uint8Array(s.length); for (var i = 0; i < s.length; i++) out[i] = s.charCodeAt(i); return out; }
  function randomId() { var b = new Uint8Array(8); crypto.getRandomValues(b); return hex(b); }
  async function topicFor(code) { return 'gm' + hex(await crypto.subtle.digest('SHA-256', enc.encode('gladiomori-topic:' + code))).slice(0, 32); }
  async function keyFor(code) {
    var base = await crypto.subtle.importKey('raw', enc.encode('gladiomori:' + code), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey({ name: 'PBKDF2', salt: enc.encode('gladiomori-salt-v1'), iterations: 100000, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  }
  async function seal(key, obj) {
    var iv = crypto.getRandomValues(new Uint8Array(12));
    var ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv }, key, enc.encode(JSON.stringify(obj)));
    var all = new Uint8Array(12 + ct.byteLength); all.set(iv, 0); all.set(new Uint8Array(ct), 12);
    return b64(all);
  }
  async function unseal(key, text) {
    var all = unb64(text);
    return JSON.parse(dec.decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: all.slice(0, 12) }, key, all.slice(12))));
  }

  function Signal(code) { this.code = code; this.seen = {}; this.handler = null; this.es = null; this.bc = null; }
  Signal.prototype.start = async function (handler) {
    var self = this;
    this.handler = handler; this.topic = await topicFor(this.code); this.key = await keyFor(this.code);
    async function receive(text) {
      var msg; try { msg = await unseal(self.key, text); } catch (e) { return; }
      if (!msg || !msg.id || self.seen[msg.id]) return;
      self.seen[msg.id] = 1;
      if (Date.now() - msg.ts > 60000) return;
      self.handler(msg);
    }
    if (window.BroadcastChannel) { this.bc = new BroadcastChannel('gladiomori-' + this.topic); this.bc.onmessage = function (e) { receive(e.data); }; }
    try {
      this.es = new EventSource(NTFY + this.topic + '/sse?since=20s');
      this.es.onmessage = function (e) { try { var m = JSON.parse(e.data); if (m.event === 'message') receive(m.message); } catch (err) { /* ignore */ } };
    } catch (e) { /* ntfy unreachable: same-computer tabs still work */ }
  };
  Signal.prototype.send = async function (kind, to, extra) {
    var msg = Object.assign({ id: randomId(), ts: Date.now(), kind: kind, to: to }, extra || {});
    var text = await seal(this.key, msg);
    if (this.bc) this.bc.postMessage(text);
    fetch(NTFY + this.topic, { method: 'POST', body: text }).catch(function () { /* offline or blocked */ });
  };
  Signal.prototype.stop = function () { if (this.es) this.es.close(); if (this.bc) this.bc.close(); };

  // ---------- WebRTC host ----------
  function hostRtc(s, code) {
    var signal = new Signal(code); s.signal = signal;
    function addCand(p, cand) { if (p.pc.remoteDescription) p.pc.addIceCandidate(cand).catch(function () {}); else p.queued.push(cand); }
    signal.start(async function (msg) {
      if (msg.to !== 'host' || S !== s) return;
      if (msg.kind === 'offer') {
        if (s.peers[msg.from]) return;
        var pc = new RTCPeerConnection(ICE), p = { pc: pc, queued: [] };
        s.peers[msg.from] = p;
        pc.onicecandidate = function (e) { if (e.candidate) signal.send('cand', msg.from, { from: 'host', cand: e.candidate }); };
        pc.ondatachannel = function (e) {
          var dc = e.channel; dc.binaryType = 'arraybuffer';
          var id = 0;
          function ready() {
            if (id) return;
            id = s.next++; s.conns[id] = { dc: dc, pc: pc };
            push(s, { kind: 1, id: id });
          }
          dc.onopen = ready;
          dc.onmessage = function (ev) { var u = toU8(ev.data); if (u) pushData(s, id, u); };
          dc.onclose = function () { if (id && s.conns[id]) { delete s.conns[id]; push(s, { kind: 3, id: id }); } };
          if (dc.readyState === 'open') ready();
        };
        pc.onconnectionstatechange = function () { if (pc.connectionState === 'failed') { try { pc.close(); } catch (e) { /* ignore */ } } };
        await pc.setRemoteDescription(msg.sdp);
        p.queued.splice(0).forEach(function (c) { pc.addIceCandidate(c).catch(function () {}); });
        var answer = await pc.createAnswer();
        await pc.setLocalDescription(answer);
        signal.send('answer', msg.from, { from: 'host', sdp: pc.localDescription });
      } else if (msg.kind === 'cand') {
        var peer = s.peers[msg.from]; if (peer) addCand(peer, msg.cand);
      }
    }).then(function () { push(s, { kind: 5 }); }).catch(function (e) { push(s, { kind: 6, text: String(e) }); });
  }

  // ---------- WebRTC client ----------
  function joinRtc(s, code) {
    var signal = new Signal(code), sid = randomId(), queued = [];
    s.signal = signal;
    function fail(text) { if (s.failed) return; s.failed = true; clearTimeout(s.timer); push(s, { kind: 4, text: text }); }
    var pc, dc;
    try { pc = new RTCPeerConnection(ICE); dc = pc.createDataChannel('gm', { ordered: true }); } catch (e) { fail('WebRTC is not available in this browser'); return; }
    s.pc = pc; s.dc = dc; dc.binaryType = 'arraybuffer';
    s.timer = setTimeout(function () { if (!s.opened) fail('The host did not answer. Check the code, that the host is online, and your connection.'); }, 25000);
    dc.onopen = function () { s.opened = true; clearTimeout(s.timer); signal.stop(); push(s, { kind: 1, id: 0 }); };
    dc.onmessage = function (ev) { var u = toU8(ev.data); if (u) pushData(s, 0, u); };
    dc.onclose = function () { if (s.opened) { s.opened = false; push(s, { kind: 3, id: 0 }); } else fail('The connection closed before it opened.'); };
    pc.onicecandidate = function (e) { if (e.candidate) signal.send('cand', 'host', { from: sid, cand: e.candidate }); };
    pc.onconnectionstatechange = function () { if (pc.connectionState === 'failed') { if (s.opened) { s.opened = false; push(s, { kind: 3, id: 0 }); } else fail('Direct connection failed - this network blocks peer-to-peer connections.'); } };
    signal.start(async function (msg) {
      if (msg.to !== sid) return;
      if (msg.kind === 'answer') {
        await pc.setRemoteDescription(msg.sdp);
        queued.splice(0).forEach(function (c) { pc.addIceCandidate(c).catch(function () {}); });
      } else if (msg.kind === 'cand') {
        if (pc.remoteDescription) pc.addIceCandidate(msg.cand).catch(function () {}); else queued.push(msg.cand);
      }
    }).then(async function () {
      await new Promise(function (r) { setTimeout(r, 300); }); // let the subscription settle before the offer goes out
      var offer = await pc.createOffer();
      await pc.setLocalDescription(offer);
      signal.send('offer', 'host', { from: sid, sdp: pc.localDescription });
    }).catch(function (e) { fail(String(e)); });
  }

  // ---------- relay mode (wss relay, frames [kind u8][id u32 LE][payload]) ----------
  function hostRelay(s, relay, code) {
    try { s.ws = new WebSocket(relay.replace(/\/$/, '') + '/r/' + code + '?role=host'); } catch (e) { push(s, { kind: 6, text: String(e) }); return; }
    s.ws.binaryType = 'arraybuffer';
    s.ws.onmessage = function (ev) {
      var u = new Uint8Array(ev.data); if (u.length < 5) return;
      var kind = u[0], id = new DataView(u.buffer, u.byteOffset).getUint32(1, true);
      if (kind === 0) { s.opened = true; push(s, { kind: 5 }); }
      else if (kind === 1) { s.conns[id] = true; push(s, { kind: 1, id: id }); }
      else if (kind === 3) { delete s.conns[id]; push(s, { kind: 3, id: id }); }
      else if (kind === 2) pushData(s, id, new Uint8Array(u.subarray(5)));
    };
    s.ws.onclose = function (ev) {
      if (!s.opened) push(s, { kind: 6, text: ev.code === 4409 ? 'That room code is already in use' : (ev.code === 4429 ? 'The relay is busy, try again' : 'Could not reach the relay server') });
      else { for (var k in s.conns) push(s, { kind: 3, id: Number(k) }); s.conns = {}; }
    };
    s.ws.onerror = function () {};
  }
  function joinRelay(s, relay, code) {
    function fail(text) { if (s.failed) return; s.failed = true; clearTimeout(s.timer); push(s, { kind: 4, text: text }); }
    try { s.ws = new WebSocket(relay.replace(/\/$/, '') + '/r/' + code + '?role=client'); } catch (e) { fail(String(e)); return; }
    s.ws.binaryType = 'arraybuffer';
    s.timer = setTimeout(function () { if (!s.opened) fail('The relay server did not answer. Check your connection and try again.'); }, 30000);
    s.ws.onopen = function () { s.opened = true; clearTimeout(s.timer); push(s, { kind: 1, id: 0 }); };
    s.ws.onmessage = function (ev) { var u = new Uint8Array(ev.data); if (u.length === 0) return; pushData(s, 0, u); };
    s.ws.onclose = function (ev) {
      if (s.opened) { s.opened = false; push(s, { kind: 3, id: 0 }); }
      else fail(ev.code === 4404 ? 'There is no lobby with that code.' : (ev.code === 4408 ? 'That lobby is full.' : (ev.code === 4429 ? 'The relay is busy, try again.' : 'Could not reach the relay server.')));
    };
    s.ws.onerror = function () {};
  }

  // ---------- API used by the jslib ----------
  function host(code) {
    window.GladioRtcLastHostCode = code;
    var s = newSession('host'), relay = window.GLADIO_RELAY || '';
    if (relay) hostRelay(s, relay, code); else hostRtc(s, code);
  }
  function join(code) {
    var s = newSession('client'), relay = window.GLADIO_RELAY || '';
    if (relay) joinRelay(s, relay, code); else joinRtc(s, code);
  }
  function send(id, u8) {
    var s = S; if (!s || u8.length > MAX_MSG) return 1;
    if (s.ws) {
      if (s.ws.readyState !== 1 || s.ws.bufferedAmount > MAX_BYTES) return 1;
      if (s.mode === 'host') { var f = new Uint8Array(5 + u8.length); f[0] = 2; new DataView(f.buffer).setUint32(1, id, true); f.set(u8, 5); s.ws.send(f); }
      else s.ws.send(u8);
      return 0;
    }
    var dc = s.mode === 'host' ? (s.conns[id] && s.conns[id].dc) : s.dc;
    if (!dc || dc.readyState !== 'open' || dc.bufferedAmount > MAX_BYTES) return 1;
    try { dc.send(u8); } catch (e) { return 3; }
    return 0;
  }
  function disconnect(id) {
    var s = S; if (!s) return;
    if (s.ws) {
      if (s.mode === 'host') { if (s.ws.readyState === 1) { var f = new Uint8Array(5); f[0] = 3; new DataView(f.buffer).setUint32(1, id, true); s.ws.send(f); } }
      else { try { s.ws.close(); } catch (e) { /* ignore */ } }
      return;
    }
    var c = s.mode === 'host' ? s.conns[id] : { dc: s.dc, pc: s.pc };
    if (c) { try { c.dc.close(); } catch (e) { /* ignore */ } try { c.pc.close(); } catch (e2) { /* ignore */ } }
  }
  function shutdown() {
    var s = S; if (!s) return;
    S = null; clearTimeout(s.timer);
    try { if (s.signal) s.signal.stop(); } catch (e) { /* ignore */ }
    try { if (s.ws) { s.ws.onclose = null; s.ws.close(); } } catch (e) { /* ignore */ }
    try { if (s.dc) s.dc.close(); if (s.pc) s.pc.close(); } catch (e) { /* ignore */ }
    for (var k in s.conns) { try { s.conns[k].dc.close(); s.conns[k].pc.close(); } catch (e) { /* ignore */ } }
    for (var p in s.peers) { try { s.peers[p].pc.close(); } catch (e) { /* ignore */ } }
  }
  function head() { return S && S.queue.length ? S.queue[0] : null; }
  function pop() { var e = S && S.queue.shift(); if (e && e.data) S.bytes -= e.data.length; return e; }

  window.GladioRtc = { host: host, join: join, send: send, disconnect: disconnect, shutdown: shutdown, head: head, pop: pop };
})();
