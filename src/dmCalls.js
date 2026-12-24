'use strict';
const { runSync, runAsync } = require('./db/transactionSteps');
const RING_MS = 45000;
const RING_COOLDOWN_MS = 30000;
const RING_WINDOW_MS = 300000;
const RING_WINDOW_MAX = 6;
// tellRoom sends to everyone in the conversation. PostgreSQL brings its own,
// which looks up who that is.
module.exports = function createDmCalls({ io, db, voiceUsers, sendPushNotifications,
  tellRoom = (code, event, data) => io.to(`channel:${code}`).emit(event, data) }) {
  const pg = db.kind === 'postgres';
  const calls = new Map();
  const ringLog = new Map();
  const mayRing = (userId, code, now) => {
    const recent = (ringLog.get(userId) || []).filter(r => now - r.at < RING_WINDOW_MS);
    ringLog.set(userId, recent);
    if (recent.some(r => r.code === code && now - r.at < RING_COOLDOWN_MS) || recent.length >= RING_WINDOW_MAX) return false;
    recent.push({ code, at: now });
    return true;
  };
  const channelOf = (code) => db.prepare('SELECT id, name, is_dm FROM channels WHERE code = ?').get(code);
  const membersOf = (channelId) => db.prepare('SELECT user_id FROM channel_members WHERE channel_id = ?').all(channelId).map(r => r.user_id);
  const inRoom = (code) => new Set(voiceUsers.get(code)?.keys() || []);
  const emitToUser = (userId, event, data) => {
    for (const [, s] of io.sockets.sockets) if (s.user && s.user.id === userId) s.emit(event, data);
  };
  const describe = (code, call) => ({
    code, callerId: call.callerId, callerName: call.callerName, isGroup: call.isGroup,
    groupName: call.isGroup ? call.name : null, startedAt: call.startedAt, expiresAt: call.startedAt + RING_MS,
  });
  function tellCallerIfAlone(code, call, reason) {
    const room = inRoom(code);
    if (room.size === 1 && room.has(call.callerId) && call.ringing.size === 0) {
      emitToUser(call.callerId, 'dm-call-unanswered', { code, reason });
    }
  }
  function postMissed(code, call) {
    const content = `Missed call from ${call.callerName}`;
    const failed = (err) => console.warn('[calls] Could not record a missed call:', err.message);
    const tell = (row) => tellRoom(code, 'new-message', {
      channelCode: code,
      message: { id: Number(row.id), user_id: call.callerId, username: call.callerName, content, type: 'missed_call', system: true, silent: true, created_at: new Date().toISOString(), reply_to: null, replyContext: null, reactions: [], edited_at: null },
    });
    try {
      const saved = db.prepare("INSERT INTO messages (channel_id, user_id, content, type) VALUES (?, ?, ?, 'missed_call') RETURNING id").get(call.channelId, call.callerId, content);
      if (pg) saved.then(tell).catch(failed);
      else tell(saved);
    } catch (err) { failed(err); }
  }
  function ringTimeout(code) {
    const call = calls.get(code);
    if (!call) return;
    if (call.ringing.size && !call.answered) postMissed(code, call);
    for (const userId of call.ringing) emitToUser(userId, 'dm-call-ring-stop', { code, reason: 'missed', callerName: call.callerName });
    call.ringing.clear();
    tellCallerIfAlone(code, call, 'timeout');
  }
  // `known` is the channel with its members, where the caller has read them.
  function joined(code, user, known) {
    if (calls.has(code)) return sync(code);
    const ch = known || channelOf(code);
    if (!ch || !ch.is_dm) return;
    const room = inRoom(code);
    if (room.size !== 1 || !room.has(user.id)) return;
    const members = known ? known.members : membersOf(ch.id);
    if (!members.includes(user.id)) return;
    const now = Date.now();
    const call = {
      channelId: ch.id, name: ch.name, callerId: user.id, callerName: user.displayName || user.username,
      isGroup: members.length > 2, startedAt: now, answered: false, ringing: new Set(mayRing(user.id, code, now) ? members.filter(id => id !== user.id) : []), timer: null,
    };
    calls.set(code, call);
    if (call.ringing.size === 0) return;
    const ring = describe(code, call);
    for (const userId of call.ringing) emitToUser(userId, 'dm-call-ring', ring);
    call.timer = setTimeout(() => ringTimeout(code), RING_MS);
    try { sendPushNotifications?.(ch.id, code, call.isGroup ? ch.name : call.callerName, user.id, call.callerName, 'Incoming call'); } catch { /* push logs its own failures; it must never stop the in-app ring */ }
  }
  // `gone`: the conversation itself was deleted, with any missed call in it.
  function sync(code, gone = false) {
    const call = calls.get(code);
    if (!call) return;
    const room = inRoom(code);
    if (room.size === 0) {
      clearTimeout(call.timer);
      if (call.ringing.size && !call.answered && !gone) postMissed(code, call);
      for (const userId of call.ringing) emitToUser(userId, 'dm-call-ring-stop', { code, reason: 'ended', callerName: call.callerName });
      calls.delete(code);
      if (!gone) tellRoom(code, 'dm-call-ended', { code });
      return;
    }
    for (const userId of [...call.ringing]) {
      if (!room.has(userId)) continue;
      call.ringing.delete(userId);
      call.answered = true;
      emitToUser(userId, 'dm-call-ring-stop', { code, reason: 'answered' });
    }
    if (call.ringing.size === 0) clearTimeout(call.timer);
  }
  function decline(code, user) {
    const call = calls.get(code);
    if (!call || !call.ringing.has(user.id)) return;
    call.ringing.delete(user.id);
    emitToUser(user.id, 'dm-call-ring-stop', { code, reason: 'declined' });
    io.to(`voice:${code}`).emit('dm-call-declined', { code, userId: user.id, username: user.displayName || user.username });
    if (call.ringing.size === 0) clearTimeout(call.timer);
    tellCallerIfAlone(code, call, 'declined');
  }
  function snapshotFor(socket) {
    const userId = socket.user?.id;
    if (!userId) return;
    function* theirs() {
      const mine = new Set();
      for (const { channelId } of [...calls.values()]) {
        if (yield db.prepare('SELECT 1 FROM channel_members WHERE channel_id = ? AND user_id = ?').get(channelId, userId)) mine.add(channelId);
      }
      // As the calls are now: one can have ended while PostgreSQL answered.
      const list = [...calls].filter(([, call]) => mine.has(call.channelId))
        .map(([code, call]) => ({ ...describe(code, call), ringing: call.ringing.has(userId) }));
      socket.emit('dm-call-state', { calls: list });
    }
    return pg ? runAsync(theirs()) : runSync(theirs());
  }
  function close() {
    for (const call of calls.values()) clearTimeout(call.timer);
    calls.clear();
  }
  return { joined, sync, decline, snapshotFor, close };
};
