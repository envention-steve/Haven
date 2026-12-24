'use strict';

// The live side of voice calls on the PostgreSQL preview: who is in which
// call, and what everyone hears when that changes. voice.js holds the events
// themselves, for both backends.

const createDmCalls = require('../dmCalls');
const createLiveAccess = require('./liveAccess');
const { schedulePendingVoiceLeave } = require('../channelRotation');
const { transactionSteps, runAsync, inOrder } = require('../db/transactionSteps');
const { afkRules, leaveIdleVoice } = require('../voiceAfk');
const { messageChannelMember } = require('../db/messageManagement');

// The roles each person shows in a channel, highest first: the server's, the
// channel's and its parent's, each once.
async function shownRoles(db, channel, ids) {
  const shown = new Map(ids.map(id => [id, []]));
  if (!ids.length) return shown;
  const rows = await db.prepare(`SELECT ur.user_id, r.id, r.name, COALESCE(ur.custom_level, r.level) AS level,
      r.color, r.color2, r.color_shimmer, r.icon, r.transparent, r.scope, ur.channel_id
    FROM roles r JOIN user_roles ur ON ur.role_id = r.id
    WHERE ur.user_id IN (${ids.map(() => '?').join(',')}) AND (ur.channel_id IS NULL OR ur.channel_id IN (?, ?))
    ORDER BY level DESC, r.id`).all(...ids, channel.id, channel.parent_channel_id || channel.id);
  for (const { user_id, ...role } of rows) {
    const roles = shown.get(user_id);
    if (roles.some(r => r.id === role.id)) continue;
    if (!role.color2) { delete role.color2; delete role.color_shimmer; }
    roles.push(role);
  }
  return shown;
}

module.exports = function createPostgresVoice(io, db, { permissions, presence, roomAudience, logAudit }) {
  const state = {
    voiceUsers: new Map(), voiceLastActivity: new Map(), pendingVoiceLeave: new Map(), channelUsers: new Map(),
    // Screens, cameras, streams, music and temporary voice channels come later.
    activeMusic: new Map(), activeScreenSharers: new Map(), activeScreenSessions: new Map(),
    activeWebcamUsers: new Map(), activeWebcamStreamIds: new Map(), streamViewers: new Map(), pendingTempDelete: new Map(),
  };
  const { voiceUsers, voiceLastActivity, pendingVoiceLeave } = state;
  const announcements = new Map();
  const warn = what => err => console.warn(`[postgres-preview] ${what} failed:`, err.code || err.message);

  // What a room hears, in the order it happened: each looks up who may hear it.
  function announce(code, tell) {
    inOrder(announcements, code, async () => {
      const channel = await db.prepare('SELECT id, code, is_dm, role_gate, parent_channel_id FROM channels WHERE code = ?').get(code);
      if (channel) await tell(channel, await roomAudience(db, channel));
    }).catch(warn('voice announcement'));
  }
  const tellRoom = (code, event, payload) => announce(code, (channel, audience) => {
    if (audience.length) io.to(audience).emit(event, payload);
  });

  const dmCalls = createDmCalls({ io, db, voiceUsers, tellRoom });

  const peer = u => ({ id: u.id, username: u.username, isMuted: !!u.isMuted, isDeafened: !!u.isDeafened, isBot: false, isListening: false });

  // Everyone in the call as it is once their roles are read.
  async function rosterOf(channel) {
    const roles = await shownRoles(db, channel, [...(voiceUsers.get(channel.code)?.keys() || [])]);
    return [...(voiceUsers.get(channel.code)?.values() || [])].map(u => {
      const own = roles.get(u.id) || [];
      const top = own.find(r => !r.transparent);
      return { ...peer(u), roles: own, roleName: top?.name || null, roleColor: top?.color || null,
        roleColor2: top?.color2 || null, roleShimmer: !!(top?.color2 && top.color_shimmer) };
    });
  }

  function broadcastVoiceUsers(code) {
    announce(code, async (channel, audience) => {
      const users = await rosterOf(channel);
      const inCall = [...(voiceUsers.get(code)?.values() || [])].map(u => u.socketId);
      const everyone = [...new Set([...audience, ...inCall])];
      if (everyone.length) io.to(everyone).emit('voice-users-update', { channelCode: code, users });
      if (audience.length) io.to(audience).emit('voice-count-update', { code, count: users.length, users: users.map(peer) });
    });
    dmCalls.sync(code);
  }

  function handleVoiceLeave(socket, code) {
    const room = voiceUsers.get(code);
    const entry = room?.get(socket.user.id);
    if (!entry) return;
    socket.leave(`voice:${code}`);
    // Their place belongs to another of their devices.
    if (entry.socketId !== socket.id) return;
    room.delete(socket.user.id);
    if (!room.size) voiceUsers.delete(code);
    for (const user of room.values()) {
      io.to(user.socketId).emit('voice-user-left', { channelCode: code, user: { id: socket.user.id, username: socket.user.displayName } });
    }
    if (![...voiceUsers.values()].some(r => r.has(socket.user.id))) voiceLastActivity.delete(socket.user.id);
    broadcastVoiceUsers(code);
  }

  // Someone can lose a channel while their join is still being checked. Each
  // loss is counted here, and a check that one overtook is made again, so
  // whichever comes last, the person is not in the call.
  let losses = 0;
  async function checked(socket, read, change) {
    for (;;) {
      const before = losses;
      const result = await transactionSteps(db, read, { readOnly: true });
      if (!socket.connected) return;
      if (losses === before) return change(result);
    }
  }
  const live = createLiveAccess({ io, state, handleVoiceLeave });
  const liveAccess = {
    ...live,
    dropFromVoice(...args) { losses++; live.dropFromVoice(...args); },
    cutOff(...args) { losses++; live.cutOff(...args); },
  };

  // The channel is gone, and its call with it.
  function endCall(code) {
    losses++;
    const room = voiceUsers.get(code);
    voiceUsers.delete(code);
    for (const user of room?.values() || []) {
      const key = `${user.id}:${code}`;
      clearTimeout(pendingVoiceLeave.get(key)?.timer);
      pendingVoiceLeave.delete(key);
      voiceLastActivity.delete(user.id);
      io.to(user.socketId).emit('voice-channel-gone', { code });
    }
    io.in(`voice:${code}`).socketsLeave(`voice:${code}`);
    dmCalls.sync(code, true);
  }

  const callsOf = socket => [...voiceUsers].filter(([, room]) => room.get(socket.user.id)?.socketId === socket.id).map(([code]) => code);

  // A dropped connection keeps its place for a few seconds, as on SQLite: the
  // app usually reconnects, and nobody need hear it leave.
  function disconnected(socket) {
    for (const code of callsOf(socket)) {
      schedulePendingVoiceLeave({ pendingVoiceLeave, voiceUsers, socket, userId: socket.user.id, code, oldSocketId: socket.id, handleVoiceLeave });
    }
  }
  function leaveAll(socket) {
    for (const code of callsOf(socket)) handleVoiceLeave(socket, code);
  }

  function renamed(socket) {
    for (const [code, room] of voiceUsers) {
      const entry = room.get(socket.user.id);
      if (!entry) continue;
      entry.username = socket.user.displayName;
      broadcastVoiceUsers(code);
    }
  }

  // Someone talking in a call is not away, whatever their app last said.
  async function backFromAway(socket) {
    try {
      await presence.statusOnConnect(socket.user.id);
      await presence.refreshUser(socket.user.id, socket.currentChannel);
    } catch (err) {
      warn('return from away')(err);
    }
  }

  async function sendRoster(socket, channel) {
    if (!await messageChannelMember(db, channel.id, socket.user.id)) return;
    socket.emit('voice-users-update', { channelCode: channel.code, users: await rosterOf(channel) });
  }
  async function sendCounts(socket) {
    const channels = await db.prepare(`SELECT c.id, c.code, c.role_gate FROM channels c
      JOIN channel_members cm ON cm.channel_id = c.id WHERE cm.user_id = ?`).all(socket.user.id);
    for (const ch of channels) {
      if (!socket.user.isAdmin && !await permissions.roleGateAllows(socket.user.id, ch)) continue;
      const users = [...(voiceUsers.get(ch.code)?.values() || [])].map(peer);
      socket.emit('voice-count-update', { code: ch.code, count: users.length, users });
    }
  }

  let sweeping = false;
  const idleTimer = setInterval(() => {
    if (sweeping || !voiceUsers.size) return;
    sweeping = true;
    runAsync(afkRules(db)).then(rules => leaveIdleVoice({ io, state, handleVoiceLeave }, rules))
      .catch(warn('AFK voice sweep')).finally(() => { sweeping = false; });
  }, 30000);
  idleTimer.unref();

  return {
    state, dmCalls, liveAccess, endCall, disconnected, leaveAll, renamed, sendRoster, sendCounts,
    // What voice.js needs besides the socket.
    ctx: { io, db, state, checked, broadcastVoiceUsers, handleVoiceLeave, dmCalls, logAudit, backFromAway,
      touchVoiceActivity: id => { if (voiceLastActivity.has(id)) voiceLastActivity.set(id, Date.now()); } },
    close() {
      clearInterval(idleTimer);
      for (const { timer } of pendingVoiceLeave.values()) clearTimeout(timer);
      pendingVoiceLeave.clear();
      voiceUsers.clear();
      dmCalls.close();
    },
  };
};
