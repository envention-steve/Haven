'use strict';

// Idle people leave voice: a channel moves them to its AFK sub-channel, or
// disconnects them (#5801). The server sweeps every 30 seconds.

// Steps (db/transactionSteps.js): channel code → what happens to the idle
// there. A channel's rule covers its sub-channels, except the AFK one.
function* afkRules(db) {
  const channels = yield db.prepare(
    "SELECT id, code, afk_sub_code, afk_timeout_minutes FROM channels WHERE afk_sub_code IS NOT NULL AND afk_sub_code != '' AND afk_timeout_minutes > 0"
  ).all();
  const rules = new Map();
  for (const ch of channels) {
    const rule = { afkSubCode: ch.afk_sub_code, timeout: ch.afk_timeout_minutes };
    rules.set(ch.code, rule);
    const subs = yield db.prepare('SELECT code FROM channels WHERE parent_channel_id = ?').all(ch.id);
    for (const sub of subs) if (sub.code !== ch.afk_sub_code) rules.set(sub.code, rule);
  }
  return rules;
}

function leaveIdleVoice({ io, state, handleVoiceLeave }, rules) {
  const { voiceUsers, voiceLastActivity } = state;
  for (const [code, room] of voiceUsers) {
    const rule = rules.get(code);
    if (!rule) continue;
    const cutoff = Date.now() - (rule.timeout * 60 * 1000);
    for (const [userId, user] of room) {
      const lastActive = voiceLastActivity.get(userId);
      if (!lastActive || lastActive >= cutoff) continue;
      const userSocket = io.sockets.sockets.get(user.socketId);
      if (!userSocket) continue;
      if (rule.afkSubCode === '__leave__') {
        // Disconnect rather than move (#5801).
        userSocket.emit('voice-afk-leave', { channelCode: code, minutes: rule.timeout });
      } else {
        userSocket.emit('voice-afk-move', { channelCode: rule.afkSubCode });
      }
      handleVoiceLeave(userSocket, code);
      voiceLastActivity.set(userId, Date.now());
    }
  }
}

module.exports = { afkRules, leaveIdleVoice };
