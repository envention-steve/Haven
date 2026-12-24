'use strict';

const { transactionSteps } = require('./db/transactionSteps');

// ── Role gate ───────────────────────────────────────────
// A channel's role_gate is JSON {mode:'any'|'all', roles:[ids]}. Empty or
// malformed means no gate. Roles held server-wide count, and so does a
// channel-scoped grant of the same role inside this very channel.
// Kept outside the socket permission factory so code without a socket
// context (bot voice, bot callbacks) applies the very same rule.
function parseRoleGate(raw) {
  if (!raw) return null;
  try {
    const g = typeof raw === 'string' ? JSON.parse(raw) : raw;
    const roles = Array.isArray(g && g.roles)
      ? [...new Set(g.roles.map(n => parseInt(n, 10)).filter(n => Number.isInteger(n) && n > 0))]
      : [];
    if (!roles.length) return null;
    return { mode: g.mode === 'all' ? 'all' : 'any', roles };
  } catch { return null; } // malformed JSON is documented above as "no gate"
}

function roleGateAllows(db, userId, channel) {
  const gate = parseRoleGate(channel && channel.role_gate);
  if (!gate) return true;
  const held = new Set(
    db.prepare('SELECT role_id FROM user_roles WHERE user_id = ? AND (channel_id IS NULL OR channel_id = ?)')
      .all(userId, channel.id || 0).map(r => r.role_id)
  );
  return gate.mode === 'all' ? gate.roles.every(r => held.has(r)) : gate.roles.some(r => held.has(r));
}

// ── Required roles are membership (#5649) ───────────────
// Whoever passes a channel's gate is a member of it; a row the gate added
// goes away when they stop passing. Rows added by hand are left alone (the
// gate still hides the channel from them while they lack the roles).
// Guests get only the channels the admin opened to them, and a banned
// account is put in nothing. Steps (db/transactionSteps.js) that return the
// rows that changed; allows(userId, channel) is the backend's roleGateAllows.
const GATE_USERS = 'SELECT id, is_admin, is_guest, EXISTS (SELECT 1 FROM bans b WHERE b.user_id = users.id) AS banned FROM users';
function* gateMembershipSteps(db, allows, { channelId = null, userId = null } = {}) {
  const chans = channelId
    ? yield db.prepare('SELECT id, code, role_gate FROM channels WHERE id = ? AND is_dm = 0').all(channelId)
    : yield db.prepare('SELECT id, code, role_gate FROM channels WHERE role_gate IS NOT NULL AND is_dm = 0').all();
  if (!chans.length) return [];
  const users = userId
    ? yield db.prepare(`${GATE_USERS} WHERE id = ?`).all(userId)
    : yield db.prepare(GATE_USERS).all();
  const ins = db.prepare('INSERT INTO channel_members (channel_id, user_id, via_role_gate) VALUES (?, ?, 1) ON CONFLICT DO NOTHING');
  const del = db.prepare('DELETE FROM channel_members WHERE channel_id = ? AND user_id = ? AND via_role_gate = 1');
  const changes = [];
  for (const ch of chans) {
    const gate = parseRoleGate(ch.role_gate);
    for (const u of users) {
      if (u.is_admin) continue;
      if (gate && !u.is_guest && !u.banned && (yield allows(u.id, ch))) {
        if ((yield ins.run(ch.id, u.id)).changes) changes.push({ userId: u.id, channelId: ch.id, code: ch.code, joined: true });
      } else if ((yield del.run(ch.id, u.id)).changes) {
        changes.push({ userId: u.id, channelId: ch.id, code: ch.code, joined: false });
      }
    }
  }
  return changes;
}

const syncGateMemberships = (db, allows, only) => transactionSteps(db, tx => gateMembershipSteps(tx, allows, only));

module.exports = { parseRoleGate, roleGateAllows, gateMembershipSteps, syncGateMemberships };
