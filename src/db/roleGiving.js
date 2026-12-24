'use strict';

// Queries and rules for the roles a person holds and what comes with them,
// for SQLite and PostgreSQL. They are steps (transactionSteps.js), to run
// inside the change they decide about. `perms` answers permission questions:
// the socket context on SQLite, asyncPermissions.js on PostgreSQL.

const { ADMIN_ONLY_PERMS } = require('../socketHandlers/helpers');
const { parseRoleGate, gateMembershipSteps } = require('../roleGate');

const LINKED = 'SELECT a.channel_id FROM role_channel_access a JOIN channels c ON c.id = a.channel_id WHERE a.role_id = ? AND c.is_dm = 0';

// The person making a change and the one it is about. Every change to what
// someone holds locks both, always in the same order, so on PostgreSQL a
// change to the first person's own roles is either over or waits for this one.
function peopleForChange(db, actorId, userId) {
  return db.prepare(`SELECT id, is_admin, COALESCE(display_name, username) AS name FROM users
    WHERE id IN (?, ?) ORDER BY id${db.sql.lock('noKeyUpdate')}`).all(actorId, userId ?? actorId);
}

// The highest server role someone holds: exceptions made for them hang on it.
function primaryServerRole(db, userId) {
  return db.prepare(`
    SELECT r.* FROM user_roles ur
    JOIN roles r ON r.id = ur.role_id
    WHERE ur.user_id = ? AND ur.channel_id IS NULL AND r.scope = 'server' AND r.level > 0
    ORDER BY COALESCE(ur.custom_level, r.level) DESC, r.id
    LIMIT 1
  `).get(userId);
}

// The highest server-wide role that shows, for PostgreSQL. The role a person
// picked to color their name (nameColor.js) is not looked up here.
async function highestRole(db, userId) {
  const role = await db.prepare(`
    SELECT r.id, r.name, COALESCE(ur.custom_level, r.level) AS level,
           r.color, r.color2, r.color_shimmer, r.icon, r.transparent, r.scope, ur.channel_id
    FROM roles r JOIN user_roles ur ON r.id = ur.role_id
    WHERE ur.user_id = ? AND ur.channel_id IS NULL AND r.transparent = 0
    ORDER BY COALESCE(ur.custom_level, r.level) DESC, r.id LIMIT 1
  `).get(userId);
  if (role && !role.color2) { delete role.color2; delete role.color_shimmer; }
  return role || null;
}

function* rolePermissions(db, roleId) {
  return (yield db.prepare('SELECT permission FROM role_permissions WHERE role_id = ? AND allowed = 1').all(roleId)).map(r => r.permission);
}

// Whether this person may give a permission to someone else. Server-wide
// permissions only: one held in a single channel is not theirs to hand out.
function* permissionFilter(perms, actor) {
  if (actor.isAdmin) return () => true;
  const mine = new Set(yield perms.getUserGlobalPermissions(actor.id));
  return p => !ADMIN_ONLY_PERMS.includes(p) && (mine.has('*') || mine.has(p));
}

// What makes a role safe to hand out for someone who is not the admin, or
// null when it is. Below their level is not enough: a lower role can carry
// permissions they do not have (an admin may have given it Manage Server)
// or put its holders into channels they are not in, and handing it out, or
// taking it themselves from a role menu, passed those on.
function* roleGrantRefusal(db, perms, roleId, granterId) {
  const granter = yield db.prepare('SELECT is_admin FROM users WHERE id = ?').get(granterId);
  if (granter?.is_admin) return null;
  const role = yield db.prepare('SELECT id, name, level FROM roles WHERE id = ?').get(roleId);
  if (!role) return 'Role not found';
  const level = yield perms.getUserEffectiveLevel(granterId);
  if (role.level >= level) return `${role.name} is not below your level (${level})`;
  const mayGive = yield* permissionFilter(perms, { id: granterId });
  const lacking = (yield* rolePermissions(db, roleId)).filter(p => !mayGive(p));
  if (lacking.length) return `${role.name} carries permissions you do not have (${lacking.join(', ')})`;
  const outside = yield db.prepare(`
    SELECT 1 FROM role_channel_access rca
    WHERE rca.role_id = ? AND rca.channel_id NOT IN (SELECT channel_id FROM channel_members WHERE user_id = ?)
    LIMIT 1
  `).get(roleId, granterId);
  if (outside) return `${role.name} opens channels you are not in`;
  // Holding a role also makes you a member of every channel gated on it.
  for (const ch of yield db.prepare('SELECT id, role_gate FROM channels WHERE role_gate IS NOT NULL AND is_dm = 0').all()) {
    if (!parseRoleGate(ch.role_gate)?.roles.includes(roleId)) continue;
    const inIt = yield db.prepare('SELECT 1 FROM channel_members WHERE channel_id = ? AND user_id = ?').get(ch.id, granterId);
    if (!inIt || !(yield perms.roleGateAllows(granterId, ch))) return `${role.name} opens channels you are not in`;
  }
  return null;
}

// The channels linked to a role, joined with it or left with it. Never a DM,
// whatever an older version let someone store. Returns the codes of the
// channels left, or null when the role has no link.
function* linkedChannels(db, roleId, userId, direction) {
  const role = yield db.prepare('SELECT link_channel_access FROM roles WHERE id = ?').get(roleId);
  if (!role?.link_channel_access) return null;
  if (direction === 'grant') {
    yield db.prepare(`INSERT INTO channel_members (channel_id, user_id)
      SELECT id, ? FROM channels WHERE id IN (${LINKED} AND a.grant_on_promote = 1) ON CONFLICT DO NOTHING`).run(userId, roleId);
    return [];
  }
  const left = yield db.prepare(`SELECT c.id, c.code FROM channel_members m JOIN channels c ON c.id = m.channel_id
    WHERE m.user_id = ? AND c.id IN (${LINKED} AND a.revoke_on_demote = 1)`).all(userId, roleId);
  for (const ch of left) yield db.prepare('DELETE FROM channel_members WHERE channel_id = ? AND user_id = ?').run(ch.id, userId);
  return left.map(ch => ch.code);
}

// Granting view_all_channels writes a real membership row for every channel,
// so losing it has to take those rows back. No-op when they still hold it
// through some other role, and never touches memberships they got another
// way. (#5512) Returns the codes of the channels left.
function* dropSeeAll(db, perms, userId) {
  const row = yield db.prepare('SELECT is_admin FROM users WHERE id = ?').get(userId);
  if (row?.is_admin || (yield perms.userHasPermission(userId, 'view_all_channels'))) return [];
  const losing = yield db.prepare(`SELECT c.code FROM channel_members cm JOIN channels c ON c.id = cm.channel_id
    WHERE cm.user_id = ? AND cm.auto_all_channels = 1`).all(userId);
  if (losing.length) yield db.prepare('DELETE FROM channel_members WHERE user_id = ? AND auto_all_channels = 1').run(userId);
  return losing.map(ch => ch.code);
}

// Brings the memberships of someone who is not the admin in line with the
// roles and permissions they now have. Returns the codes of every channel
// they may no longer hear.
function* settleChannels(db, perms, userId) {
  const lost = yield* dropSeeAll(db, perms, userId);
  yield* gateMembershipSteps(db, perms.roleGateAllows, { userId });
  for (const ch of yield db.prepare('SELECT id, code, role_gate FROM channels WHERE role_gate IS NOT NULL AND is_dm = 0').all()) {
    if (!(yield perms.roleGateAllows(userId, ch))) lost.push(ch.code);
  }
  return lost;
}

// The same after a change to the roles themselves: `gates` are the channels
// whose required roles changed, `viewers` the people who may have lost View
// all channels. Returns the codes of the channels each person lost.
function* settleEveryone(db, perms, { gates = [], viewers = [] }) {
  const lost = new Map();
  const add = (userId, codes) => { if (codes.length) lost.set(userId, [...(lost.get(userId) || []), ...codes]); };
  for (const userId of viewers) add(userId, yield* dropSeeAll(db, perms, userId));
  if (!gates.length) return lost;
  for (const row of yield* gateMembershipSteps(db, perms.roleGateAllows)) if (!row.joined) add(row.userId, [row.code]);
  // Added by hand, they stay members, but the channel is closed to them.
  for (const ch of gates) {
    const members = yield db.prepare(`SELECT u.id FROM channel_members m JOIN users u ON u.id = m.user_id
      WHERE m.channel_id = ? AND COALESCE(u.is_admin, 0) = 0`).all(ch.id);
    for (const { id } of members) if (!(yield perms.roleGateAllows(id, ch))) add(id, [ch.code]);
  }
  return lost;
}

const inScope = channelId => (channelId === null ? 'channel_id IS NULL' : 'channel_id = ?');
const held = (userId, roleId, channelId) => (channelId === null ? [userId, roleId] : [userId, roleId, channelId]);

const holdsRole = (db, userId, roleId, channelId) =>
  db.prepare(`SELECT 1 FROM user_roles WHERE user_id = ? AND role_id = ? AND ${inScope(channelId)}`).get(...held(userId, roleId, channelId));
const dropRole = (db, userId, roleId, channelId) =>
  db.prepare(`DELETE FROM user_roles WHERE user_id = ? AND role_id = ? AND ${inScope(channelId)}`).run(...held(userId, roleId, channelId));
const dropExceptions = (db, userId, roleId, channelId) =>
  db.prepare(`DELETE FROM user_role_perms WHERE user_id = ? AND role_id = ? AND ${inScope(channelId)}`).run(...held(userId, roleId, channelId));
const addException = (db, userId, roleId, channelId, permission, allowed) =>
  db.prepare('INSERT INTO user_role_perms (user_id, role_id, channel_id, permission, allowed) VALUES (?, ?, ?, ?, ?)')
    .run(userId, roleId, channelId, permission, allowed ? 1 : 0);

// Several roles can be held in one scope, so only this very role in this very
// place is replaced, not everything held there.
function* saveRole(db, userId, roleId, channelId, grantedBy, customLevel = null) {
  yield dropRole(db, userId, roleId, channelId);
  yield db.prepare('INSERT INTO user_roles (user_id, role_id, channel_id, granted_by, custom_level) VALUES (?, ?, ?, ?, ?)')
    .run(userId, roleId, channelId, grantedBy, customLevel);
}

// The exceptions that make a role give exactly `wanted` to this person.
function* saveExceptions(db, userId, roleId, channelId, rolePerms, wanted) {
  yield dropExceptions(db, userId, roleId, channelId);
  for (const p of wanted) if (!rolePerms.includes(p)) yield addException(db, userId, roleId, channelId, p, true);
  for (const p of rolePerms) if (!wanted.includes(p)) yield addException(db, userId, roleId, channelId, p, false);
}

module.exports = {
  peopleForChange, primaryServerRole, highestRole, rolePermissions, permissionFilter, roleGrantRefusal, linkedChannels, dropSeeAll,
  settleChannels, settleEveryone, holdsRole, dropRole, dropExceptions, addException, saveRole, saveExceptions,
};
