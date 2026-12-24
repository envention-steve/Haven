'use strict';

// Stock roles for a new server (and Reset to Default).
// Admin/host is users.is_admin, not a row in `roles`.
//
// The *Steps functions run on either database (db/transactionSteps.js); the
// ones named without it answer in the same turn, on SQLite only.

const { runSync } = require('./db/transactionSteps');

const MEMBER_PERMS = [
  'edit_own_messages', 'delete_own_messages', 'send_self_destruct', 'upload_files',
  'use_voice', 'use_tts', 'view_history', 'view_channel_members',
];

const MOD_PERMS = [
  ...MEMBER_PERMS,
  'delete_message', 'delete_lower_messages', 'move_messages', 'pin_message', 'archive_messages',
  'kick_user', 'mute_user', 'ban_user', 'ban_ip',
  'rename_channel', 'rename_sub_channel', 'set_channel_topic',
  'manage_sub_channels', 'manage_channel_settings',
  'create_channel', 'create_temp_channel',
  'invite_users', 'mention_everyone', 'view_all_members',
  'manage_webhooks', 'use_ferry', 'manage_emojis', 'manage_stickers',
  'manage_soundboard', 'manage_music_queue', 'manage_tags',
  'promote_user', 'read_only_override', 'view_audit_log', 'manage_display_names',
  'highlight_messages',
];

const CHANNEL_MOD_PERMS = [
  'kick_user', 'mute_user', 'delete_message', 'pin_message',
  'manage_sub_channels', 'rename_sub_channel', 'delete_lower_messages', 'move_messages',
  'upload_files', 'use_voice', 'view_history', 'view_channel_members', 'manage_music_queue',
  'delete_own_messages', 'edit_own_messages', 'send_self_destruct',
];

const addRole = (db, name, level, scope, color) =>
  db.prepare('INSERT INTO roles (name, level, scope, color) VALUES (?, ?, ?, ?) RETURNING id').get(name, level, scope, color);

function* addPermissions(db, roleId, perms) {
  const insert = db.prepare('INSERT INTO role_permissions (role_id, permission, allowed) VALUES (?, ?, 1) ON CONFLICT DO NOTHING');
  for (const p of perms) yield insert.run(roleId, p);
}

function* seedRolesSteps(db) {
  const mod = yield addRole(db, 'Mod', 50, 'server', '#3498db');
  yield* addPermissions(db, mod.id, MOD_PERMS);

  // Channel-scoped; the default channel creator role is the highest channel role.
  const channelMod = yield addRole(db, 'Channel Mod', 25, 'channel', '#2ecc71');
  yield* addPermissions(db, channelMod.id, CHANNEL_MOD_PERMS);

  const member = yield addRole(db, 'Member', 1, 'server', '#95a5a6');
  yield db.prepare('UPDATE roles SET auto_assign = 1 WHERE id = ?').run(member.id);
  yield* addPermissions(db, member.id, MEMBER_PERMS);

  return { memberId: member.id, modId: mod.id, channelModId: channelMod.id };
}
const seedDefaultRoles = db => runSync(seedRolesSteps(db));

// The Admin role (#5707): a real role at the top that whoever holds admin
// wears, so they look the part. It adds no power (that comes from is_admin).
// Its id is kept in server_settings so renaming it changes nothing, and an
// admin who deletes it is never handed a new one.
function* adminRoleIdSteps(db) {
  const row = yield db.prepare("SELECT value FROM server_settings WHERE key = 'admin_role_id'").get();
  const id = row ? parseInt(row.value, 10) : NaN;
  if (!Number.isInteger(id) || id <= 0) return null;
  return (yield db.prepare('SELECT id FROM roles WHERE id = ?').get(id)) ? id : null;
}
const getAdminRoleId = db => runSync(adminRoleIdSteps(db));

function* createAdminRoleSteps(db, { name = 'Admin', color = '#e74c3c', icon = null } = {}) {
  const { VALID_ROLE_PERMS, ADMIN_ONLY_PERMS } = require('./socketHandlers/helpers');
  const { id } = yield addRole(db, name, 99, 'server', color);
  if (icon) yield db.prepare('UPDATE roles SET icon = ? WHERE id = ?').run(icon, id);
  // Not the admin-only ones. The admin has those through is_admin, and on a
  // role they would pass to anyone, or any bot, the role was later given to.
  yield* addPermissions(db, id, VALID_ROLE_PERMS.filter(p => !ADMIN_ONLY_PERMS.includes(p)));
  return id;
}
const createAdminRole = (db, look) => runSync(createAdminRoleSteps(db, look));

/**
 * One-time: Admin roles made before the rule above also hold the admin-only
 * permissions. Take them off. The admin loses nothing.
 */
function trimAdminRolePerms(db) {
  if (db.prepare("SELECT 1 FROM server_settings WHERE key = 'admin_role_perms_trimmed'").get()) return;
  const { ADMIN_ONLY_PERMS } = require('./socketHandlers/helpers');
  db.transaction(() => {
    const id = getAdminRoleId(db);
    if (id) {
      const marks = ADMIN_ONLY_PERMS.map(() => '?').join(',');
      const n = db.prepare(`DELETE FROM role_permissions WHERE role_id = ? AND permission IN (${marks})`).run(id, ...ADMIN_ONLY_PERMS).changes;
      if (n) console.log(`[roles] Took ${n} admin-only permission(s) off the Admin role; the admin keeps them without it`);
    }
    db.prepare("INSERT OR REPLACE INTO server_settings (key, value) VALUES ('admin_role_perms_trimmed', '1')").run();
  })();
}

/** Give the Admin role to someone who has just become admin. */
function* grantAdminRoleSteps(db, userId) {
  const id = yield* adminRoleIdSteps(db);
  if (!id || !userId) return;
  const has = yield db.prepare('SELECT 1 FROM user_roles WHERE user_id = ? AND role_id = ? AND channel_id IS NULL').get(userId, id);
  if (!has) {
    yield db.prepare('INSERT INTO user_roles (user_id, role_id, channel_id, granted_by) VALUES (?, ?, NULL, ?)').run(userId, id, userId);
  }
}
const grantAdminRole = (db, userId) => runSync(grantAdminRoleSteps(db, userId));

module.exports = {
  MEMBER_PERMS, MOD_PERMS, CHANNEL_MOD_PERMS, seedDefaultRoles, seedRolesSteps, getAdminRoleId,
  createAdminRole, createAdminRoleSteps, grantAdminRole, grantAdminRoleSteps, trimAdminRolePerms,
};
