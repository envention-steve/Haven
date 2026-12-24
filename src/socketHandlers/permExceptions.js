'use strict';

// Exceptions for one person on the Permissions > Users tab, for SQLite and
// PostgreSQL:
//
//   set-user-server-perm    { userId, permission, allowed }
//   reset-user-server-perms { userId }
//   set-user-server-perms   { userId, permissions, known? }
//
// A box changed there saves only that one permission: an override is kept
// only while it says something the person's roles and level would not, so a
// permission they get from another role is never frozen into an exception.
// "Reset to roles" removes every server-wide exception for them.
//
// The older set-user-server-perms saved every box at once, which turned
// whatever the person had from other roles into exceptions; it stays for
// clients that still send it.

const giving = require('../db/roleGiving');
const { VALID_ROLE_PERMS } = require('./helpers');
const { roleChanges } = require('./roleGiving');

module.exports = function register(socket, ctx, on = socket.on.bind(socket)) {
  const action = roleChanges(socket, ctx, on);

  // Who may edit whom, the same rules as the rest of the panel. Returns an
  // error string, or null when allowed.
  function* refusal({ actor, perms, userId, target }) {
    if (!actor.isAdmin && !(yield perms.userHasPermission(actor.id, 'manage_roles'))) return 'Only admins can manage permissions';
    if (!userId) return 'Invalid request';
    if (userId === actor.id) return 'You cannot change your own permissions here';
    if (!target) return 'User not found';
    if (target.is_admin) return 'The host already has every permission';
    if (actor.isAdmin) return null;
    const level = yield perms.getUserEffectiveLevel(actor.id);
    return (yield perms.getUserEffectiveLevel(userId)) >= level ? `You can only edit people below your level (${level})` : null;
  }

  // The role this person's exceptions hang on, or the automatic one, which
  // they are then given (fresh).
  function* roleForExceptions(tx, userId) {
    const role = yield giving.primaryServerRole(tx, userId);
    if (role) return { role };
    return { role: yield tx.prepare("SELECT * FROM roles WHERE auto_assign = 1 AND scope = 'server' ORDER BY id LIMIT 1").get(), fresh: true };
  }
  const NO_ROLE = 'This user has no role to attach permissions to';
  const giveAutomatic = (tx, userId, role, actor) =>
    tx.prepare('INSERT INTO user_roles (user_id, role_id, channel_id, granted_by) VALUES (?, ?, NULL, ?) ON CONFLICT DO NOTHING').run(userId, role.id, actor.id);

  action('set-user-server-perm', 'Failed to update permissions', function* (tx, who, data) {
    const { actor, perms, userId } = who;
    const { permission, allowed } = data;
    if (!userId || !VALID_ROLE_PERMS.includes(permission) || typeof allowed !== 'boolean') return { error: 'Invalid request' };
    const error = yield* refusal(who);
    if (error) return { error };
    if (!(yield* giving.permissionFilter(perms, actor))(permission)) return { error: 'You can only hand out permissions you have yourself' };
    const { role, fresh } = yield* roleForExceptions(tx, userId);
    if (!role) return { error: NO_ROLE };
    if (fresh) yield giveAutomatic(tx, userId, role, actor);

    // Clear any server-wide exception for this permission, see what the
    // roles and level give without one, and keep an exception only if the
    // wanted answer is different.
    yield tx.prepare('DELETE FROM user_role_perms WHERE user_id = ? AND permission = ? AND channel_id IS NULL').run(userId, permission);
    const exception = (yield perms.userHasPermission(userId, permission)) !== allowed;
    if (exception) yield giving.addException(tx, userId, role.id, null, permission, allowed);
    return {
      reply: { permissions: yield perms.getUserGlobalPermissions(userId), exception },
      audit: { action: 'user_perms_update', details: { permission, allowed, exception } },
    };
  });

  action('reset-user-server-perms', 'Failed to reset permissions', function* (tx, who) {
    const { actor, perms, userId } = who;
    const error = yield* refusal(who);
    if (error) return { error };
    // Someone below the host only clears exceptions they could have set.
    const mayTouch = yield* giving.permissionFilter(perms, actor);
    const rows = yield tx.prepare('SELECT id, permission FROM user_role_perms WHERE user_id = ? AND channel_id IS NULL').all(userId);
    const own = rows.filter(r => mayTouch(r.permission));
    for (const r of own) yield tx.prepare('DELETE FROM user_role_perms WHERE id = ?').run(r.id);
    return {
      reply: { cleared: own.length, permissions: yield perms.getUserGlobalPermissions(userId) },
      audit: { action: 'user_perms_reset', details: { cleared: own.length } },
    };
  });

  action('set-user-server-perms', 'Failed to update permissions', function* (tx, who, data) {
    const { actor, perms, userId } = who;
    const error = yield* refusal(who);
    if (error) return { error };
    if (!Array.isArray(data.permissions)) return { error: 'Missing user or permissions' };
    const { role, fresh } = yield* roleForExceptions(tx, userId);
    if (!role) return { error: NO_ROLE };
    const level = yield perms.getUserEffectiveLevel(actor.id);
    if (!actor.isAdmin && role.level >= level) return { error: `You can only edit people below your level (${level})` };
    if (fresh) yield giveAutomatic(tx, userId, role, actor);

    const rolePerms = yield* giving.rolePermissions(tx, role.id);
    // What this role currently gives the person, overrides included, so a
    // permission the editor did not send (one the grid does not show, or one
    // the editor may not touch) keeps its current state instead of being
    // switched off as a side effect.
    const current = new Set(rolePerms);
    for (const o of yield tx.prepare('SELECT permission, allowed FROM user_role_perms WHERE user_id = ? AND role_id = ? AND channel_id IS NULL').all(userId, role.id)) {
      if (o.allowed) current.add(o.permission); else current.delete(o.permission);
    }
    const mayTouch = yield* giving.permissionFilter(perms, actor);
    const editable = list => list.filter(p => typeof p === 'string' && VALID_ROLE_PERMS.includes(p) && mayTouch(p));
    const wanted = new Set(editable(data.permissions));
    const known = Array.isArray(data.known) ? editable(data.known) : [...wanted];
    for (const p of current) if (!known.includes(p)) wanted.add(p);
    yield* giving.saveExceptions(tx, userId, role.id, null, rolePerms, [...wanted]);
    return {
      reply: { permissions: yield perms.getUserGlobalPermissions(userId), roleIds: [role.id] },
      audit: { action: 'user_perms_update', details: {
        roleId: role.id, roleName: role.name, granted: [...wanted].filter(p => !current.has(p)), denied: [...current].filter(p => !wanted.has(p)),
      } },
    };
  });
};
