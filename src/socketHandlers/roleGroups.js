'use strict';

// Groups are roles of level 0, which people pick for themselves, on SQLite
// and PostgreSQL:
//
//   update-groups { groupIds } -> { success, groups } or { error }
//
// groupIds are all the groups they want to be in; the rest are left.

const giving = require('../db/roleGiving');
const { roleChanges } = require('./roleGiving');
const { isInt } = require('./helpers');

module.exports = function register(socket, ctx, on = socket.on.bind(socket)) {
  const action = roleChanges(socket, ctx, on);

  const groupsOf = (tx, userId) => tx.prepare(`
    SELECT r.* FROM roles r JOIN user_roles ur ON ur.role_id = r.id
    WHERE ur.user_id = ? AND ur.channel_id IS NULL AND r.level = 0 ORDER BY LOWER(r.name), r.id
  `).all(userId);

  action('update-groups', 'Failed to update groups', function* (tx, { userId }, data) {
    if (!Array.isArray(data.groupIds)) return { error: 'Invalid group data' };
    // A group can open channels and carry an upload limit. A guest sees only
    // the channels the admin chose for guests, and a bot only what it was
    // given, so neither picks groups for itself.
    const me = yield tx.prepare('SELECT is_guest, is_bot FROM users WHERE id = ?').get(userId);
    if (!me || me.is_guest || me.is_bot) return { error: 'Groups are not available to this account' };

    const wanted = [...new Set(data.groupIds.filter(isInt))];
    // Only level-0 roles may be self-selected.
    const groups = wanted.length
      ? yield tx.prepare(`SELECT id FROM roles WHERE id IN (${wanted.map(() => '?').join(',')}) AND level = 0${tx.sql.lock('share')}`).all(...wanted)
      : [];
    if (groups.length !== wanted.length) return { error: 'Invalid group selection' };
    const now = (yield groupsOf(tx, userId)).map(r => r.id);
    const join = wanted.filter(id => !now.includes(id));
    const leave = now.filter(id => !wanted.includes(id));
    // Nothing changed, so nothing to refresh for anyone.
    if (!join.length && !leave.length) return { unchanged: true, reply: { groups: yield groupsOf(tx, userId) } };

    const lost = [];
    for (const roleId of leave) {
      yield giving.dropRole(tx, userId, roleId, null);
      yield tx.prepare('DELETE FROM user_role_perms WHERE user_id = ? AND role_id = ? AND channel_id IS NULL AND allowed = 1').run(userId, roleId);
      lost.push(...((yield* giving.linkedChannels(tx, roleId, userId, 'revoke')) || []));
    }
    for (const roleId of join) {
      yield* giving.saveRole(tx, userId, roleId, null, userId);
      yield* giving.linkedChannels(tx, roleId, userId, 'grant');
    }
    return { lost, reply: { groups: yield groupsOf(tx, userId) } };
  }, { own: true });
};
