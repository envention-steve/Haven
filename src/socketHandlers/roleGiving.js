'use strict';

// The roles a person holds, for SQLite and PostgreSQL:
//
//   get-user-roles { userId } -> user-roles, which the app reads, and the
//     same answer, or { error }, to a callback
//   assign-role    { userId, roleId, channelId?, customLevel?, customPerms? }
//   promote-user   { userId, roleId, channelId? }
//   revoke-role    { userId, roleId, channelId? }
//
// The changes answer { success } or { error }. Exceptions made for one person
// are in permExceptions.js, which uses roleChanges below as well.

const giving = require('../db/roleGiving');
const { deliverSteps, inOrder } = require('../db/transactionSteps');
const createPermissions = require('./asyncPermissions');
const { canReach } = require('./channelAccess');
const { isInt, VALID_ROLE_PERMS } = require('./helpers');

const int = value => (isInt(value) ? value : null);

// A handler for changes to what one person holds. The checks and the change
// are one transaction, then their channels are brought in line in that same
// transaction and everyone is told once it is saved.
//
// change(tx, who, data) works out { error } before it writes anything, or
// { reply, audit, lost }: lost are codes of channels the change took away,
// and without an audit nothing is logged. unchanged: there is nothing to
// show or log. own: the change is about the person making it.
// ctx.showRoleChange(userId, lost) updates the person's devices and the
// member lists. ctx.roleChanges, shared by every socket on PostgreSQL, keeps
// what is sent about one person in the order it was saved.
function roleChanges(socket, ctx, on) {
  const { db } = ctx;
  const pg = db.kind === 'postgres';
  return function action(event, failure, change, { own = false } = {}) {
    on(event, (data, callback) => {
      const cb = typeof callback === 'function' ? callback : () => {};
      if (!data || typeof data !== 'object') return cb({ error: 'Invalid request' });
      const userId = own ? socket.user.id : int(data.userId);
      const run = () => deliverSteps(db, function* (tx) {
        const people = yield giving.peopleForChange(tx, socket.user.id, userId);
        const me = people.find(p => p.id === socket.user.id);
        const target = people.find(p => p.id === userId);
        const perms = pg ? createPermissions(tx) : ctx;
        const actor = { ...socket.user, isAdmin: pg ? !!me?.is_admin : socket.user.isAdmin };
        const { error, reply, audit, unchanged, lost = [] } = yield* change(tx, { actor, perms, userId, target }, data);
        if (error) return () => cb({ error });
        if (unchanged) return () => cb({ success: true, ...reply });
        const closed = target?.is_admin ? [] : [...lost, ...(yield* giving.settleChannels(tx, perms, userId))];
        return async () => {
          // SQLite must not wait here: everything goes out in this turn.
          try {
            const shown = ctx.showRoleChange(userId, closed);
            if (pg) await shown;
          } catch (err) {
            // Saved all the same; a reconnect shows it.
            console.error(event + ' could not update the devices:', err);
          }
          const audited = audit && ctx.logAudit?.({ actor: socket.user, target_type: 'user', target_id: userId, target_name: target?.name || null, ...audit });
          if (pg) await audited;
          cb({ success: true, ...reply });
        };
      }, err => {
        console.error(event + ' error:', err);
        cb({ error: failure });
      });
      return inOrder(ctx.roleChanges, userId, run);
    });
  };
}

function register(socket, ctx, on = socket.on.bind(socket)) {
  const { db } = ctx;
  const pg = db.kind === 'postgres';
  const action = roleChanges(socket, ctx, on);

  on('get-user-roles', (data, callback) => {
    const cb = typeof callback === 'function' ? callback : () => {};
    const userId = int(data?.userId);
    if (!userId) return cb({ error: 'Invalid request' });
    return deliverSteps(db, function* (tx) {
      const perms = pg ? createPermissions(tx) : ctx;
      // Channel-scoped roles only for channels the asker can reach: a row
      // names the channel, and someone's role in a channel you cannot see is
      // not yours to learn.
      const roles = [];
      for (const role of yield perms.getUserRoles(userId)) {
        if (role.channel_id == null || userId === socket.user.id || (yield* reachable(tx, socket.user, perms, role.channel_id))) roles.push(role);
      }
      const highestRole = yield (pg ? giving.highestRole(tx, userId) : ctx.getUserHighestRole(userId));
      return () => {
        const payload = { userId, roles, highestRole };
        socket.emit('user-roles', payload);
        cb(payload);
      };
    }, err => {
      console.error('get-user-roles error:', err);
      cb({ error: 'Failed to load roles' });
    });
  });

  function* reachable(tx, user, perms, channelId) {
    const room = yield tx.prepare(`SELECT id, role_gate FROM channels WHERE id = ? AND is_dm = 0${tx.sql.lock('share')}`).get(channelId);
    return !!room && (yield* canReach(tx, user, perms, room));
  }

  // What giving and taking have in common: the role and the place it is held
  // in, or why this person may not touch it for that one.
  function* roleFor(tx, { actor, perms, userId, target }, data, { verb, lacks, missing, self, selfAdmin }) {
    const roleId = int(data.roleId);
    if (!actor.isAdmin && !(yield perms.userHasPermission(actor.id, 'promote_user'))) return { error: lacks };
    if (!userId || !roleId) return { error: missing };
    // Only the admin may change their own roles. Their powers come from
    // is_admin, not roles, so this can't raise them; for anyone else it could.
    if (userId === actor.id && !(actor.isAdmin && selfAdmin)) return { error: self };
    const role = yield tx.prepare(`SELECT * FROM roles WHERE id = ?${tx.sql.lock('share')}`).get(roleId);
    const gives = verb === 'assign';
    if (!role && gives) return { error: 'Role not found' };
    const level = yield perms.getUserEffectiveLevel(actor.id);
    if (!actor.isAdmin) {
      if (role && role.level >= level) return { error: `You can only ${verb} roles below your level (${level})` };
      const refusal = gives && (yield* giving.roleGrantRefusal(tx, perms, roleId, actor.id));
      if (refusal) return { error: refusal };
    }
    const channelId = int(data.channelId);
    // A channel-scoped change only in a channel the caller can reach, never a
    // DM, with one answer for every refusal so ids cannot be walked.
    if (channelId !== null && !(yield* reachable(tx, actor, perms, channelId))) return { error: 'Channel not found' };
    // Only people ranked below them: never an admin (level 100), never a peer
    // or anyone higher.
    if (!actor.isAdmin && (yield perms.getUserEffectiveLevel(userId, channelId)) >= (yield perms.getUserEffectiveLevel(actor.id, channelId))) {
      return { error: 'You can only change roles for people ranked below you' };
    }
    if (!target && gives) throw new Error('No such user: ' + userId);
    return { role, roleId, channelId, level };
  }

  action('assign-role', 'Failed to assign role', function* (tx, who, data) {
    const { actor, perms, userId } = who;
    const { error, role, roleId, channelId, level } = yield* roleFor(tx, who, data, {
      verb: 'assign', lacks: 'You lack permission to assign roles', missing: 'Missing userId or roleId',
      self: 'You cannot modify your own roles', selfAdmin: true,
    });
    if (error) return { error };
    const custom = data.customLevel == null ? NaN : parseInt(data.customLevel, 10);
    const wanted = custom >= 1 && custom <= 99 ? custom : role.level;
    if (wanted !== role.level && !actor.isAdmin && wanted >= level) return { error: `Custom level must be below your level (${level})` };
    const customLevel = wanted === role.level ? null : wanted;
    yield* giving.saveRole(tx, userId, roleId, channelId, actor.id, customLevel);

    if (Array.isArray(data.customPerms)) {
      const rolePerms = yield* giving.rolePermissions(tx, roleId);
      // Unknown permissions, and those the caller may not hand out, are
      // dropped, so a crafted list cannot raise anyone. What the role gives
      // that the caller may not touch stays given.
      const mayGive = yield* giving.permissionFilter(perms, actor);
      const chosen = data.customPerms.filter(p => typeof p === 'string' && VALID_ROLE_PERMS.includes(p) && mayGive(p));
      yield* giving.saveExceptions(tx, userId, roleId, channelId, rolePerms, [...new Set([...chosen, ...rolePerms.filter(p => !mayGive(p))])]);
    }
    yield* giving.linkedChannels(tx, roleId, userId, 'grant');
    return { audit: { action: 'role_assign', details: { roleId, roleName: role.name, channelId, customLevel } } };
  });

  action('promote-user', 'Failed to promote user', function* (tx, who, data) {
    const { error, role, roleId, channelId } = yield* roleFor(tx, who, data, {
      verb: 'assign', lacks: 'You lack the promote_user permission', missing: 'Invalid parameters', self: 'Cannot promote yourself',
    });
    if (error) return { error };
    yield* giving.saveRole(tx, who.userId, roleId, channelId, who.actor.id);
    return { audit: { action: 'role_assign', details: { roleId, roleName: role.name, channelId } } };
  });

  action('revoke-role', 'Failed to revoke role', function* (tx, who, data) {
    const { userId, target } = who;
    const { error, role, roleId, channelId } = yield* roleFor(tx, who, data, {
      verb: 'revoke', lacks: 'You lack permission to revoke roles', missing: 'Missing userId or roleId',
      self: 'You cannot modify your own roles', selfAdmin: true,
    });
    if (error) return { error };
    // Only a role they hold: revoking takes its channels away with it.
    if (!(yield giving.holdsRole(tx, userId, roleId, channelId))) return { error: 'They do not have that role' };
    const lost = yield* giving.linkedChannels(tx, roleId, userId, 'revoke');
    yield giving.dropRole(tx, userId, roleId, channelId);
    // The per-person overrides that came with the role go with it; left
    // behind, they kept granting (or denying) its permissions without it.
    yield giving.dropExceptions(tx, userId, roleId, channelId);
    return {
      lost: lost || [], reply: { message: `Revoked role from ${target.name}` },
      audit: { action: 'role_revoke', details: { roleId, roleName: role.name, channelId } },
    };
  });
}

module.exports = register;
module.exports.roleChanges = roleChanges;
