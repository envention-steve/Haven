'use strict';

// Changes to the roles themselves, on SQLite and PostgreSQL:
//
//   create-role { name, level, scope, color, ... , permissions } -> { success, roleId }
//   update-role { roleId, and what changes }                     -> { success, roles }
//   delete-role { roleId }
//   update-role-channel-access { roleId, access, linkEnabled? }
//   reapply-role-access { roleId }                               -> { success, affected }
//   reset-roles-to-default
//
// Each answers { success } or { error }. Giving roles to people is in
// roleGiving.js, the groups they pick themselves in roleGroups.js.
//
// The checks, the change and what it does to people's channels are one
// transaction; everyone is told once it is saved. On PostgreSQL every role
// row is locked first, so these changes run one at a time, and one that
// gives a role to somebody at that moment is either seen here or waits.

const giving = require('../db/roleGiving');
const defaults = require('../roleDefaults');
const { parseRoleGate } = require('../roleGate');
const { deliverSteps, inOrder } = require('../db/transactionSteps');
const createPermissions = require('./asyncPermissions');
const { canReach } = require('./channelAccess');
const { rolesWithPermissions } = require('./roleViews');
const { isInt, isString, VALID_ROLE_PERMS, ADMIN_ONLY_PERMS } = require('./helpers');

const int = value => (isInt(value) ? value : null);
const bit = value => (value ? 1 : 0);
// A role color is a short hex code (#abc or #aabbcc); anything else is
// stored as no color.
const safeColor = c => (isString(c, 4, 7) && /^#[0-9a-fA-F]{3,6}$/.test(c) ? c : null);
const safeIcon = icon => (isString(icon, 1, 512) && /^\/uploads\//i.test(icon) ? icon : null);
const inRange = (n, low, high) => isInt(n) && n >= low && n <= high;
const uploadCap = mb => (inRange(mb, 1, 102400) ? mb : null);

module.exports = function register(socket, ctx, on = socket.on.bind(socket)) {
  const { io, db } = ctx;
  const pg = db.kind === 'postgres';

  // One event. change(tx, who, data) gives { error } before it writes
  // anything, or { reply, audit, show }, where show() tells people.
  function action(event, { lacks, failure, adminOnly = false }, change) {
    on(event, (data, callback) => {
      const cb = typeof callback === 'function' ? callback : () => {};
      if ((!data || typeof data !== 'object') && !adminOnly) return;
      const run = () => deliverSteps(db, function* (tx) {
        // The person first and then the roles, the order used to give a role.
        const [me] = yield giving.peopleForChange(tx, socket.user.id);
        if (pg) yield tx.prepare('SELECT id FROM roles ORDER BY id' + tx.sql.lock('update')).all();
        const perms = pg ? createPermissions(tx) : ctx;
        const actor = { ...socket.user, isAdmin: pg ? !!me?.is_admin : socket.user.isAdmin };
        if (!actor.isAdmin && (adminOnly || !(yield perms.userHasPermission(actor.id, 'manage_roles')))) return () => cb({ error: lacks });
        const level = yield perms.getUserEffectiveLevel(actor.id);
        const { error, reply, audit, show } = yield* change(tx, { actor, perms, level }, data);
        if (error) return () => cb({ error });
        return async () => {
          // SQLite must not wait here: everything goes out in this turn.
          try {
            const shown = show?.();
            if (pg) await shown;
          } catch (err) {
            // Saved all the same; a reconnect shows it.
            console.error(event + ' could not update the devices:', err);
          }
          const audited = audit && ctx.logAudit?.({ actor: socket.user, ...audit });
          if (pg) await audited;
          cb({ success: true, ...reply });
        };
      }, err => {
        console.error(event + ' error:', err);
        cb({ error: failure });
      });
      return inOrder(ctx.roleChanges, 'roles', run);
    });
  }

  const roleById = (tx, roleId) => tx.prepare('SELECT * FROM roles WHERE id = ?').get(roleId);
  const holdersOf = function* (tx, roleId) {
    return (yield tx.prepare('SELECT DISTINCT user_id FROM user_roles WHERE role_id = ?').all(roleId)).map(r => r.user_id);
  };

  // Role hierarchy: anyone but the admin only touches roles strictly below
  // their own level, which nobody holds at or above it: a custom level given
  // with a role counts, since changing the role changes things for them.
  // Viewing is unaffected (get-roles has no such gate).
  function* rankRefusal(tx, { actor, level }, role, verb) {
    if (actor.isAdmin) return null;
    if (!role || role.level >= level) return `You can only ${verb} roles below your level (${level})`;
    return (yield* heldTooHigh(tx, role.id, level)) ? `Someone holds this role at or above your level (${level})` : null;
  }
  function* heldTooHigh(tx, roleId, level) {
    const { top } = yield tx.prepare(`SELECT MAX(COALESCE(ur.custom_level, r.level)) AS top
      FROM user_roles ur JOIN roles r ON r.id = ur.role_id WHERE ur.role_id = ?`).get(roleId);
    return top != null && top >= level;
  }

  // Making a role automatic hands it to every new account and member, and
  // takes the automatic flag off whichever role had it. Someone other than the
  // admin may do that, and undo it, only with roles they could hand out
  // themselves, the role being replaced included.
  function* autoRoleRefusal(tx, { actor, perms }, roleId) {
    if (actor.isAdmin) return null;
    if (roleId && (yield* giving.roleGrantRefusal(tx, perms, roleId, actor.id))) {
      return 'You can only make a role automatic, or stop it being automatic, if you could give it out yourself';
    }
    const current = yield tx.prepare('SELECT id FROM roles WHERE auto_assign = 1').get();
    if (current && current.id !== roleId && (yield* giving.roleGrantRefusal(tx, perms, current.id, actor.id))) {
      return 'The current automatic role is one you could not give out, so only the admin can replace it';
    }
    return null;
  }

  function* reaches(tx, { actor, perms }, channelId) {
    const room = yield tx.prepare('SELECT id, is_dm, role_gate FROM channels WHERE id = ?').get(channelId);
    return !!room && !room.is_dm && (yield* canReach(tx, actor, perms, room));
  }

  // Turning on a role's channel link puts every holder into its channels, so
  // someone other than the admin may only do it when they can reach each of
  // them.
  function* linkRefusal(tx, who, roleId) {
    const rows = yield tx.prepare('SELECT channel_id FROM role_channel_access WHERE role_id = ? AND grant_on_promote = 1').all(roleId);
    for (const r of rows) if (!(yield* reaches(tx, who, r.channel_id))) return 'This role opens channels you are not in';
    return null;
  }

  // ── Create role ─────────────────────────────────────────
  action('create-role', { lacks: 'Only admins can create roles', failure: 'Failed to create role' }, function* (tx, who, data) {
    const { actor, perms, level: myLevel } = who;
    const name = isString(data.name, 1, 30) ? data.name.trim() : '';
    if (!name) return { error: 'Role name required (1-30 chars)' };
    const level = inRange(data.level, 0, 99) ? data.level : 25;
    const scope = data.scope === 'channel' ? 'channel' : 'server';
    // Gradient: color is the start, color2 the end. Shimmer only means
    // something when there is a gradient to move.
    const color = safeColor(data.color);
    const color2 = safeColor(data.color2);
    const shimmer = !!(color2 && data.shimmer);
    const autoAssign = !!data.autoAssign;
    // The new role is held below the creator's level with only permissions
    // they have (checked below), so what remains is the role it replaces.
    const refusal = autoAssign && (yield* autoRoleRefusal(tx, who, null));
    if (refusal) return { error: refusal };
    // A role at or above their own level is not theirs to make.
    if (!actor.isAdmin && level >= myLevel) return { error: `You can only create roles below your level (${myLevel})` };
    // How much a role may upload is the admin's to set: a role manager could
    // otherwise raise the limit for a role and hand it out (or, on a group,
    // let everyone take it).
    const maxUploadMb = actor.isAdmin ? uploadCap(data.maxUploadMb) : null;

    if (autoAssign) yield tx.prepare('UPDATE roles SET auto_assign = 0').run();
    const { id: roleId } = yield tx.prepare(`
      INSERT INTO roles (name, level, scope, color, color2, color_shimmer, transparent, auto_assign, icon, max_upload_mb)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING id
    `).get(name, level, scope, color, color2, bit(shimmer), bit(data.transparent), bit(autoAssign), safeIcon(data.icon), maxUploadMb);
    const permissions = [];
    for (const p of level > 0 && Array.isArray(data.permissions) ? new Set(data.permissions) : []) {
      if (!VALID_ROLE_PERMS.includes(p)) continue;
      if (!actor.isAdmin && (ADMIN_ONLY_PERMS.includes(p) || !(yield perms.userHasPermission(actor.id, p)))) continue;
      yield tx.prepare('INSERT INTO role_permissions (role_id, permission, allowed) VALUES (?, ?, 1)').run(roleId, p);
      permissions.push(p);
    }
    return {
      reply: { roleId },
      audit: { action: 'role_create', target_type: 'role', target_id: roleId, target_name: name,
        details: { level, scope, color, color2, shimmer, autoAssign, permissions } },
    };
  });

  // ── Update role ─────────────────────────────────────────
  action('update-role', { lacks: 'Only admins can edit roles', failure: 'Failed to update role' }, function* (tx, who, data) {
    const { actor, perms, level: myLevel } = who;
    const roleId = int(data.roleId);
    if (!roleId) return { error: 'Invalid role ID' };
    const role = yield roleById(tx, roleId);
    if (!role) return { error: 'Role not found' };
    const refusal = (yield* rankRefusal(tx, who, role, 'edit')) || (!actor.isAdmin && (yield* editRefusal()));
    if (refusal) return { error: refusal };
    function* editRefusal() {
      if (isInt(data.level) && data.level >= myLevel) return `A role's level must stay below your own (${myLevel})`;
      if (data.autoAssign !== undefined && !!data.autoAssign !== !!role.auto_assign) {
        const why = yield* autoRoleRefusal(tx, who, roleId);
        if (why) return why;
      }
      if (data.linkChannelAccess && !role.link_channel_access) {
        const why = yield* linkRefusal(tx, who, roleId);
        if (why) return why;
      }
      // Level 0 makes a role a group anyone can join, and clears its
      // permissions. Neither is for someone who could not hand it out.
      return data.level === 0 && role.level !== 0 ? yield* giving.roleGrantRefusal(tx, perms, roleId, actor.id) : null;
    }

    const autoBefore = yield tx.prepare('SELECT name FROM roles WHERE auto_assign = 1 AND id != ?').get(roleId);
    const permsBefore = yield* giving.rolePermissions(tx, roleId);
    const mayGive = yield* giving.permissionFilter(perms, actor);

    const set = {};
    if (isString(data.name, 1, 30)) set.name = data.name.trim();
    if (inRange(data.level, 0, 99)) set.level = data.level;
    if (data.color !== undefined) set.color = safeColor(data.color);
    if (data.color2 !== undefined) set.color2 = safeColor(data.color2);
    // Clearing the end color turns the gradient off, and its shimmer with it.
    if (set.color2 === null) set.color_shimmer = 0;
    else if (data.shimmer !== undefined) set.color_shimmer = bit(data.shimmer);
    if (data.transparent !== undefined) set.transparent = bit(data.transparent);
    if (data.mentionable !== undefined) set.mentionable = bit(data.mentionable);
    if (data.showOnProfile !== undefined) set.show_on_profile = bit(data.showOnProfile);
    if (data.icon !== undefined) set.icon = safeIcon(data.icon);
    if (data.autoAssign !== undefined) set.auto_assign = bit(data.autoAssign);
    if (data.linkChannelAccess !== undefined) set.link_channel_access = bit(data.linkChannelAccess);
    if (data.maxUploadMb !== undefined && actor.isAdmin) set.max_upload_mb = uploadCap(data.maxUploadMb);
    if (set.auto_assign) yield tx.prepare('UPDATE roles SET auto_assign = 0').run();
    const columns = Object.keys(set);
    if (columns.length) yield tx.prepare(`UPDATE roles SET ${columns.map(c => c + ' = ?').join(', ')} WHERE id = ?`).run(...Object.values(set), roleId);

    // An editor adds or removes only permissions they may hand out. What the
    // role has beyond those stays as it was, and is never dropped as a side
    // effect. At level 0 it has none.
    let permsAfter = permsBefore;
    if ((set.level ?? role.level) === 0) permsAfter = [];
    else if (Array.isArray(data.permissions)) {
      permsAfter = [...new Set([...permsBefore.filter(p => !mayGive(p)), ...data.permissions.filter(p => VALID_ROLE_PERMS.includes(p) && mayGive(p))])];
    }
    if (permsAfter !== permsBefore) {
      yield tx.prepare('DELETE FROM role_permissions WHERE role_id = ?').run(roleId);
      for (const p of permsAfter) yield tx.prepare('INSERT INTO role_permissions (role_id, permission, allowed) VALUES (?, ?, 1)').run(roleId, p);
    }

    const holders = yield* holdersOf(tx, roleId);
    // Showing every channel is taken back from whoever has it no more.
    const lists = permsAfter.includes('view_all_channels');
    const lost = yield* giving.settleEveryone(tx, perms, { viewers: lists ? [] : yield* shownEverything(tx, holders) });
    const after = yield roleById(tx, roleId);
    const details = whatChanged(role, after, permsBefore, permsAfter, autoBefore);
    return {
      reply: { roles: yield rolesWithPermissions(tx) },
      audit: Object.keys(details).length ? { action: 'role_update', target_type: 'role', target_id: roleId, target_name: role.name, details } : null,
      show() {
        socket.broadcast.except('bot-sockets').emit('roles-updated');
        return ctx.showRolesChange(holders, lost, { lists });
      },
    };
  });

  // Those of these people whom View all channels has put into channels.
  function* shownEverything(tx, userIds) {
    const all = new Set((yield tx.prepare('SELECT DISTINCT user_id FROM channel_members WHERE auto_all_channels = 1').all()).map(r => r.user_id));
    return userIds.filter(id => all.has(id));
  }

  // The log records what changed, not the whole role.
  function whatChanged(role, after, permsBefore, permsAfter, autoBefore) {
    const details = {};
    if (after.name !== role.name) details.name = { from: role.name, to: after.name };
    if (after.level !== role.level) details.level = { from: role.level, to: after.level };
    const added = permsAfter.filter(p => !permsBefore.includes(p));
    const removed = permsBefore.filter(p => !permsAfter.includes(p));
    if (added.length) details.added = added;
    if (removed.length) details.removed = removed;
    if (!!after.auto_assign !== !!role.auto_assign) {
      // Only one role is handed to new members, so turning it on here took
      // it from the role that had it.
      details.autoAssign = !!after.auto_assign;
      if (after.auto_assign && autoBefore) details.autoAssignTakenFrom = autoBefore.name;
    }
    if (after.color !== role.color || after.color2 !== role.color2) details.color = after.color2 ? `${after.color} → ${after.color2}` : after.color;
    for (const [column, name] of [['transparent', 'transparent'], ['mentionable', 'mentionable'], ['show_on_profile', 'showOnProfile'], ['link_channel_access', 'linkChannelAccess']]) {
      if (!!after[column] !== !!role[column]) details[name] = !!after[column];
    }
    if (after.icon !== role.icon) details.icon = after.icon ? 'changed' : 'removed';
    if (after.max_upload_mb !== role.max_upload_mb) details.maxUploadMb = after.max_upload_mb;
    return details;
  }

  // ── Delete role ─────────────────────────────────────────
  action('delete-role', { lacks: 'Only admins can delete roles', failure: 'Failed to delete role' }, function* (tx, who, data) {
    const { actor, perms } = who;
    const roleId = int(data.roleId);
    if (!roleId) return { error: 'Invalid role ID' };
    const role = yield roleById(tx, roleId);
    const gated = (yield tx.prepare('SELECT id, code, role_gate FROM channels WHERE role_gate IS NOT NULL').all())
      .filter(ch => parseRoleGate(ch.role_gate)?.roles.includes(roleId));
    // Same line as editing: deleting a role demotes everyone who holds it.
    const refusal = (yield* rankRefusal(tx, who, role, 'delete')) || (!actor.isAdmin && (yield* giving.roleGrantRefusal(tx, perms, roleId, actor.id)));
    if (refusal) return { error: refusal };
    // Taking the last role off a channel's requirement opens the channel.
    if (!actor.isAdmin && gated.length) return { error: 'A channel requires this role. Change who can open that channel first, or ask the admin' };

    // Read the holders first: after the delete there is nothing left to ask.
    const holders = yield* holdersOf(tx, roleId);
    const names = yield tx.prepare(`SELECT DISTINCT COALESCE(u.display_name, u.username) AS name
      FROM user_roles ur JOIN users u ON u.id = ur.user_id WHERE ur.role_id = ? LIMIT 50`).all(roleId);
    for (const table of ['user_roles', 'role_permissions', 'role_channel_access']) yield tx.prepare(`DELETE FROM ${table} WHERE role_id = ?`).run(roleId);
    yield tx.prepare('DELETE FROM roles WHERE id = ?').run(roleId);
    // A gate that named this role must stop asking for it.
    for (const ch of gated) {
      const gate = parseRoleGate(ch.role_gate);
      const rest = gate.roles.filter(r => r !== roleId);
      ch.role_gate = rest.length ? JSON.stringify({ mode: gate.mode, roles: rest }) : null;
      yield tx.prepare('UPDATE channels SET role_gate = ? WHERE id = ?').run(ch.role_gate, ch.id);
    }
    const lost = yield* giving.settleEveryone(tx, perms, { gates: gated, viewers: yield* shownEverything(tx, holders) });
    return {
      audit: { action: 'role_delete', target_type: 'role', target_id: roleId, target_name: role?.name || null, details: { holders: names.map(r => r.name) } },
      show() {
        const shown = ctx.showRolesChange(holders, lost);
        ctx.broadcastChannelLists();
        return shown;
      },
    };
  });

  // ── Role channel access ─────────────────────────────────
  action('update-role-channel-access', { lacks: 'Only admins can edit role channel access', failure: 'Failed to update channel access' }, function* (tx, who, data) {
    const roleId = int(data.roleId);
    if (!roleId) return { error: 'Invalid role ID' };
    if (!Array.isArray(data.access)) return { error: 'Invalid access data' };
    // Channel access decides which channels a role's holders are put in, so
    // it follows the role hierarchy, never names a DM, and for anyone but an
    // admin only names channels the editor is in themselves. Otherwise it was
    // a way into private channels, and into other people's DMs.
    const role = yield roleById(tx, roleId);
    const refusal = yield* rankRefusal(tx, who, role, 'edit');
    if (refusal) return { error: refusal };
    if (!role) return { error: 'Role not found' };

    yield tx.prepare('DELETE FROM role_channel_access WHERE role_id = ?').run(roleId);
    for (const a of data.access.slice(0, 500)) {
      const channelId = int(a?.channelId);
      if (!channelId || !(a.grant || a.revoke) || !(yield* reaches(tx, who, channelId))) continue;
      yield tx.prepare('INSERT INTO role_channel_access (role_id, channel_id, grant_on_promote, revoke_on_demote) VALUES (?, ?, ?, ?)')
        .run(roleId, channelId, bit(a.grant), bit(a.revoke));
    }
    const linked = data.linkEnabled === undefined ? !!role.link_channel_access : !!data.linkEnabled;
    yield tx.prepare('UPDATE roles SET link_channel_access = ? WHERE id = ?').run(bit(linked), roleId);
    const access = yield tx.prepare(`SELECT c.name, a.grant_on_promote AS g, a.revoke_on_demote AS r
      FROM role_channel_access a JOIN channels c ON c.id = a.channel_id WHERE a.role_id = ? ORDER BY c.id`).all(roleId);
    return {
      audit: { action: 'role_channel_access', target_type: 'role', target_id: roleId, target_name: role.name,
        details: { grants: access.filter(a => a.g).map(a => a.name), revokes: access.filter(a => a.r).map(a => a.name), linked } },
    };
  });

  action('reapply-role-access', { lacks: 'Only admins can reapply access', failure: 'Failed to reapply access' }, function* (tx, who, data) {
    const roleId = int(data.roleId);
    if (!roleId) return { error: 'Invalid role ID' };
    const role = yield roleById(tx, roleId);
    if (!role) return { error: 'Role not found' };
    if (!role.link_channel_access) return { error: 'Channel access linking is not enabled for this role' };
    const refusal = yield* rankRefusal(tx, who, role, 'edit');
    if (refusal) return { error: refusal };

    const holders = yield* holdersOf(tx, roleId);
    const { n: channels } = yield tx.prepare(`SELECT COUNT(*) AS n FROM role_channel_access a JOIN channels c ON c.id = a.channel_id
      WHERE a.role_id = ? AND a.grant_on_promote = 1 AND c.is_dm = 0`).get(roleId);
    for (const userId of holders) yield* giving.linkedChannels(tx, roleId, userId, 'grant');
    return {
      reply: { affected: holders.length },
      audit: { action: 'role_access_reapply', target_type: 'role', target_id: roleId, target_name: role.name, details: { members: holders.length, channels } },
      show: ctx.broadcastChannelLists,
    };
  });

  // ── Reset roles to default ─────────────────────────────
  action('reset-roles-to-default', { lacks: 'Only admins can reset roles', failure: 'Failed to reset roles', adminOnly: true }, function* (tx, { perms }) {
    for (const table of ['user_role_perms', 'user_roles', 'role_permissions', 'role_channel_access', 'roles']) yield tx.exec('DELETE FROM ' + table);
    const { memberId } = yield* defaults.seedRolesSteps(tx);
    // The Admin role is part of the defaults a new server starts with, so a
    // reset makes it again and gives it to the admin, rather than leaving
    // admin_role_id pointing at the role that was just deleted.
    const adminRoleId = yield* defaults.createAdminRoleSteps(tx);
    yield tx.prepare("INSERT INTO server_settings (key, value) VALUES ('admin_role_id', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value").run(String(adminRoleId));
    const admin = yield tx.prepare('SELECT id FROM users WHERE is_admin = 1 LIMIT 1').get();
    if (admin) yield* defaults.grantAdminRoleSteps(tx, admin.id);
    yield tx.prepare('INSERT INTO user_roles (user_id, role_id, channel_id, granted_by) SELECT id, ?, NULL, NULL FROM users').run(memberId);

    // Nobody has the old roles any more, nor the channels they opened.
    const viewers = (yield tx.prepare('SELECT DISTINCT user_id FROM channel_members WHERE auto_all_channels = 1').all()).map(r => r.user_id);
    const gates = yield tx.prepare('SELECT id, code, role_gate FROM channels WHERE role_gate IS NOT NULL AND is_dm = 0').all();
    const lost = yield* giving.settleEveryone(tx, perms, { gates, viewers });
    return {
      audit: { action: 'roles_reset' },
      show() {
        // Every role was rebuilt, so everyone connected gets their own new
        // state; the broadcast only nudges open role managers.
        const shown = ctx.showRolesChange(null, lost);
        io.except('bot-sockets').emit('roles-updated');
        return shown;
      },
    };
  });
};
