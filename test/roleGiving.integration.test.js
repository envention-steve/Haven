'use strict';

// Giving roles and permissions to a person, taking them away and reading
// what they hold, over the real server on SQLite and PostgreSQL.

const assert = require('node:assert/strict');
const { setTimeout: wait } = require('node:timers/promises');
const { onBothServers, packet, emit } = require('./bothServers');

const ask = (socket, event, data) => socket.timeout(10000).emitWithAck(event, data);

async function setup(server) {
  const { db, account } = server;
  const role = async (name, level, perms = [], fields = {}) => {
    const columns = ['name', 'level', ...Object.keys(fields)];
    const { id } = await db.prepare(`INSERT INTO roles (${columns.join(', ')}) VALUES (${columns.map(() => '?').join(', ')}) RETURNING id`)
      .get(name, level, ...Object.values(fields));
    for (const perm of perms) await db.prepare('INSERT INTO role_permissions (role_id, permission, allowed) VALUES (?, ?, 1)').run(id, perm);
    return id;
  };
  const give = (user, roleId, channelId = null) =>
    db.prepare('INSERT INTO user_roles (user_id, role_id, channel_id) VALUES (?, ?, ?)').run(user.id, roleId, channelId);
  const except = (user, roleId, perm, allowed, channelId = null) =>
    db.prepare('INSERT INTO user_role_perms (user_id, role_id, channel_id, permission, allowed) VALUES (?, ?, ?, ?, ?)').run(user.id, roleId, channelId, perm, allowed);
  const held = async user => (await db.prepare('SELECT role_id, channel_id, custom_level FROM user_roles WHERE user_id = ? ORDER BY role_id, channel_id').all(user.id))
    .map(r => [r.role_id, r.channel_id, r.custom_level].join('/')).join(' ');
  const exceptions = async user => (await db.prepare('SELECT permission, allowed, channel_id FROM user_role_perms WHERE user_id = ? ORDER BY permission').all(user.id))
    .map(r => `${r.permission}=${r.allowed}${r.channel_id ? '@' + r.channel_id : ''}`).join(' ');
  const isIn = async (user, channel) => !!(await db.prepare('SELECT 1 FROM channel_members WHERE channel_id = ? AND user_id = ?').get(channel.id, user.id));
  const audits = async action => (await db.prepare('SELECT target_id, details FROM audit_log WHERE action = ? ORDER BY id').all(action))
    .map(r => ({ target: r.target_id, ...JSON.parse(r.details) }));
  const people = {};
  for (const name of ['mod', 'peer', 'bob', 'carol']) people[name] = await account(name);
  people.admin = await account('host', { isAdmin: true });
  const lead = await role('Lead', 50, ['promote_user', 'manage_roles', 'kick_user', 'use_tts']);
  const helper = await role('Helper', 20, ['use_tts']);
  await give(people.mod, lead);
  await give(people.peer, lead);
  return { ...server, ...people, role, give, except, held, exceptions, isIn, audits, lead, helper };
}

onBothServers('a role is given, changed and taken away', async (t, server) => {
  const { admin, mod, bob, carol, helper, held, exceptions, except, audits, connect, channelWith } = await setup(server);
  const { channel, clients: [A, B] } = await channelWith([admin, bob], 'lounge', 'aaaa0001');
  const M = await connect(mod.token);
  const B2 = await connect(bob.token);

  const pushed = Promise.all([B, B2].map(s => packet(s, 'roles-updated', d => d?.effectiveLevel === 30)));
  const members = packet(A, 'online-users', d => {
    const them = d.users.find(u => u.id === bob.id);
    return them?.role?.level === 30 || them?.effectiveLevel === 30; // SQLite, PostgreSQL
  });
  assert.deepEqual(await ask(M, 'assign-role', { userId: bob.id, roleId: helper, customLevel: 30 }), { success: true });
  for (const state of await pushed) {
    assert.deepEqual(state.roles.map(r => r.id), [helper]);
    assert.deepEqual([state.permissions, state.globalPermissions], [['use_tts'], ['use_tts']]);
  }
  await members;
  assert.equal(await held(bob), `${helper}//30`);

  // Given again it is replaced, and the same role in one channel is its own.
  assert.ok((await ask(M, 'promote-user', { userId: bob.id, roleId: helper })).success);
  assert.ok((await ask(A, 'assign-role', { userId: bob.id, roleId: helper, channelId: channel.id })).success);
  assert.equal((await held(bob)).split(' ').sort().join(' '), [`${helper}//`, `${helper}/${channel.id}/`].sort().join(' '));

  // Someone in a channel's role sees it; a stranger to the channel does not.
  const seen = packet(M, 'user-roles');
  assert.deepEqual((await ask(M, 'get-user-roles', { userId: bob.id })).roles.map(r => r.channel_id), [null]);
  assert.equal((await seen).highestRole.id, helper);
  for (const s of [A, B]) assert.equal((await ask(s, 'get-user-roles', { userId: bob.id })).roles.length, 2);
  assert.ok((await ask(M, 'get-user-roles', { userId: 'x' })).error);

  // Its exceptions leave with it, in its own scope only.
  await except(bob, helper, 'use_voice', 1);
  await except(bob, helper, 'pin_message', 1, channel.id);
  const lost = packet(B2, 'roles-updated', d => d?.globalPermissions.length === 0);
  assert.deepEqual(await ask(M, 'revoke-role', { userId: bob.id, roleId: helper }), { success: true, message: 'Revoked role from bob' });
  await lost;
  assert.equal(await held(bob), `${helper}/${channel.id}/`);
  assert.equal(await exceptions(bob), `pin_message=1@${channel.id}`);
  assert.ok((await ask(A, 'revoke-role', { userId: bob.id, roleId: helper, channelId: channel.id })).success);
  assert.equal(await held(bob) + await exceptions(bob), '');

  assert.deepEqual(await audits('role_assign'), [
    { target: bob.id, roleId: helper, roleName: 'Helper', channelId: null, customLevel: 30 },
    { target: bob.id, roleId: helper, roleName: 'Helper', channelId: null },
    { target: bob.id, roleId: helper, roleName: 'Helper', channelId: channel.id, customLevel: null },
  ]);
  assert.deepEqual((await audits('role_revoke')).map(r => r.channelId), [null, channel.id]);
  assert.equal((await ask(A, 'assign-role', { userId: 99999, roleId: helper })).error, 'Failed to assign role');
  assert.equal((await ask(A, 'promote-user', { userId: 99999, roleId: helper })).error, 'Failed to promote user');
  assert.equal(await held(carol), '');
});

onBothServers('who may give and take roles', async (t, server) => {
  const { db, admin, mod, peer, bob, carol, role, give, helper, lead, held, except, connect, channelWith } = await setup(server);
  const { channel: hidden } = await channelWith([admin], 'hidden', 'aaaa0002');
  const { channel: open } = await channelWith([admin], 'open', 'aaaa0003');
  const { channel: dm } = await channelWith([], 'dm', 'aaaa0004', { is_dm: 1 });
  for (const ch of [open, dm]) await db.prepare('INSERT INTO channel_members (channel_id, user_id) VALUES (?, ?)').run(ch.id, mod.id);
  const M = await connect(mod.token);
  const B = await connect(bob.token);
  const A = await connect(admin.token);
  const low = await role('Low', 1);
  await give(carol, helper);
  const before = async () => [await held(mod), await held(peer), await held(bob), await held(carol)].join('|');
  const start = await before();
  const refused = async (socket, event, data, why) => assert.equal((await ask(socket, event, data)).error, why, event + ' ' + JSON.stringify(data));

  const LACK = { 'assign-role': 'You lack permission to assign roles', 'revoke-role': 'You lack permission to revoke roles', 'promote-user': 'You lack the promote_user permission' };
  const SELF = { 'promote-user': 'Cannot promote yourself' };
  const NONE = { 'promote-user': 'Invalid parameters' };
  for (const event of ['assign-role', 'revoke-role', 'promote-user']) {
    await refused(B, event, { userId: carol.id, roleId: low }, LACK[event]);
    await refused(M, event, { userId: carol.id }, NONE[event] || 'Missing userId or roleId');
    await refused(M, event, { userId: mod.id, roleId: low }, SELF[event] || 'You cannot modify your own roles');
    // Equal to their own level is as far out of reach as above it.
    await refused(M, event, { userId: bob.id, roleId: lead }, `You can only ${event === 'revoke-role' ? 'revoke' : 'assign'} roles below your level (50)`);
    for (const userId of [peer.id, admin.id]) await refused(M, event, { userId, roleId: helper }, 'You can only change roles for people ranked below you');
    for (const channelId of [hidden.id, dm.id, 99999]) await refused(M, event, { userId: bob.id, roleId: helper, channelId }, 'Channel not found');
  }
  await refused(A, 'promote-user', { userId: admin.id, roleId: low }, 'Cannot promote yourself');
  for (const event of ['assign-role', 'promote-user']) {
    for (const s of [M, A]) await refused(s, event, { userId: bob.id, roleId: 99999 }, 'Role not found');
  }
  await refused(M, 'revoke-role', { userId: bob.id, roleId: helper }, 'They do not have that role');
  await refused(M, 'revoke-role', { userId: carol.id, roleId: helper, channelId: open.id }, 'They do not have that role');
  await refused(M, 'assign-role', { userId: bob.id, roleId: helper, customLevel: 50 }, 'Custom level must be below your level (50)');

  // Rank in the channel counts for a role given in that channel.
  await give(bob, lead, open.id);
  for (const event of ['assign-role', 'revoke-role', 'promote-user']) {
    await refused(M, event, { userId: bob.id, roleId: helper, channelId: open.id }, 'You can only change roles for people ranked below you');
  }
  await db.prepare('DELETE FROM user_roles WHERE user_id = ? AND channel_id = ?').run(bob.id, open.id);

  // A low role is still not theirs to give when it carries more than they
  // have, or opens a channel they are not in.
  const keys = await role('Keys', 5, ['use_tts', 'manage_server']);
  const pins = await role('Pins', 5, ['pin_message']);
  const linked = await role('Linked', 5);
  await db.prepare('INSERT INTO role_channel_access (role_id, channel_id, grant_on_promote) VALUES (?, ?, 1)').run(linked, hidden.id);
  const gated = await role('Gated', 5);
  await db.prepare('UPDATE channels SET role_gate = ? WHERE id = ?').run(JSON.stringify({ mode: 'any', roles: [gated] }), open.id);
  // Holding a permission in one channel does not make it theirs to give.
  await except(mod, lead, 'pin_message', 1, open.id);
  await except(mod, lead, 'manage_server', 1);
  for (const event of ['assign-role', 'promote-user']) {
    await refused(M, event, { userId: bob.id, roleId: keys }, 'Keys carries permissions you do not have (manage_server)');
    await refused(M, event, { userId: bob.id, roleId: pins }, 'Pins carries permissions you do not have (pin_message)');
    await refused(M, event, { userId: bob.id, roleId: linked }, 'Linked opens channels you are not in');
    await refused(M, event, { userId: bob.id, roleId: gated }, 'Gated opens channels you are not in');
  }
  assert.equal(await before(), start, 'nothing was saved');

  // The admin may, themselves included.
  for (const userId of [bob.id, admin.id]) assert.ok((await ask(A, 'assign-role', { userId, roleId: keys, customLevel: 99 })).success);
  assert.ok((await ask(A, 'revoke-role', { userId: admin.id, roleId: keys })).success);
});

onBothServers('permissions sent along with a role', async (t, server) => {
  const { admin, mod, bob, helper, exceptions, connect, channelWith } = await setup(server);
  const { channel, clients: [A] } = await channelWith([admin, mod], 'perms', 'aaaa0005');
  const M = await connect(mod.token);
  const send = (socket, customPerms, channelId) => ask(socket, 'assign-role', { userId: bob.id, roleId: helper, customPerms, channelId });
  // Kept: one they hold. Dropped: one they lack, an admin-only one, no such one.
  assert.ok((await send(M, ['kick_user', 'pin_message', 'manage_roles', 'nonsense', 7])).success);
  assert.equal(await exceptions(bob), 'kick_user=1 use_tts=0');
  assert.ok((await send(M, ['use_tts'])).success);
  assert.equal(await exceptions(bob), '');
  assert.ok((await send(A, ['use_tts', 'manage_server', 'nonsense'])).success);
  assert.ok((await send(M, ['use_tts', 'kick_user'], channel.id)).success);
  assert.equal(await exceptions(bob), `kick_user=1@${channel.id} manage_server=1`);
  // Without a list the exceptions stay as they are.
  assert.ok((await send(M, undefined, channel.id)).success);
  assert.equal(await exceptions(bob), `kick_user=1@${channel.id} manage_server=1`);
});

onBothServers('channels that come and go with a role', async (t, server) => {
  const { db, admin, bob, carol, role, give, helper, isIn, connect, channelWith, drain } = await setup(server);
  const { channel: linked, clients: [A, C] } = await channelWith([admin, carol], 'linked', 'aaaa0006', { is_private: 1 });
  const { channel: gated } = await channelWith([admin], 'gated', 'aaaa0007');
  const { channel: kept } = await channelWith([admin, bob], 'kept', 'aaaa0008');
  const { channel: dm } = await channelWith([], 'dm', 'aaaa0009', { is_dm: 1 });
  const key = await role('Key', 10, [], { link_channel_access: 1 });
  for (const ch of [linked, dm]) {
    await db.prepare('INSERT INTO role_channel_access (role_id, channel_id, grant_on_promote, revoke_on_demote) VALUES (?, ?, 1, 1)').run(key, ch.id);
  }
  await db.prepare('UPDATE channels SET role_gate = ? WHERE id = ?').run(JSON.stringify({ mode: 'any', roles: [key] }), gated.id);
  const phone = await connect(bob.token);
  const desk = await connect(bob.token);
  const lists = has => Promise.all([phone, desk].map(s => packet(s, 'channels-list', list =>
    [linked, gated].every(ch => list.some(c => c.id === ch.id) === has) && list.some(c => c.id === kept.id))));

  const opened = lists(true);
  assert.ok((await ask(A, 'assign-role', { userId: bob.id, roleId: key })).success);
  await opened;
  assert.deepEqual([await isIn(bob, linked), await isIn(bob, gated), await isIn(bob, dm)], [true, true, false]);
  for (const s of [phone, desk]) await emit(s, 'enter-channel', 'online-users', { code: linked.code });

  const got = [];
  for (const s of [phone, desk]) s.on('new-message', m => got.push(m.message.content));
  const live = Promise.all([phone, desk].map(s => packet(s, 'new-message')));
  C.emit('send-message', { code: linked.code, content: 'first' });
  await live;
  const closed = lists(false);
  assert.ok((await ask(A, 'revoke-role', { userId: bob.id, roleId: key })).success);
  await closed;
  assert.deepEqual([await isIn(bob, linked), await isIn(bob, gated), await isIn(bob, kept)], [false, false, true]);
  await emit(C, 'send-message', 'new-message', { code: linked.code, content: 'second' });
  for (const s of [phone, desk]) await drain(s);
  assert.deepEqual(got, ['first', 'first'], 'neither device still hears the channel');

  // A role that shows every channel joins them, and leaves them again.
  const watcher = await role('Watcher', 15, ['view_all_channels']);
  await give(bob, helper);
  const all = lists(true);
  assert.ok((await ask(A, 'assign-role', { userId: bob.id, roleId: watcher })).success);
  // The gate still hides its channel from someone without the role.
  await db.prepare('UPDATE channels SET role_gate = NULL WHERE id = ?').run(gated.id);
  phone.emit('get-channels'); desk.emit('get-channels');
  await all;
  const none = lists(false);
  assert.ok((await ask(A, 'revoke-role', { userId: bob.id, roleId: watcher })).success);
  await none;
  assert.deepEqual([await isIn(bob, linked), await isIn(bob, kept)], [false, true]);

  // The same through an exception instead of a role.
  for (const allowed of [true, false]) {
    const list = lists(allowed);
    assert.ok((await ask(A, 'set-user-server-perm', { userId: bob.id, permission: 'view_all_channels', allowed })).success);
    await list;
    assert.equal(await isIn(bob, linked), allowed);
  }
});

onBothServers('exceptions for one person', async (t, server) => {
  const { db, admin, mod, peer, bob, carol, give, except, helper, lead, held, exceptions, audits, connect } = await setup(server);
  const [A, M, C] = await Promise.all([admin, mod, carol].map(p => connect(p.token)));
  await db.prepare('UPDATE roles SET auto_assign = 0').run();
  await give(bob, helper);
  const EVENTS = {
    'set-user-server-perm': { permission: 'use_tts', allowed: false },
    'set-user-server-perms': { permissions: ['use_tts'] },
    'reset-user-server-perms': {},
  };
  for (const [event, data] of Object.entries(EVENTS)) {
    const why = async (socket, userId, error) => assert.equal((await ask(socket, event, { ...data, userId })).error, error, event);
    await why(C, bob.id, 'Only admins can manage permissions');
    await why(M, mod.id, 'You cannot change your own permissions here');
    await why(A, 99999, 'User not found');
    await why(M, admin.id, 'The host already has every permission');
    await why(M, peer.id, 'You can only edit people below your level (50)');
    assert.ok((await ask(M, event, { ...data, userId: 'x' })).error);
  }
  for (const permission of ['pin_message', 'manage_server']) {
    assert.equal((await ask(M, 'set-user-server-perm', { userId: bob.id, permission, allowed: true })).error, 'You can only hand out permissions you have yourself');
  }
  assert.equal((await ask(A, 'set-user-server-perm', { userId: bob.id, permission: 'nonsense', allowed: true })).error, 'Invalid request');
  assert.equal((await ask(A, 'set-user-server-perm', { userId: carol.id, permission: 'use_tts', allowed: true })).error, 'This user has no role to attach permissions to');
  assert.equal((await ask(A, 'set-user-server-perms', { userId: carol.id, permissions: ['use_tts'] })).error, 'This user has no role to attach permissions to');
  assert.equal(await exceptions(bob) + await held(carol), '');

  // Kept only while it differs from what the roles give.
  const set = (socket, permission, allowed) => ask(socket, 'set-user-server-perm', { userId: bob.id, permission, allowed });
  assert.deepEqual(await set(M, 'kick_user', true), { success: true, permissions: ['use_tts', 'kick_user'], exception: true });
  assert.deepEqual(await set(M, 'use_tts', false), { success: true, permissions: ['kick_user'], exception: true });
  assert.deepEqual(await set(M, 'use_tts', true), { success: true, permissions: ['use_tts', 'kick_user'], exception: false });
  assert.ok((await set(A, 'manage_server', true)).success);
  assert.equal(await exceptions(bob), 'kick_user=1 manage_server=1');

  // The old event replaces them all, but not what its sender may not touch.
  const many = await ask(M, 'set-user-server-perms', { userId: bob.id, permissions: ['delete_channel', 'pin_message'], known: ['use_tts', 'kick_user', 'manage_server'] });
  assert.deepEqual(many, { success: true, permissions: ['manage_server'], roleIds: [helper] });
  assert.equal(await exceptions(bob), 'manage_server=1 use_tts=0');
  const reset = await ask(M, 'reset-user-server-perms', { userId: bob.id });
  assert.deepEqual([reset.cleared, reset.permissions.sort()], [1, ['manage_server', 'use_tts']]);
  await except(bob, helper, 'pin_message', 1);
  assert.equal((await ask(A, 'reset-user-server-perms', { userId: bob.id })).cleared, 2);
  assert.equal(await exceptions(bob), '');

  // The old event also goes by the level of the role itself, not only by a
  // custom one given with it.
  await db.prepare('INSERT INTO user_roles (user_id, role_id, custom_level) VALUES (?, ?, 5)').run(carol.id, lead);
  assert.equal((await ask(M, 'set-user-server-perms', { userId: carol.id, permissions: [] })).error, 'You can only edit people below your level (50)');
  await db.prepare('DELETE FROM user_roles WHERE user_id = ?').run(carol.id);

  // Someone without a role gets the automatic one to hang them on.
  await db.prepare('UPDATE roles SET auto_assign = 1 WHERE id = ?').run(helper);
  assert.ok((await ask(M, 'set-user-server-perm', { userId: carol.id, permission: 'kick_user', allowed: true })).success);
  assert.equal(await held(carol) + await exceptions(carol), `${helper}//kick_user=1`);
  assert.deepEqual((await audits('user_perms_update'))[0], { target: bob.id, permission: 'kick_user', allowed: true, exception: true });
  assert.equal((await audits('user_perms_reset')).length, 2);
});

onBothServers('a change waits for the one before it', async (t, server) => {
  if (server.kind !== 'postgres') return; // SQLite does one at a time
  const { db, mod, bob, helper, held, connect } = await setup(server);
  const M = await connect(mod.token);
  let answer;
  await db.withTransaction(async tx => {
    // Someone is taking the Lead role from the mod at this very moment.
    await tx.prepare('SELECT id FROM users WHERE id = ? FOR NO KEY UPDATE').get(mod.id);
    await tx.prepare('DELETE FROM user_roles WHERE user_id = ?').run(mod.id);
    answer = ask(M, 'assign-role', { userId: bob.id, roleId: helper });
    await wait(500);
  });
  assert.equal((await answer).error, 'You lack permission to assign roles');
  assert.equal(await held(bob), '');
});
