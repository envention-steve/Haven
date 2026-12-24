'use strict';

// Making, editing, deleting and resetting roles, the channels a role opens
// and the groups people pick for themselves, over the real server on SQLite
// and PostgreSQL.

const assert = require('node:assert/strict');
const { setTimeout: wait } = require('node:timers/promises');
const jwt = require('jsonwebtoken');
const { onBothServers, packet, emit } = require('./bothServers');

const ask = (socket, event, data) => socket.timeout(10000).emitWithAck(event, data);

async function setup(server) {
  const { db, account, connect } = server;
  const role = async (name, level, perms = [], fields = {}) => {
    const columns = ['name', 'level', ...Object.keys(fields)];
    const { id } = await db.prepare(`INSERT INTO roles (${columns.join(', ')}) VALUES (${columns.map(() => '?').join(', ')}) RETURNING id`)
      .get(name, level, ...Object.values(fields));
    for (const perm of perms) await db.prepare('INSERT INTO role_permissions (role_id, permission, allowed) VALUES (?, ?, 1)').run(id, perm);
    return id;
  };
  const give = (user, roleId, customLevel = null) =>
    db.prepare('INSERT INTO user_roles (user_id, role_id, channel_id, custom_level) VALUES (?, ?, NULL, ?)').run(user.id, roleId, customLevel);
  const row = id => db.prepare('SELECT * FROM roles WHERE id = ?').get(id);
  const perms = async id => (await db.prepare('SELECT permission FROM role_permissions WHERE role_id = ? AND allowed = 1 ORDER BY permission').all(id)).map(r => r.permission);
  const held = async user => (await db.prepare('SELECT role_id FROM user_roles WHERE user_id = ? ORDER BY role_id').all(user.id)).map(r => r.role_id);
  const channel = async (name, code, members = [], fields = {}) => {
    const columns = ['name', 'code', ...Object.keys(fields)];
    const ch = await db.prepare(`INSERT INTO channels (${columns.join(', ')}) VALUES (${columns.map(() => '?').join(', ')}) RETURNING id, code, name`)
      .get(name, code, ...Object.values(fields));
    for (const person of members) await db.prepare('INSERT INTO channel_members (channel_id, user_id) VALUES (?, ?)').run(ch.id, person.id);
    return ch;
  };
  const isIn = async (user, ch) => !!(await db.prepare('SELECT 1 FROM channel_members WHERE channel_id = ? AND user_id = ?').get(ch.id, user.id));
  const linked = async id => (await db.prepare('SELECT channel_id, grant_on_promote AS g, revoke_on_demote AS r FROM role_channel_access WHERE role_id = ? ORDER BY channel_id').all(id))
    .map(a => [a.channel_id, a.g, a.r].join('/')).join(' ');
  const link = (roleId, ch, grant = 1, revoke = 1) =>
    db.prepare('INSERT INTO role_channel_access (role_id, channel_id, grant_on_promote, revoke_on_demote) VALUES (?, ?, ?, ?)').run(roleId, ch.id, grant, revoke);
  const audits = async action => (await db.prepare('SELECT target_id, target_name, details FROM audit_log WHERE action = ? ORDER BY id').all(action))
    .map(a => ({ target: a.target_id, name: a.target_name, ...JSON.parse(a.details || '{}') }));
  const people = { admin: await account('host', { isAdmin: true }) };
  for (const name of ['mod', 'peer', 'bob', 'carol']) people[name] = await account(name);
  // Someone in no channel would be put into the open ones on arrival.
  await channel('home', 'eeee0001', Object.values(people));
  const lead = await role('Lead', 50, ['manage_roles', 'promote_user', 'kick_user', 'use_tts']);
  await give(people.mod, lead);
  const [A, M, C] = await Promise.all([people.admin, people.mod, people.carol].map(p => connect(p.token)));
  const refused = async (socket, event, data, error) => assert.equal((await ask(socket, event, data)).error, error, `${event} ${JSON.stringify(data)}`);
  return { ...server, ...people, role, give, row, perms, held, channel, isIn, linked, link, audits, lead, A, M, C, refused };
}

const below = 'You can only edit roles below your level (50)';
const holder = 'Someone holds this role at or above your level (50)';
const current = 'The current automatic role is one you could not give out, so only the admin can replace it';
const opens = 'This role opens channels you are not in';

// A person's devices, and a way to know what they still hear in a channel.
async function devices({ connect }, person) {
  const all = await Promise.all([connect(person.token), connect(person.token)]);
  const lists = test => Promise.all(all.map(s => packet(s, 'channels-list', test)));
  const heard = async (server, from, ch) => {
    const got = [];
    const listen = m => got.push(m.message.content);
    for (const s of all) s.on('new-message', listen);
    await emit(from, 'send-message', 'new-message', { code: ch.code, content: 'anyone there?' });
    for (const s of all) await server.drain(s);
    for (const s of all) s.off('new-message', listen);
    return got.length;
  };
  const open = async () => {
    const list = lists(() => true);
    for (const s of all) s.emit('get-channels');
    return list;
  };
  return { all, lists, heard, open };
}

onBothServers('a role is made, edited and deleted', async (t, server) => {
  const { db, admin, bob, carol, give, row, perms, channel, held, audits, connect, A, M, C, refused } = await setup(server);
  const look = { name: ' Artist ', level: 20, color: '#abc', color2: '#112233', shimmer: true, transparent: true, icon: '/uploads/a.png' };
  const { success, roleId } = await ask(A, 'create-role', { ...look, maxUploadMb: 50, permissions: ['use_tts', 'view_all_channels', 'nonsense', 'use_tts'] });
  assert.ok(success && roleId);
  const made = await row(roleId);
  assert.deepEqual([made.name, made.level, made.scope, made.color, made.color2, made.color_shimmer, made.transparent, made.auto_assign, made.icon, made.max_upload_mb],
    ['Artist', 20, 'server', '#abc', '#112233', 1, 1, 0, '/uploads/a.png', 50]);
  assert.deepEqual(await perms(roleId), ['use_tts', 'view_all_channels']);
  const odd = (await ask(A, 'create-role', { name: 'Odd', level: 120, scope: 'channel', color: 'red', shimmer: true, icon: 'http://x/a.png', maxUploadMb: 0 })).roleId;
  const plain = await row(odd);
  assert.deepEqual([plain.level, plain.scope, plain.color, plain.color_shimmer, plain.icon, plain.max_upload_mb], [25, 'channel', null, 0, null, null]);
  const zero = (await ask(A, 'create-role', { name: 'Zero', level: 0, permissions: ['use_tts'] })).roleId;
  assert.deepEqual(await perms(zero), []);

  // Someone other than the admin gives only what they have, and no upload limit.
  const mine = (await ask(M, 'create-role', { name: 'Kicker', level: 10, maxUploadMb: 900, permissions: ['kick_user', 'pin_message', 'manage_roles'] })).roleId;
  assert.deepEqual([await perms(mine), (await row(mine)).max_upload_mb], [['kick_user'], null]);
  for (const name of ['', 'x'.repeat(31), 5]) await refused(M, 'create-role', { name, level: 1 }, 'Role name required (1-30 chars)');

  // Everyone holding a role hears of the change on each device; others only
  // that the list of roles changed.
  await give(bob, roleId);
  const [phone, desk] = await Promise.all([connect(bob.token), connect(bob.token)]);
  const room = await channel('room', 'aaaa0009', [admin, bob]);
  await emit(phone, 'enter-channel', 'online-users', { code: room.code });
  await emit(A, 'enter-channel', 'online-users', { code: room.code });
  const levelOf = level => packet(A, 'online-users', d => {
    const them = d.channelCode === room.code && d.users.find(u => u.id === bob.id);
    return them && (them.role?.level === level || them.effectiveLevel === level); // SQLite, PostgreSQL
  });
  const members = levelOf(30);
  const told = Promise.all([phone, desk].map(s => packet(s, 'roles-updated', d => d?.effectiveLevel === 30)));
  const nudged = packet(C, 'roles-updated', d => d === undefined);
  const edited = await ask(A, 'update-role', { roleId, name: 'Painter', level: 30, color2: null, mentionable: false, showOnProfile: false, transparent: false,
    icon: null, maxUploadMb: 70, linkChannelAccess: true, permissions: ['kick_user', 'use_tts'] });
  assert.deepEqual(edited.roles.find(r => r.id === roleId).permissions.sort(), ['kick_user', 'use_tts']);
  for (const state of await told) assert.deepEqual([state.permissions.sort(), state.roles.map(r => r.name)], [['kick_user', 'use_tts'], ['Painter']]);
  await Promise.all([nudged, members]);
  const now = await row(roleId);
  assert.deepEqual([now.name, now.level, now.color, now.color2, now.color_shimmer, now.transparent, now.mentionable, now.show_on_profile, now.icon, now.link_channel_access, now.max_upload_mb],
    ['Painter', 30, '#abc', null, 0, 0, 0, 0, null, 1, 70]);
  assert.deepEqual(await audits('role_update'), [{ target: roleId, name: 'Artist', name: { from: 'Artist', to: 'Painter' }, level: { from: 20, to: 30 }, added: ['kick_user'],
    removed: ['view_all_channels'], color: '#abc', transparent: false, mentionable: false, showOnProfile: false, icon: 'removed', linkChannelAccess: true, maxUploadMb: 70 }]);
  // Saving it as it was adds no entry.
  assert.ok((await ask(A, 'update-role', { roleId, name: 'Painter', permissions: ['kick_user', 'use_tts'] })).success);
  assert.equal((await audits('role_update')).length, 1);

  // An editor changes only what they have; the rest of the role stays.
  await db.prepare("INSERT INTO role_permissions (role_id, permission, allowed) VALUES (?, 'pin_message', 1), (?, 'manage_server', 1)").run(roleId, roleId);
  assert.ok((await ask(M, 'update-role', { roleId, maxUploadMb: 900, permissions: ['use_tts', 'ban_user', 'manage_roles'] })).success);
  assert.deepEqual([await perms(roleId), (await row(roleId)).max_upload_mb], [['manage_server', 'pin_message', 'use_tts'], 70]);

  // One automatic role at a time.
  assert.ok((await ask(A, 'update-role', { roleId: mine, autoAssign: true })).success);
  assert.deepEqual((await db.prepare('SELECT id FROM roles WHERE auto_assign = 1').all()).map(r => r.id), [mine]);
  assert.equal((await audits('role_update')).at(-1).autoAssignTakenFrom, 'Member');
  const next = (await ask(M, 'create-role', { name: 'Newcomer', level: 1, autoAssign: true })).roleId;
  assert.deepEqual((await db.prepare('SELECT id FROM roles WHERE auto_assign = 1').all()).map(r => r.id), [next]);

  // Level 0 makes it a group, which gives nothing.
  assert.ok((await ask(A, 'update-role', { roleId, level: 0, permissions: ['use_tts'] })).success);
  assert.deepEqual(await perms(roleId), []);

  await give(carol, mine);
  await give(bob, mine);
  const gone = Promise.all([phone, desk].map(s => packet(s, 'roles-updated', d => d && !d.roles.some(r => r.id === mine))));
  assert.deepEqual(await ask(M, 'delete-role', { roleId: mine }), { success: true });
  for (const state of await gone) assert.deepEqual(state.permissions, []);
  assert.deepEqual([await row(mine) || null, await perms(mine), await held(carol)], [null, [], []]);
  const [deleted] = await audits('role_delete');
  assert.deepEqual([deleted.target, deleted.name, deleted.holders.sort()], [mine, 'Kicker', ['bob', 'carol']]);
  const created = await audits('role_create');
  assert.deepEqual([created.length, created[0].target, created[0].permissions.sort(), created[0].level], [5, roleId, ['use_tts', 'view_all_channels'], 20]);
});

onBothServers('who may make, edit and delete a role', async (t, server) => {
  const { db, mod, peer, role, give, row, perms, channel, link, audits, lead, A, M, C, refused } = await setup(server);
  const low = await role('Low', 10, ['use_tts']);
  const worn = await role('Worn', 10);
  await give(peer, worn, 50);
  const strong = await role('Strong', 10, ['pin_message']);
  const secret = await channel('secret', 'aaaa0001');
  const door = await role('Door', 10);
  await link(door, secret);
  const EVERY = { 'create-role': 'create roles', 'update-role': 'edit roles', 'delete-role': 'delete roles',
    'update-role-channel-access': 'edit role channel access', 'reapply-role-access': 'reapply access', 'reset-roles-to-default': 'reset roles' };
  for (const [event, what] of Object.entries(EVERY)) await refused(C, event, { roleId: low, name: 'X', level: 1, access: [] }, 'Only admins can ' + what);
  await refused(M, 'reset-roles-to-default', {}, 'Only admins can reset roles');

  await refused(M, 'create-role', { name: 'Peer', level: 50 }, 'You can only create roles below your level (50)');
  await refused(M, 'create-role', { name: 'Auto', level: 1, autoAssign: true }, current);

  await refused(A, 'update-role', { roleId: 99999, name: 'X' }, 'Role not found');
  await refused(M, 'update-role', { roleId: lead, name: 'X' }, below);
  await refused(M, 'update-role', { roleId: low, level: 50 }, "A role's level must stay below your own (50)");
  await refused(M, 'update-role', { roleId: worn, name: 'X' }, holder);
  await refused(M, 'update-role', { roleId: strong, autoAssign: true }, 'You can only make a role automatic, or stop it being automatic, if you could give it out yourself');
  await refused(M, 'update-role', { roleId: low, autoAssign: true }, current);
  await refused(M, 'update-role', { roleId: door, linkChannelAccess: true }, opens);
  await refused(M, 'update-role', { roleId: strong, level: 0 }, 'Strong carries permissions you do not have (pin_message)');
  assert.deepEqual([(await row(low)).level, (await row(door)).link_channel_access, await perms(strong)], [10, 0, ['pin_message']]);
  // A direct message never counts as a channel they are in.
  const dm = await channel('dm', 'aaaa0002', [mod], { is_dm: 1 });
  const talk = await role('Talk', 10);
  await link(talk, dm);
  await refused(M, 'update-role', { roleId: talk, linkChannelAccess: true }, opens);

  await refused(M, 'delete-role', { roleId: lead }, 'You can only delete roles below your level (50)');
  await refused(M, 'delete-role', { roleId: 99999 }, 'You can only delete roles below your level (50)');
  await refused(M, 'delete-role', { roleId: worn }, holder);
  await refused(M, 'delete-role', { roleId: strong }, 'Strong carries permissions you do not have (pin_message)');
  const key = await role('Key', 10);
  await give(mod, key);
  await channel('gated', 'aaaa0003', [mod], { role_gate: JSON.stringify({ mode: 'any', roles: [key] }) });
  await refused(M, 'delete-role', { roleId: key }, 'A channel requires this role. Change who can open that channel first, or ask the admin');
  for (const id of [lead, worn, strong, key]) assert.ok(await row(id));

  for (const [roleId, error] of [[lead, below], [99999, below], [worn, holder]]) {
    await refused(M, 'update-role-channel-access', { roleId, access: [] }, error);
  }
  await refused(M, 'update-role-channel-access', { roleId: 'x', access: [] }, 'Invalid role ID');
  await refused(M, 'update-role-channel-access', { roleId: low }, 'Invalid access data');
  await refused(M, 'reapply-role-access', {}, 'Invalid role ID');
  await refused(M, 'reapply-role-access', { roleId: 99999 }, 'Role not found');
  await refused(M, 'reapply-role-access', { roleId: low }, 'Channel access linking is not enabled for this role');
  await db.prepare('UPDATE roles SET link_channel_access = 1').run();
  await refused(M, 'reapply-role-access', { roleId: lead }, below);
  await refused(M, 'reapply-role-access', { roleId: worn }, holder);
  assert.deepEqual([(await audits('role_update')).length, (await audits('role_delete')).length, (await audits('role_access_reapply')).length], [0, 0, 0]);
});

onBothServers('the channels a role opens', async (t, server) => {
  const { admin, mod, bob, role, give, row, channel, isIn, linked, link, audits, A, M } = await setup(server);
  const open = await channel('open', 'bbbb0001', [admin, mod]);
  const both = await channel('both', 'bbbb0002', [mod]);
  const hidden = await channel('hidden', 'bbbb0003');
  const dm = await channel('dm', 'bbbb0004', [mod], { is_dm: 1 });
  const shut = await channel('shut', 'bbbb0005', [mod], { role_gate: '{"mode":"any","roles":[99999]}' });
  const helper = await role('Helper', 20);
  await give(bob, helper);
  const rows = [[open, 1, 0], [both, 1, 1], [hidden, 1, 1], [dm, 1, 1], [shut, 1, 1]].map(([ch, grant, revoke]) => ({ channelId: ch.id, grant: !!grant, revoke: !!revoke }));

  // Only channels the editor is in, and never a direct message.
  assert.deepEqual(await ask(M, 'update-role-channel-access', { roleId: helper, access: [...rows, { channelId: 99999, grant: true }, { channelId: 'x' }], linkEnabled: true }), { success: true });
  assert.equal(await linked(helper), `${open.id}/1/0 ${both.id}/1/1`);
  assert.equal((await row(helper)).link_channel_access, 1);
  assert.equal(await isIn(bob, open), false, 'saving it lets nobody in');
  assert.deepEqual((await audits('role_channel_access'))[0], { target: helper, name: 'Helper', grants: ['open', 'both'], revokes: ['both'], linked: true });
  assert.ok((await ask(A, 'update-role-channel-access', { roleId: helper, access: rows })).success);
  assert.equal(await linked(helper), `${open.id}/1/0 ${both.id}/1/1 ${hidden.id}/1/1 ${shut.id}/1/1`);
  assert.equal((await row(helper)).link_channel_access, 1);
  assert.ok((await ask(A, 'update-role-channel-access', { roleId: helper, access: [{ channelId: open.id, grant: true }, { channelId: both.id, revoke: true }] })).success);
  assert.equal(await linked(helper), `${open.id}/1/0 ${both.id}/0/1`);

  // Applied to the people who already hold it, never into a direct message.
  await link(helper, dm);
  const phones = await devices(server, bob);
  await phones.open();
  const lists = phones.lists(l => l.some(c => c.code === open.code));
  assert.deepEqual(await ask(M, 'reapply-role-access', { roleId: helper }), { success: true, affected: 1 });
  await lists;
  assert.deepEqual([await isIn(bob, open), await isIn(bob, both), await isIn(bob, dm)], [true, false, false]);
  assert.deepEqual((await audits('role_access_reapply'))[0], { target: helper, name: 'Helper', members: 1, channels: 1 });
  assert.equal(await phones.heard(server, A, open), 2);

  // Unlinked again.
  assert.ok((await ask(M, 'update-role-channel-access', { roleId: helper, access: [], linkEnabled: false })).success);
  assert.deepEqual([await linked(helper), (await row(helper)).link_channel_access], ['', 0]);
});

onBothServers('channels close when a role is changed or deleted', async (t, server) => {
  const { db, admin, bob, carol, role, give, channel, isIn, A } = await setup(server);
  const far = await channel('far', 'cccc0001', [admin]);
  const kept = await channel('kept', 'cccc0002', [admin, bob]);
  const seer = await role('Seer', 20, ['view_all_channels', 'use_tts']);
  await give(bob, seer);
  const phones = await devices(server, bob);
  assert.ok((await phones.open()).every(l => l.some(c => c.code === far.code)));
  await emit(A, 'enter-channel', 'online-users', { code: far.code });
  assert.equal(await phones.heard(server, A, far), 2);

  // Editing the role takes back the channels it showed, and gives them again.
  let lists = phones.lists(l => !l.some(c => c.code === far.code));
  assert.ok((await ask(A, 'update-role', { roleId: seer, permissions: ['use_tts'] })).success);
  await lists;
  assert.deepEqual([await isIn(bob, far), await isIn(bob, kept)], [false, true]);
  assert.equal(await phones.heard(server, A, far), 0);
  lists = phones.lists(l => l.some(c => c.code === far.code));
  assert.ok((await ask(A, 'update-role', { roleId: seer, permissions: ['view_all_channels'] })).success);
  await lists;
  assert.equal(await phones.heard(server, A, far), 2);

  // So does deleting it. A role that closes a channel goes from its rule.
  const [one, two] = [await role('One', 5), await role('Two', 5)];
  await give(bob, one);
  await give(carol, two);
  const gate = (mode, roles) => JSON.stringify({ mode, roles });
  const either = await channel('either', 'cccc0003', [admin], { role_gate: gate('any', [one, two]) });
  const all = await channel('all', 'cccc0004', [], { role_gate: gate('all', [one, two]) });
  const only = await channel('only', 'cccc0005', [], { role_gate: gate('any', [one]) });
  for (const ch of [either, only]) await db.prepare('INSERT INTO channel_members (channel_id, user_id, via_role_gate) VALUES (?, ?, 1)').run(ch.id, bob.id);
  await phones.open();
  await emit(A, 'enter-channel', 'online-users', { code: either.code });
  assert.equal(await phones.heard(server, A, either), 2);
  lists = phones.lists(l => !l.some(c => [far.code, either.code].includes(c.code)));
  assert.ok((await ask(A, 'delete-role', { roleId: seer })).success);
  assert.ok((await ask(A, 'delete-role', { roleId: one })).success);
  await lists;
  const rule = async ch => (await db.prepare('SELECT role_gate FROM channels WHERE id = ?').get(ch.id)).role_gate;
  assert.deepEqual([await rule(either), await rule(all), await rule(only)], [gate('any', [two]), gate('all', [two]), null]);
  assert.deepEqual([await isIn(bob, far), await isIn(bob, either), await isIn(bob, kept)], [false, false, true]);
  assert.deepEqual([await isIn(carol, either), await isIn(carol, all)], [true, true]);
  if (server.kind === 'postgres') assert.equal(await phones.heard(server, A, either), 0);
  await emit(A, 'enter-channel', 'online-users', { code: far.code });
  assert.equal(await phones.heard(server, A, far), 0);
});

onBothServers('groups people pick for themselves', async (t, server) => {
  const { db, admin, bob, role, give, channel, isIn, link, held, connect, A, refused } = await setup(server);
  const [red, blue] = [await role('red', 0, [], { link_channel_access: 1, max_upload_mb: 300 }), await role('Blue', 0)];
  const real = await role('Real', 5);
  const den = await channel('den', 'dddd0001', [admin]);
  await link(red, den);
  const phones = await devices(server, bob);
  const [B] = phones.all;
  await phones.open();
  await refused(B, 'update-groups', null, 'Invalid request');
  await refused(B, 'update-groups', { groupIds: 'x' }, 'Invalid group data');
  for (const groupIds of [[real], [red, real], [99999]]) await refused(B, 'update-groups', { groupIds }, 'Invalid group selection');
  assert.deepEqual(await held(bob), []);

  await give(bob, real);
  const lists = phones.lists(l => l.some(c => c.code === den.code));
  const cap = Promise.all(phones.all.map(s => packet(s, 'server-setting-changed', d => d.key === 'max_upload_mb_effective' && d.value === '300')));
  const joined = await ask(B, 'update-groups', { groupIds: [red, blue, red, 'x'] });
  assert.deepEqual([joined.success, joined.groups.map(g => g.name)], [true, ['Blue', 'red']]);
  await Promise.all([lists, cap]);
  assert.deepEqual(await held(bob), [red, blue, real].sort((a, b) => a - b));
  await emit(A, 'enter-channel', 'online-users', { code: den.code });
  assert.equal(await phones.heard(server, A, den), 2);
  // Saving the same groups tells nobody.
  let updates = 0;
  B.on('roles-updated', () => updates++);
  assert.deepEqual((await ask(B, 'update-groups', { groupIds: [blue, red] })).groups.map(g => g.id), [blue, red]);
  await server.drain(B);
  assert.equal(updates, 0);

  // Leaving one takes its channel and what it allowed, but not a refusal.
  await db.prepare("INSERT INTO user_role_perms (user_id, role_id, permission, allowed) VALUES (?, ?, 'use_tts', 1), (?, ?, 'use_voice', 0)").run(bob.id, red, bob.id, red);
  const left = phones.lists(l => !l.some(c => c.code === den.code));
  assert.deepEqual((await ask(B, 'update-groups', { groupIds: [blue] })).groups.map(g => g.id), [blue]);
  await left;
  assert.equal(await isIn(bob, den), false);
  assert.equal(await phones.heard(server, A, den), 0);
  assert.deepEqual((await db.prepare('SELECT permission FROM user_role_perms WHERE user_id = ?').all(bob.id)).map(r => r.permission), ['use_voice']);
  assert.deepEqual(await held(bob), [blue, real].sort((a, b) => a - b));

  // Not for a guest or a bot.
  for (const flag of ['is_guest', 'is_bot']) {
    const { id } = await db.prepare(`INSERT INTO users (username, password_hash, ${flag}) VALUES (?, 'fixture', 1) RETURNING id`).get(flag);
    const S = await connect(jwt.sign({ id, username: flag, pwv: 1, ...(flag === 'is_bot' && { bot: true }) }, 'both-servers-test-secret'));
    await refused(S, 'update-groups', { groupIds: [blue] }, 'Groups are not available to this account');
    assert.deepEqual(await held({ id }), []);
  }
});

onBothServers('every role goes back to the defaults', async (t, server) => {
  const { db, admin, mod, bob, role, give, channel, isIn, lead, held, audits, connect, A, M } = await setup(server);
  await db.prepare("INSERT INTO user_role_perms (user_id, role_id, permission, allowed) VALUES (?, ?, 'use_tts', 0)").run(mod.id, lead);
  const B = await connect(bob.token);
  const [told, nudged] = [packet(M, 'roles-updated', d => d?.effectiveLevel === 1), packet(B, 'roles-updated', d => d === undefined)];
  assert.deepEqual(await ask(A, 'reset-roles-to-default', {}), { success: true });
  assert.ok((await told).permissions.includes('use_voice'));
  await nudged;
  const roles = await db.prepare('SELECT id, name, level, scope, auto_assign FROM roles ORDER BY level DESC').all();
  assert.deepEqual(roles.map(r => [r.name, r.level, r.scope, r.auto_assign].join('/')), ['Admin/99/server/0', 'Mod/50/server/0', 'Channel Mod/25/channel/0', 'Member/1/server/1']);
  const [adminRole, , , member] = roles.map(r => r.id);
  assert.equal((await db.prepare("SELECT value FROM server_settings WHERE key = 'admin_role_id'").get()).value, String(adminRole));
  assert.deepEqual([(await held(admin)).sort(), await held(mod), await held(bob)], [[member, adminRole].sort(), [member], [member]]);
  const has = async (id, p) => !!(await db.prepare('SELECT 1 FROM role_permissions WHERE role_id = ? AND permission = ?').get(id, p));
  assert.deepEqual([await has(adminRole, 'ban_user'), await has(adminRole, 'manage_server'), await has(member, 'use_voice'), await has(member, 'ban_user')], [true, false, true, false]);
  assert.equal((await db.prepare('SELECT COUNT(*) AS n FROM user_role_perms').get()).n, 0);
  assert.equal((await audits('roles_reset')).length, 1);
  if (server.kind !== 'postgres') return;

  // The channels the old roles opened close with them.
  const [seer, key] = [await role('Seer', 20, ['view_all_channels']), await role('Key', 5)];
  for (const id of [seer, key]) await give(bob, id);
  const far = await channel('far', 'ffff0001', [admin], { is_private: 1 });
  const byHand = await channel('hand', 'ffff0002', [admin, bob], { role_gate: JSON.stringify({ mode: 'any', roles: [key] }) });
  const phones = await devices(server, bob);
  await phones.open();
  await emit(A, 'enter-channel', 'online-users', { code: far.code });
  await emit(A, 'enter-channel', 'online-users', { code: byHand.code });
  assert.deepEqual([await phones.heard(server, A, far), await phones.heard(server, A, byHand)], [2, 2]);
  const lists = phones.lists(l => !l.some(c => [far.code, byHand.code].includes(c.code)));
  assert.ok((await ask(A, 'reset-roles-to-default', {})).success);
  await lists;
  assert.deepEqual([await isIn(bob, far), await phones.heard(server, A, far), await phones.heard(server, A, byHand)], [false, 0, 0]);
});

onBothServers('a role change waits for the one before it', async (t, server) => {
  if (server.kind !== 'postgres') return; // SQLite does one at a time
  const { db, mod, bob, carol, role, row, held, lead, M } = await setup(server);
  const helper = await role('Helper', 20);
  // The role is being given to someone at the editor's level at this moment.
  const during = async (work, event, data, socket = M) => {
    let answer;
    await db.withTransaction(async tx => {
      await work(tx);
      answer = ask(socket, event, data);
      await wait(400);
    });
    return answer;
  };
  const giveHigh = async tx => {
    await tx.prepare('SELECT id FROM roles WHERE id = ? FOR SHARE').get(helper);
    await tx.prepare('INSERT INTO user_roles (user_id, role_id, custom_level) VALUES (?, ?, 60)').run(bob.id, helper);
  };
  for (const event of ['update-role', 'delete-role']) {
    assert.equal((await during(giveHigh, event, { roleId: helper, name: 'X' })).error, holder, event);
    await db.prepare('DELETE FROM user_roles WHERE role_id = ?').run(helper);
  }
  // A role that is being deleted is not given.
  const gone = await during(async tx => {
    await tx.prepare('SELECT id FROM roles WHERE id = ? FOR UPDATE').get(helper);
    await tx.prepare('DELETE FROM roles WHERE id = ?').run(helper);
  }, 'assign-role', { userId: carol.id, roleId: helper });
  assert.equal(gone.error, 'Role not found');
  // The editor's own role, or what it allows, is being taken away.
  const next = await role('Next', 20);
  assert.equal((await during(tx => tx.prepare('SELECT id FROM users WHERE id = ? FOR NO KEY UPDATE').get(mod.id)
    .then(() => tx.prepare('DELETE FROM user_roles WHERE user_id = ?').run(mod.id)), 'delete-role', { roleId: next })).error, 'Only admins can delete roles');
  await db.prepare('INSERT INTO user_roles (user_id, role_id) VALUES (?, ?)').run(mod.id, lead);
  assert.equal((await during(tx => tx.prepare('SELECT id FROM roles WHERE id = ? FOR UPDATE').get(lead)
    .then(() => tx.prepare("DELETE FROM role_permissions WHERE role_id = ? AND permission = 'manage_roles'").run(lead)), 'delete-role', { roleId: next })).error, 'Only admins can delete roles');
  assert.ok(await row(next));
  // A group that is turned into a real role is no longer picked.
  const group = await role('Group', 0);
  assert.equal((await during(tx => tx.prepare('UPDATE roles SET level = 40 WHERE id = ?').run(group), 'update-groups', { groupIds: [group] })).error, 'Invalid group selection');
  assert.deepEqual(await held(mod), [lead]);
});
