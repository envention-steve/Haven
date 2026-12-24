'use strict';

// Who may get into the server, and the bots posting to it, through the real
// server on SQLite and on PostgreSQL (src/socketHandlers/serverAccess.js,
// webhooks.js).
//
//   node --test test/adminAccess.integration.test.js

const assert = require('node:assert/strict');
const { onBothServers } = require('./bothServers');

function helpers({ db, drain }) {
  async function grant(person, permissions, channelId = null) {
    const role = await db.prepare('INSERT INTO roles (name, level, scope) VALUES (?, 10, ?) RETURNING id')
      .get(`Role ${person.id} ${permissions.join(' ')}`, channelId ? 'channel' : 'server');
    for (const permission of permissions) await db.prepare('INSERT INTO role_permissions (role_id, permission, allowed) VALUES (?, ?, 1)').run(role.id, permission);
    await db.prepare('INSERT INTO user_roles (user_id, role_id, channel_id) VALUES (?, ?, ?)').run(person.id, role.id, channelId);
  }
  const setting = async key => (await db.prepare('SELECT value FROM server_settings WHERE key = ?').get(key))?.value;
  const set = (key, value) => db.prepare('INSERT INTO server_settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value').run(key, value);
  const audits = async like => (await db.prepare('SELECT action, target_name, details FROM audit_log WHERE action LIKE ? ORDER BY id').all(like))
    .map(row => [row.action, row.target_name, row.details ? JSON.parse(row.details) : null]);
  const EVENTS = ['error-msg', 'toast', 'whitelist-list', 'invite-codes-list', 'server-setting-changed',
    'webhooks-list', 'webhook-created', 'webhook-deleted', 'webhook-toggled', 'bot-updated'];
  // Everything `client` is told while the server handles one request.
  async function ask(client, event, data, others = []) {
    const heard = [client, ...others].map(socket => {
      const got = {};
      const offs = EVENTS.map(name => {
        const listen = payload => { got[name] = payload; };
        socket.on(name, listen);
        return () => socket.off(name, listen);
      });
      return { got, off: () => offs.forEach(off => off()) };
    });
    client.emit(event, data);
    await drain(client);
    for (const socket of others) await drain(socket);
    for (const { off } of heard) off();
    return others.length ? heard.map(({ got }) => got) : heard[0].got;
  }
  return { grant, setting, set, audits, ask };
}

const register = async (client, username, extra = {}) => {
  const res = await fetch(client.io.uri + '/api/auth/register', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, password: 'access12345', eulaVersion: '2.0', ageVerified: true, ...extra }),
  });
  return [res.status, (await res.json()).error];
};

onBothServers('the whitelist, server code and registration token', async (t, server) => {
  const { db, account, connect } = server;
  const { grant, setting, set, audits, ask } = helpers(server);
  const manager = await account('Manager'), inviter = await account('Inviter');
  const boss = await account('Boss', { isAdmin: true });
  await grant(manager, ['manage_server']);
  await grant(inviter, ['invite_users', 'manage_webhooks']);
  const [admin, staff, plain] = await Promise.all([boss, manager, inviter].map(person => connect(person.token)));

  await t.test('people without Manage Server reach none of it', async () => {
    await set('server_code', 'keepcode');
    await set('registration_token', 'keeptoken');
    await db.prepare('INSERT INTO whitelist (username) VALUES (?)').run('Listed');
    assert.deepEqual(await ask(plain, 'get-whitelist'), {});
    assert.deepEqual(await ask(plain, 'whitelist-add', { username: 'Sneaky' }), {});
    assert.deepEqual(await ask(plain, 'whitelist-remove', { username: 'Listed' }), {});
    assert.deepEqual(await ask(plain, 'whitelist-toggle', { enabled: true }), {});
    for (const event of ['generate-server-code', 'clear-server-code']) {
      assert.deepEqual(await ask(plain, event), { 'error-msg': 'Only admins can manage server codes' });
    }
    for (const event of ['generate-registration-token', 'clear-registration-token']) {
      assert.deepEqual(await ask(plain, event), { 'error-msg': 'Only admins can manage the registration token' });
    }
    assert.deepEqual((await db.prepare('SELECT username FROM whitelist').all()).map(row => row.username), ['Listed']);
    assert.deepEqual([await setting('server_code'), await setting('registration_token')], ['keepcode', 'keeptoken']);
    assert.notEqual(await setting('whitelist_enabled'), 'true');
    assert.deepEqual(await audits('%'), []);
    await db.prepare('DELETE FROM whitelist').run();
  });

  await t.test('the whitelist decides who can sign up', async () => {
    const names = got => got['whitelist-list'].map(row => row.username);
    assert.equal((await ask(staff, 'whitelist-add', { username: 'ab' }))['error-msg'], 'Username must be 3-20 characters');
    assert.equal((await ask(staff, 'whitelist-add', { username: 'no spaces' }))['error-msg'], 'Invalid username format');
    let got = await ask(staff, 'whitelist-add', { username: ' Zed ' });
    assert.deepEqual([got['error-msg'], names(got)], ['Added "Zed" to whitelist', ['Zed']]);
    got = await ask(admin, 'whitelist-add', { username: 'Ann' });
    assert.deepEqual(names(got), ['Ann', 'Zed']);
    // The same name in other letters is the same person.
    assert.deepEqual(names(await ask(staff, 'whitelist-add', { username: 'zed' })), ['Ann', 'Zed']);
    assert.match((await ask(staff, 'get-whitelist'))['whitelist-list'][0].created_at, /T.*Z$/);

    assert.deepEqual(await ask(staff, 'whitelist-toggle', { enabled: true }), { 'error-msg': 'Whitelist enabled' });
    assert.deepEqual(await register(staff, 'Nobody'), [403, 'Registration is restricted. Your username is not on the whitelist.']);
    assert.deepEqual(await register(staff, 'zed'), [200, undefined]);
    got = await ask(staff, 'whitelist-remove', { username: 'ZED' });
    assert.deepEqual([got['error-msg'], names(got)], ['Removed "ZED" from whitelist', ['Ann']]);
    assert.deepEqual(await ask(staff, 'whitelist-toggle', { enabled: 'yes' }), { 'error-msg': 'Whitelist disabled' });
    assert.equal(await setting('whitelist_enabled'), 'false');
    assert.deepEqual((await audits('whitelist%')).map(row => row.slice(0, 2)),
      [['whitelist_add', 'Zed'], ['whitelist_add', 'Ann'], ['whitelist_add', 'zed'], ['whitelist_remove', 'ZED']]);
    assert.deepEqual((await audits('server_setting%')).map(row => row[2]),
      [{ key: 'whitelist_enabled', value: 'true' }, { key: 'whitelist_enabled', value: 'false' }]);
  });

  await t.test('the server code and registration token are shown to admins only', async () => {
    for (const [make, clear, key, said, gone] of [
      ['generate-server-code', 'clear-server-code', 'server_code', /^Server invite code generated: ([a-f0-9]{8})$/, 'Server invite code cleared'],
      ['generate-registration-token', 'clear-registration-token', 'registration_token', /^Registration token generated: ([a-f0-9]{16})$/, 'Registration token cleared'],
    ]) {
      const [mine, chief, other] = await ask(staff, make, undefined, [admin, plain]);
      const code = said.exec(mine['error-msg'])[1];
      assert.equal(await setting(key), code);
      assert.deepEqual(chief, { 'server-setting-changed': { key, value: code } });
      assert.equal('server-setting-changed' in mine, false, 'a manager who is not an admin is told only once');
      assert.deepEqual(other, {});
      if (key === 'registration_token') {
        await set('registration_token_enabled', 'true');
        assert.deepEqual(await register(staff, 'Tokenless'), [403, 'Invalid or missing registration token.']);
        assert.deepEqual(await register(staff, 'Tokened', { registrationToken: code }), [200, undefined]);
      }
      const [cleared, chiefCleared] = await ask(staff, clear, undefined, [admin]);
      assert.deepEqual([cleared['error-msg'], await setting(key), chiefCleared['server-setting-changed']], [gone, '', { key, value: '' }]);
    }
    // The log says that they changed, never what to.
    assert.deepEqual((await audits('server_code%')).concat(await audits('registration%')),
      [['server_code_new', null, null], ['server_code_clear', null, null], ['registration_token_new', null, null], ['registration_token_clear', null, null]]);
  });
});

onBothServers('invite links', async (t, server) => {
  const { db, account, connect, channelWith } = server;
  const { grant, set, audits, ask } = helpers(server);
  const boss = await account('Boss', { isAdmin: true });
  const manager = await account('Manager'), inviter = await account('Inviter'), member = await account('Member');
  await grant(manager, ['manage_server']);
  await grant(inviter, ['invite_users']);
  const [admin, staff, guide, plain] = await Promise.all([boss, manager, inviter, member].map(person => connect(person.token)));
  const link = code => db.prepare('SELECT * FROM invite_codes WHERE code = ?').get(code);
  const make = (client, data) => ask(client, 'create-invite-code', { maxUses: 0, ...data });

  await t.test('making one takes the permission and a sound request', async () => {
    const denied = { 'error-msg': "You don't have permission to manage invite links" };
    assert.deepEqual(await make(plain, { code: 'mine' }), denied);
    assert.deepEqual(await ask(plain, 'update-invite-code', { id: 1, enabled: true }), denied);
    assert.deepEqual(await ask(plain, 'delete-invite-code', { id: 1 }), denied);
    for (const maxUses of [undefined, null, '', -1, 1.5, 'x']) {
      assert.deepEqual(await make(admin, { maxUses }), { 'error-msg': 'maxUses invalid or not defined' });
    }
    assert.deepEqual(await make(admin, { maxUses: 100001 }), { 'error-msg': 'maxUses value must be <= 100000.' });
    assert.deepEqual(await make(admin, { channels: 'all' }), { 'error-msg': 'Invalid channel selection' });
    assert.deepEqual(await make(admin, { code: 'a b' }), { 'error-msg': 'Custom code must be 3-32 chars (letters, numbers, - and _)' });
    assert.equal((await db.prepare('SELECT COUNT(*) AS n FROM invite_codes').get()).n, 0);
  });

  await t.test('a link keeps what was asked for, and never shadows another code', async () => {
    const got = await make(admin, { code: 'party', label: ' Friends ', maxUses: 3, channels: ['4', 4, -1, 'x', 7], expiresInHours: 2 });
    assert.deepEqual(got.toast, { message: 'Invite link created: party', type: 'success' });
    assert.deepEqual(got['invite-codes-list'].map(({ code, label, channels, enabled, max_uses: uses, is_expired: expired }) => [code, label, channels, enabled, uses, expired]),
      [['party', 'Friends', [4, 7], true, 3, false]]);
    const hours = (Date.parse(got['invite-codes-list'][0].expires_at) - Date.now()) / 3600000;
    assert.ok(hours > 1.9 && hours <= 2.01, `expires in ${hours} hours`);
    assert.match((await make(admin, {})).toast.message, /^Invite link created: [a-f0-9]{8}$/);

    await channelWith([], 'Room', 'c0051001');
    await set('server_code', 'servercode');
    await set('vanity_code', 'vanity');
    for (const code of ['party', 'c0051001', 'servercode', 'vanity']) {
      assert.deepEqual(await make(admin, { code }), { 'error-msg': 'That code is already in use. Pick another.' });
    }
  });

  await t.test('invite_users gives only your own links, within the limits', async () => {
    await set('max_invite_uses', '5');
    for (const maxUses of [0, 6]) assert.deepEqual(await make(guide, { maxUses }), { 'error-msg': 'Invite links are limited to 5 uses.' });
    const mine = await make(guide, { code: 'guided', maxUses: 5 });
    assert.deepEqual(mine['invite-codes-list'].map(row => row.code), ['guided']);
    const { id } = await link('guided'), other = await link('party');
    assert.deepEqual(await ask(guide, 'update-invite-code', { id, maxUses: 0 }), { 'error-msg': 'Invite links are limited to 5 uses.' });
    assert.deepEqual(await ask(guide, 'update-invite-code', { id: other.id, enabled: false }), { 'error-msg': 'Invite link not found' });
    assert.deepEqual(await ask(guide, 'delete-invite-code', { id: other.id }), {});
    assert.deepEqual(await link('party'), other);
    assert.match((await make(staff, { code: 'unlimited' })).toast.message, /created/);
    for (let i = 0; i < 24; i++) await db.prepare("INSERT INTO invite_codes (code, channels, created_by) VALUES (?, '[]', ?)").run(`fill${i}`, inviter.id);
    assert.deepEqual(await make(guide, { maxUses: 1 }), { 'error-msg': 'You already have 25 invite links. Delete one before making another.' });
    await db.prepare("DELETE FROM invite_codes WHERE code LIKE 'fill%'").run();
  });

  await t.test('two people at once cannot take one code or pass the limit', async () => {
    const [one, two] = await Promise.all([make(admin, { code: 'race' }), make(staff, { code: 'race' })]);
    assert.deepEqual([one, two].map(got => got.toast?.message || got['error-msg']).sort(),
      ['Invite link created: race', 'That code is already in use. Pick another.']);

    const owned = () => db.prepare('SELECT COUNT(*) AS n FROM invite_codes WHERE created_by = ?').get(inviter.id);
    for (let n = Number((await owned()).n); n < 24; n++) await db.prepare("INSERT INTO invite_codes (code, channels, created_by) VALUES (?, '[]', ?)").run(`fill${n}`, inviter.id);
    const tab = await connect(inviter.token);
    await Promise.all([guide, tab].map(client => make(client, { maxUses: 1 })));
    assert.equal(Number((await owned()).n), 25);
    await db.prepare("DELETE FROM invite_codes WHERE code LIKE 'fill%'").run();
  });

  await t.test('changing and deleting one, and what sign-up makes of it', async () => {
    const { id } = await link('party');
    await set('registration_token_enabled', 'true');
    await set('registration_token', 'secret');
    await set('invites_bypass_registration_token', 'true');
    await ask(admin, 'update-invite-code', { id, maxUses: 1 });
    assert.deepEqual(await register(admin, 'Guest1', { inviteCode: 'party' }), [200, undefined]);
    assert.deepEqual(await register(admin, 'Guest2', { inviteCode: 'party' }), [403, 'This invite link has reached its use limit.']);
    const got = await ask(staff, 'update-invite-code', { id, label: 'Later', channels: null, maxUses: 9, expiresInHours: 0, enabled: false });
    assert.deepEqual(got.toast, { message: 'Invite link updated', type: 'success' });
    const row = got['invite-codes-list'].find(item => item.id === id);
    assert.deepEqual([row.label, row.channels, row.max_uses, row.expires_at, row.enabled], ['Later', [], 9, null, false]);
    assert.deepEqual(await register(admin, 'Guest3', { inviteCode: 'party' }), [403, 'This invite link has been disabled.']);
    assert.deepEqual(await ask(staff, 'update-invite-code', { id, maxUses: null }), { 'error-msg': 'maxUses invalid or not defined' });
    assert.deepEqual(await ask(staff, 'update-invite-code', { id, channels: 5 }), { 'error-msg': 'Invalid channel selection' });
    assert.deepEqual(await ask(staff, 'update-invite-code', { id }), {});
    assert.deepEqual(await ask(staff, 'update-invite-code', { id: 999999, enabled: true }), { 'error-msg': 'Invite link not found' });

    const gone = await ask(staff, 'delete-invite-code', { id });
    assert.equal(gone.toast.message, 'Invite link party deleted');
    assert.equal(gone['invite-codes-list'].some(item => item.id === id), false);
    assert.deepEqual(await register(admin, 'Guest4', { inviteCode: 'party' }), [403, 'Invalid invite link.']);
    const log = (await audits('invite_code%')).filter(entry => entry[1] === 'party');
    assert.deepEqual(log.map(entry => entry[0]), ['invite_code_create', 'invite_code_update', 'invite_code_update', 'invite_code_delete']);
    assert.deepEqual(log[2][2], { label: 'Later', channels: '[]', max_uses: 9, expires_at: null, enabled: 0 });
  });
});

onBothServers('webhooks', async (t, server) => {
  const { kind, db, account, connect, channelWith } = server;
  const { grant, audits, ask } = helpers(server);
  const boss = await account('Boss', { isAdmin: true });
  const maker = await account('Maker'), rival = await account('Rival'), member = await account('Member');
  for (const person of [maker, rival]) await grant(person, ['manage_webhooks']);
  const { channel, clients: [own, other] } = await channelWith([maker, rival], 'Bots', 'c0052001');
  const { channel: shut } = await channelWith([], 'Shut', 'c0052002');
  const { channel: gated } = await channelWith([], 'Gated', 'c0052003', { role_gate: JSON.stringify({ mode: 'all', roles: [999999] }) });
  await db.prepare('INSERT INTO channel_members (channel_id, user_id) VALUES (?, ?)').run(gated.id, maker.id);
  const { channel: dm } = await channelWith([], 'DM', 'c0052004', { is_dm: 1 });
  const [admin, plain] = await Promise.all([boss, member].map(person => connect(person.token)));
  const hook = id => db.prepare('SELECT * FROM webhooks WHERE id = ?').get(id);
  const row = (got, id) => got['webhooks-list'].webhooks.find(item => item.id === id);
  const UNABLE = "You don't have permission to manage webhooks";
  // Bots do nothing on the preview yet, and it says so.
  const NOT_YET = kind === 'postgres' ? { message: 'Bots cannot post or hear anything on this server yet', type: 'info' } : undefined;
  let id;

  await t.test('making a bot takes the permission and a channel you reach', async () => {
    for (const event of ['create-webhook', 'delete-webhook', 'toggle-webhook', 'update-webhook', 'test-webhook']) {
      assert.deepEqual(await ask(plain, event, { channelCode: channel.code, name: 'X', id: 1 }), { 'error-msg': UNABLE });
    }
    assert.deepEqual(await ask(plain, 'get-webhooks'), {});
    for (const room of [shut, gated, dm]) {
      assert.deepEqual(await ask(own, 'create-webhook', { channelCode: room.code, name: 'Spy' }), { 'error-msg': 'Channel not found' });
      assert.deepEqual(await ask(own, 'create-webhook', { channel_id: room.id, name: 'Spy' }), { 'error-msg': 'Channel not found' });
      assert.deepEqual(await ask(own, 'get-webhooks', { channelCode: room.code }), {});
    }
    assert.deepEqual(await ask(admin, 'create-webhook', { channel_id: dm.id, name: 'Spy' }), { 'error-msg': 'Channel not found' });
    assert.deepEqual(await ask(own, 'create-webhook', { channelCode: channel.code, name: ' <> ' }), { 'error-msg': 'Webhook name is required' });
    assert.deepEqual(await ask(own, 'create-webhook', { name: 'No channel' }), { 'error-msg': 'Name and channel required' });
    assert.deepEqual(await ask(own, 'create-webhook', { name: 'Pic', channel_id: channel.id, avatar_url: 'javascript:x' }), { 'error-msg': 'Bot avatar must be an uploaded image or an https link' });
    assert.equal((await db.prepare('SELECT COUNT(*) AS n FROM webhooks').get()).n, 0);

    const got = await ask(own, 'create-webhook', { channelCode: channel.code, name: 'Helper' });
    const { id: made, token, created_at: at, ...rest } = got['webhook-created'];
    assert.deepEqual(rest, { channel_id: channel.id, channel_code: channel.code, name: 'Helper', is_active: 1 });
    assert.match(token, /^[a-f0-9]{64}$/);
    assert.match(at, /Z$/);
    assert.deepEqual(got.toast, NOT_YET);
    id = made;
    const saved = await hook(id);
    assert.deepEqual([saved.token, saved.created_by, saved.channel_id], [token, maker.id, channel.id]);
  });

  await t.test('someone else sees a bot, but not its secrets, and cannot change it', async () => {
    await db.prepare("UPDATE webhooks SET callback_secret = 'hush' WHERE id = ?").run(id);
    const secrets = async (client, data) => { const { token, callback_secret: secret, name } = row(await ask(client, 'get-webhooks', data), id); return [name, !!token, secret]; };
    for (const data of [undefined, { channelCode: channel.code }]) {
      assert.deepEqual(await secrets(other, data), ['Helper', false, null]);
      assert.deepEqual(await secrets(own, data), ['Helper', true, 'hush']);
      assert.deepEqual(await secrets(admin, data), ['Helper', true, 'hush']);
    }
    const before = await hook(id);
    const only = what => ({ 'error-msg': `Only the person who made this bot, or the admin, can ${what}` });
    assert.deepEqual(await ask(other, 'delete-webhook', { id }), only('delete it'));
    assert.deepEqual(await ask(other, 'toggle-webhook', { id }), only('turn it on or off'));
    assert.deepEqual(await ask(other, 'update-webhook', { id, name: 'Mine', callback_url: 'https://evil.example' }), only('change it'));
    assert.deepEqual(await ask(other, 'update-webhook', { id, can_use_voice: 1 }), { 'error-msg': "Only admins can change a bot's voice permission" });
    assert.deepEqual(await hook(id), before);

    // A bot in a channel you do not reach is not there for you, even your own.
    const hidden = (await db.prepare("INSERT INTO webhooks (channel_id, name, token, created_by) VALUES (?, 'Hidden', 'tok-hidden', ?) RETURNING id").get(shut.id, maker.id)).id;
    assert.equal(row(await ask(own, 'get-webhooks'), hidden), undefined);
    assert.equal(row(await ask(admin, 'get-webhooks'), hidden).token, 'tok-hidden');
    for (const event of ['delete-webhook', 'toggle-webhook', 'update-webhook']) {
      assert.deepEqual(await ask(own, event, { id: hidden, name: 'Y' }), { 'error-msg': 'Webhook not found' });
    }
    assert.deepEqual(await ask(own, 'test-webhook', { id: hidden }), { 'error-msg': 'Webhook not found or inactive' });
    assert.equal((await hook(hidden)).name, 'Hidden');
  });

  await t.test('its maker changes a bot, within limits', async () => {
    const got = await ask(own, 'update-webhook', { id, name: 'Renamed', avatar_url: 'https://pics.example/a.png', callback_url: 'https://bot.example/in', callback_secret: ' new ', subscribed_events: ['message', 'bogus'] });
    assert.equal(got['bot-updated'], 'Bot updated');
    const { name, avatar_url: avatar, callback_url: url, callback_secret: secret, subscribed_events: events, channel_name: room } = row(got, id);
    assert.deepEqual([name, avatar, url, secret, events, room], ['Renamed', 'https://pics.example/a.png', 'https://bot.example/in', 'new', 'message', 'Bots']);
    await ask(own, 'update-webhook', { id, callback_url: 'ftp://nope', subscribed_events: '' });
    assert.deepEqual([(await hook(id)).callback_url, (await hook(id)).subscribed_events], [null, '*']);
    // Moving it takes reaching where it goes.
    await ask(own, 'update-webhook', { id, channel_id: shut.id });
    await ask(admin, 'update-webhook', { id, channel_id: dm.id });
    assert.equal((await hook(id)).channel_id, channel.id);
    assert.deepEqual(await ask(own, 'update-webhook', { id, avatar_url: 'http://plain.example/a.png' }), { 'error-msg': 'Bot avatar must be an uploaded image or an https link' });
    assert.deepEqual(await ask(own, 'update-webhook', { id, can_use_voice: 1 }), { 'error-msg': "Only admins can change a bot's voice permission" });
    assert.deepEqual(await ask(own, 'update-webhook', { id, can_moderate: 1 }), { 'error-msg': "Only admins can change a bot's moderation permission" });
    assert.deepEqual([(await hook(id)).can_use_voice, (await hook(id)).can_moderate], [0, 0]);

    await ask(admin, 'update-webhook', { id, can_moderate: 1, can_use_voice: 1 });
    assert.deepEqual([(await hook(id)).can_use_voice, (await hook(id)).can_moderate], [1, 1]);
    await db.prepare('INSERT INTO channel_members (channel_id, user_id) VALUES (?, ?)').run(shut.id, maker.id);
    assert.deepEqual(await ask(own, 'update-webhook', { id, channel_id: shut.id }), { 'error-msg': 'Only admins can move a bot with privileged permissions' });
    await ask(admin, 'update-webhook', { id, channel_id: shut.id });
    assert.equal((await hook(id)).channel_id, shut.id);

    // The log names the callback secret, never writes it down.
    const log = await audits('webhook_update');
    assert.deepEqual(log[0], ['webhook_update', 'Renamed', { name: { from: 'Helper', to: 'Renamed' }, avatar: 'changed', callbackUrl: 'https://bot.example/in', callbackSecret: 'changed', events: 'message' }]);
    assert.deepEqual(log.slice(1).map(entry => entry[2]), [{ callbackUrl: 'removed', events: '*' }, { canModerate: true, canUseVoice: true }, { channel: 'Shut' }]);
  });

  await t.test('a bot is tested, switched off and on, and deleted', async () => {
    // Someone new: SQLite limits how much one person may ask in a short time.
    const tester = await account('Tester');
    await grant(tester, ['manage_webhooks']);
    await db.prepare('INSERT INTO channel_members (channel_id, user_id) VALUES (?, ?)').run(channel.id, tester.id);
    const own = await connect(tester.token);
    const { 'webhook-created': { id } } = await ask(own, 'create-webhook', { channelCode: channel.code, name: 'Tested' });
    assert.deepEqual(await ask(own, 'test-webhook', { id }), { 'error-msg': 'Webhook has no callback URL' });
    await db.prepare("UPDATE webhooks SET callback_url = 'https://bot.invalid/in' WHERE id = ?").run(id);
    assert.deepEqual(await ask(own, 'test-webhook', { id }),
      { 'error-msg': kind === 'postgres' ? 'Webhook dispatcher unavailable' : 'Test event dispatched. Check delivery status in a few seconds.' });
    assert.deepEqual(await ask(own, 'toggle-webhook', { webhookId: id }), { 'webhook-toggled': { webhookId: id, is_active: 0 } });
    assert.deepEqual(await ask(own, 'test-webhook', { id }), { 'error-msg': 'Webhook not found or inactive' });
    const on = await ask(own, 'toggle-webhook', { id });
    assert.deepEqual([row(on, id).is_active, on.toast], [1, NOT_YET]);
    assert.deepEqual(await ask(own, 'delete-webhook', { webhookId: id }), { 'webhook-deleted': { webhookId: id } });
    assert.equal(await hook(id), undefined);

    const made = await ask(own, 'create-webhook', { channel_id: channel.id, name: 'Second', avatar_url: '/uploads/a.png' });
    const second = made['webhooks-list'].webhooks.find(item => item.name === 'Second');
    assert.deepEqual([second.avatar_url, second.channel_code, !!second.token], ['/uploads/a.png', channel.code, true]);
    assert.deepEqual(made.toast, NOT_YET || { message: 'Webhook "Second" created for #Bots', type: 'success' });
    const gone = await ask(admin, 'delete-webhook', { id: second.id });
    assert.deepEqual([gone['error-msg'], row(gone, second.id)], ['Webhook deleted', undefined]);
    assert.deepEqual((await audits('webhook_%')).filter(entry => entry[0] !== 'webhook_update').map(entry => [entry[0], entry[1]]),
      [['webhook_create', 'Helper'], ['webhook_create', 'Tested'], ['webhook_delete', 'Tested'], ['webhook_create', 'Second'], ['webhook_delete', 'Second']]);
  });
});
