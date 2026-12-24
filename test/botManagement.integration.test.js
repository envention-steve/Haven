'use strict';

// The Bots page and the live audit log, on SQLite and PostgreSQL: who may do
// what with a bot account, that its token is shown once and stops working the
// moment it is replaced, and who may follow the audit log.

const assert = require('node:assert/strict');
const { setTimeout: wait } = require('node:timers/promises');
const { io } = require('socket.io-client');
const { onBothServers, packet, emit } = require('./bothServers');

const ask = (socket, event, data) => socket.timeout(10000).emitWithAck(event, data);
const NOT_FOUND = { error: 'Bot not found' };

// A second connection to the server `socket` is on. Gives its session-info,
// or why it was turned away.
async function signIn(socket, token) {
  const client = io(socket.io.uri, { autoConnect: false, auth: { token }, transports: ['websocket'], forceNew: true, reconnection: false });
  const info = new Promise(resolve => {
    client.once('session-info', session => resolve({ client, session }));
    client.once('connect_error', err => resolve({ client, refused: err.message }));
  });
  client.connect();
  return info;
}
const cutOff = socket => packet(socket, 'disconnect');
async function refused(socket, token) {
  const { client, refused: why } = await signIn(socket, token);
  client.disconnect();
  return why || null;
}

// Whether `socket` hears `event` before the server has answered it again.
async function hears(socket, event, during) {
  let heard = 0;
  const count = () => { heard++; };
  socket.on(event, count);
  await during();
  await wait(150);
  socket.off(event, count);
  return heard > 0;
}

async function role(db, name, level, permissions, people) {
  const { id } = await db.prepare("INSERT INTO roles (name, level, scope) VALUES (?, ?, 'server') RETURNING id").get(name, level);
  for (const permission of permissions) await db.prepare('INSERT INTO role_permissions (role_id, permission, allowed) VALUES (?, ?, 1)').run(id, permission);
  for (const person of people) await db.prepare('INSERT INTO user_roles (user_id, role_id) VALUES (?, ?)').run(person, id);
  return id;
}
async function makeBot(socket, name) {
  const made = await ask(socket, 'create-bot', { name });
  assert.ok(made.token, JSON.stringify(made));
  return made;
}
const audits = (db, action) => db.prepare('SELECT * FROM audit_log WHERE action = ? ORDER BY id').all(action);

async function staff({ db, account, connect }) {
  const admin = await account('admin', { isAdmin: true });
  const manager = await account('manager');
  const bob = await account('bob');
  await role(db, 'Bot keeper', 20, ['manage_bots'], [manager.id]);
  await role(db, 'Regular', 20, [], [bob.id]);
  const [A, M, B] = [await connect(admin.token), await connect(manager.token), await connect(bob.token)];
  return { admin, manager, bob, A, M, B };
}

onBothServers('making a bot takes Manage Bots and a free, allowed name', async (t, server) => {
  const { db } = server;
  const { manager, bob, A, M, B } = await staff(server);
  const open = await db.prepare("INSERT INTO channels (name, code) VALUES ('open', 'aa00aa01') RETURNING id").get();
  const closed = await db.prepare("INSERT INTO channels (name, code, is_private) VALUES ('closed', 'aa00aa02', 1) RETURNING id").get();
  await db.prepare("UPDATE server_settings SET value = ? WHERE key = 'default_join_channels'").run(JSON.stringify([open.id, closed.id]));
  await db.prepare("INSERT INTO channels (name, code, show_welcome) VALUES ('hello', 'aa00aa03', 1)").run();
  await db.prepare("INSERT INTO server_settings (key, value) VALUES ('welcome_message', 'Hi {user}') ON CONFLICT(key) DO UPDATE SET value = excluded.value").run();
  await db.prepare("INSERT INTO server_settings (key, value) VALUES ('blocked_name_words', 'badword') ON CONFLICT(key) DO UPDATE SET value = excluded.value").run();
  const auto = await role(db, 'Everyone new', 1, [], []);
  await db.prepare('UPDATE roles SET auto_assign = 1 WHERE id = ?').run(auto);
  await db.prepare("UPDATE users SET display_name = 'Bobby' WHERE id = ?").run(bob.id);

  assert.deepEqual(await ask(B, 'create-bot', { name: 'sneaky' }), { error: "You don't have permission to make bots" });
  for (const name of ['ab', 'a'.repeat(21), undefined, 7]) {
    assert.deepEqual(await ask(M, 'create-bot', { name }), { error: 'A bot name must be 3 to 20 characters' });
  }
  assert.deepEqual(await ask(M, 'create-bot', { name: 'has space' }), { error: 'A bot name may use letters, numbers and underscores only' });
  for (const name of ['ADMIN', 'BOB', 'bobby']) {
    assert.deepEqual(await ask(M, 'create-bot', { name }), { error: 'That name is already taken on this server' });
  }
  assert.deepEqual(await ask(M, 'create-bot', { name: 'B4dword_1' }), { error: 'That name is not allowed on this server' });
  assert.equal((await db.prepare('SELECT COUNT(*) AS n FROM users WHERE is_bot = 1').get()).n, 0);

  const told = packet(A, 'bots-changed');
  const made = await ask(M, 'create-bot', { name: ' helper ' });
  await told;
  assert.equal(typeof made.token, 'string', JSON.stringify(made));
  assert.deepEqual(made.bot, {
    id: made.bot.id, name: 'helper', avatar: null, disabled: false, madeBy: { id: manager.id, name: 'manager' }, creators: [],
    editCreators: true, hasMessages: false, canDelete: true, auditStream: false, canAuditStream: false,
  });
  // The roles and default channels a new member gets, without the welcome post.
  assert.ok(await db.prepare('SELECT 1 FROM user_roles WHERE user_id = ? AND role_id = ?').get(made.bot.id, auto));
  const rooms = await db.prepare('SELECT c.name FROM channel_members cm JOIN channels c ON c.id = cm.channel_id WHERE cm.user_id = ? ORDER BY c.name').all(made.bot.id);
  assert.deepEqual(rooms.map(room => room.name), ['open']);
  assert.equal((await db.prepare('SELECT COUNT(*) AS n FROM messages').get()).n, 0);

  // Two at once for one name: one bot.
  const twice = await Promise.all([ask(M, 'create-bot', { name: 'twin' }), ask(A, 'create-bot', { name: 'Twin' })]);
  assert.equal(twice.filter(answer => answer.token).length, 1);
  assert.equal(twice.filter(answer => answer.error === 'That name is already taken on this server').length, 1);

  // The token is in the one answer and nowhere else.
  const list = JSON.stringify(await ask(A, 'get-bots', {}));
  const log = await audits(db, 'bot_create');
  assert.equal(log.length, 2);
  assert.equal(log[0].target_name, 'helper');
  assert.equal(log[0].actor_id, manager.id);
  for (const text of [list, JSON.stringify(log)]) assert.ok(!text.includes(made.token) && !/token/i.test(text));

  // The admin's name stays reserved when nobody has it any more.
  await db.prepare("UPDATE users SET username = 'owner' WHERE username = 'admin'").run();
  assert.deepEqual(await ask(M, 'create-bot', { name: 'Admin' }), { error: 'That name is already taken on this server' });
});

onBothServers('only the admin, a Bot Manager and its creators manage a bot, and never one above them', async (t, server) => {
  const { db } = server;
  const { admin, manager, bob, A, M, B } = await staff(server);
  const { bot } = await makeBot(A, 'helper');
  const { bot: other } = await makeBot(A, 'other');
  const botId = bot.id;
  const saved = () => db.prepare('SELECT username, password_version, bot_disabled, bot_audit_stream FROM users WHERE id = ?').get(botId);
  const before = await saved();

  // Everything a person with no say over the bot is refused.
  async function shutOut(socket, id = botId) {
    assert.deepEqual(await ask(socket, 'regenerate-bot-token', { botId: id }), NOT_FOUND);
    assert.deepEqual(await ask(socket, 'set-bot-disabled', { botId: id, disabled: true }), NOT_FOUND);
    assert.deepEqual(await ask(socket, 'rename-bot', { botId: id, name: 'stolen' }), NOT_FOUND);
    assert.deepEqual(await ask(socket, 'set-bot-audit-stream', { botId: id, on: true }), NOT_FOUND);
    assert.deepEqual(await ask(socket, 'delete-bot', { botId: id }), NOT_FOUND);
    for (const event of ['add-bot-creator', 'remove-bot-creator']) {
      assert.deepEqual(await ask(socket, event, { botId: id, userId: bob.id }), { error: "You can't change this bot's Bot Creators" });
    }
    assert.equal(await hears(A, 'bots-changed', async () => {
      socket.emit('bot-avatar-changed', { botId: id });
      await ask(socket, 'get-bots', {});
    }), false);
  }
  await shutOut(B);
  assert.deepEqual(await ask(B, 'get-bots', {}), { bots: [], canCreate: false });
  // Not a bot, or not an id: nobody manages it here, the admin included.
  for (const id of [bob.id, String(botId), null, 999999]) await shutOut(A, id);
  assert.deepEqual(await saved(), before);

  // Creators are people, found by id or name, and only Manage Bots picks them.
  assert.deepEqual(await ask(M, 'add-bot-creator', { botId, userId: other.id }), { error: 'User not found' });
  assert.deepEqual(await ask(M, 'add-bot-creator', { botId, username: 'nobody' }), { error: 'User not found' });
  assert.deepEqual(await ask(M, 'add-bot-creator', { botId }), { error: 'User not found' });
  assert.deepEqual(await ask(M, 'add-bot-creator', { botId, username: ' BOB ' }), { success: true });
  assert.deepEqual(await ask(M, 'add-bot-creator', { botId, userId: bob.id }), { success: true });
  assert.equal((await db.prepare('SELECT COUNT(*) AS n FROM bot_creators').get()).n, 1);
  assert.deepEqual(JSON.parse((await audits(db, 'bot_creator_add'))[0].details), { user: bob.id });
  const second = await signIn(A, bob.token);
  t.after(() => second.client.disconnect());
  assert.equal(second.session.botCreator, true);
  assert.equal(second.session.botAccount, false);

  // A creator sees that bot alone, changes it, and no more.
  const seen = await ask(B, 'get-bots', {});
  assert.equal(seen.canCreate, false);
  assert.deepEqual(seen.bots.map(b => [b.id, b.editCreators, b.canDelete, b.creators]), [[botId, false, false, [{ id: bob.id, name: 'bob' }]]]);
  assert.deepEqual(await ask(B, 'add-bot-creator', { botId, userId: manager.id }), { error: "You can't change this bot's Bot Creators" });
  assert.deepEqual(await ask(B, 'remove-bot-creator', { botId, userId: bob.id }), { error: "You can't change this bot's Bot Creators" });
  assert.deepEqual(await ask(B, 'delete-bot', { botId }), { error: "You don't have permission to delete bots" });
  assert.deepEqual(await ask(B, 'set-bot-audit-stream', { botId, on: true }), { error: 'You need View Audit Log to change this' });
  assert.deepEqual(await ask(B, 'rename-bot', { botId, name: 'OTHER' }), { error: 'That name is already taken on this server' });
  assert.deepEqual(await ask(B, 'rename-bot', { botId, name: 'helper_two' }), { success: true, name: 'helper_two' });
  assert.deepEqual(JSON.parse((await audits(db, 'bot_rename'))[0].details), { from: 'helper' });
  assert.equal(await hears(A, 'bots-changed', async () => { B.emit('bot-avatar-changed', { botId }); await ask(B, 'get-bots', {}); }), true);
  assert.ok((await ask(B, 'regenerate-bot-token', { botId })).token);

  // A bot above them is the admin's alone, as is one that is the admin.
  const high = await role(db, 'High', 60, [], [botId]);
  for (const socket of [B, M]) {
    await shutOut(socket);
    assert.ok(!(await ask(socket, 'get-bots', {})).bots.some(b => b.id === botId));
  }
  assert.ok((await ask(A, 'get-bots', {})).bots.some(b => b.id === botId && b.canDelete));
  await db.prepare('DELETE FROM user_roles WHERE role_id = ?').run(high);
  await db.prepare('UPDATE users SET is_admin = 1 WHERE id = ?').run(botId);
  const top = await role(db, 'Top', 100, [], [manager.id]);
  for (const socket of [B, M]) await shutOut(socket);
  await db.prepare('DELETE FROM user_roles WHERE role_id = ?').run(top);
  await db.prepare('UPDATE users SET is_admin = 0 WHERE id = ?').run(botId);

  // Off the list, and it is not theirs any more. Whoever made one keeps it.
  assert.deepEqual(await ask(M, 'remove-bot-creator', { botId, userId: bob.id }), { success: true });
  await shutOut(B);
  await db.prepare('UPDATE users SET bot_created_by = ? WHERE id = ?').run(bob.id, other.id);
  assert.deepEqual((await ask(B, 'get-bots', {})).bots.map(b => b.id), [other.id]);
  // Losing the role ends what it gave, on the connection already open.
  await db.prepare('DELETE FROM user_roles WHERE user_id = ?').run(manager.id);
  await shutOut(M);
  assert.deepEqual(await ask(M, 'create-bot', { name: 'late_one' }), { error: "You don't have permission to make bots" });
  assert.ok(admin.id);
});

onBothServers('a bot signs in with its newest token only, until it is disabled or deleted', async (t, server) => {
  const { db, connect, channelWith } = server;
  const { bob, manager, A, M, B } = await staff(server);
  const made = await makeBot(M, 'helper');
  const botId = made.bot.id;
  const { channel } = await channelWith([bob, { id: botId, token: made.token }], 'lobby', 'bb00bb01');

  const { client: first, session } = await signIn(A, made.token);
  t.after(() => first.disconnect());
  assert.equal(session.botAccount, true);
  assert.equal(session.botCreator, false);
  await emit(first, 'enter-channel', 'online-users', { code: channel.code });
  await emit(B, 'enter-channel', 'online-users', { code: channel.code });
  const heard = packet(B, 'new-message', d => d.message.user_id === botId);
  first.emit('send-message', { code: channel.code, content: 'hello from the bot' });
  const { message } = await heard;

  // A new token cuts every connection made with the old one.
  const cut = [cutOff(first)];
  const fresh = await ask(M, 'regenerate-bot-token', { botId });
  await Promise.all(cut);
  assert.ok(fresh.token && fresh.token !== made.token);
  assert.ok(await refused(A, made.token));
  assert.ok(![...await audits(db, 'bot_token_regenerate')].some(row => JSON.stringify(row).includes(fresh.token)));

  // Disabled, it is cut off and refused; enabled, the same token works.
  const [one, two] = [await connect(fresh.token), await connect(fresh.token)];
  const gone = [cutOff(one), cutOff(two)];
  assert.deepEqual(await ask(M, 'set-bot-disabled', { botId, disabled: true }), { success: true, disabled: true });
  await Promise.all(gone);
  assert.ok(await refused(A, fresh.token));
  assert.equal((await ask(M, 'get-bots', {})).bots[0].disabled, true);
  assert.deepEqual(await ask(M, 'set-bot-disabled', { botId, disabled: false }), { success: true, disabled: false });
  assert.equal((await audits(db, 'bot_disable')).length, 1);
  assert.equal((await audits(db, 'bot_enable')).length, 1);

  // It renames itself, not another bot, and stays signed in with its token.
  const { bot: other } = await makeBot(A, 'other');
  const R = await connect(fresh.token);
  assert.deepEqual(await ask(R, 'rename-bot', { botId: other.id, name: 'mine_now' }), NOT_FOUND);
  assert.deepEqual(await ask(B, 'rename-bot', { botId: bob.id, name: 'robert' }), NOT_FOUND);
  await emit(R, 'enter-channel', 'online-users', { code: channel.code });
  const listed = packet(B, 'online-users', d => d.users.some(u => u.id === botId && u.username === 'helper_two'));
  assert.deepEqual(await ask(R, 'rename-bot', { botId, name: 'helper_two' }), { success: true, name: 'helper_two' });
  await listed;
  assert.ok(await emit(R, 'get-channels', 'channels-list'));
  assert.equal(await refused(A, fresh.token), null);
  const personas = await fetch(A.io.uri + '/api/personas', { headers: { Authorization: `Bearer ${fresh.token}` } });
  assert.equal(personas.status, 200);

  // It has posted, so only the admin deletes it, and its messages go with it,
  // except a protected one.
  const kept = await db.prepare("INSERT INTO messages (channel_id, user_id, content, is_archived) VALUES (?, ?, 'evidence', 1) RETURNING id").get(channel.id, botId);
  assert.deepEqual(await ask(M, 'delete-bot', { botId }), { error: 'This bot has posted messages, so only the admin can delete it' });
  const mine = (await ask(M, 'get-bots', {})).bots.find(b => b.id === botId);
  assert.deepEqual([mine.hasMessages, mine.canDelete], [true, false]);
  const ended = cutOff(R);
  assert.deepEqual(await ask(A, 'delete-bot', { botId }), { success: true });
  await ended;
  assert.ok(await refused(A, fresh.token));
  assert.equal(await db.prepare('SELECT 1 FROM users WHERE id = ?').get(botId), undefined);
  assert.equal(await db.prepare('SELECT 1 FROM messages WHERE id = ?').get(message.id), undefined);
  assert.equal((await db.prepare('SELECT user_id FROM messages WHERE id = ?').get(kept.id)).user_id, null);
  assert.equal((await db.prepare('SELECT reason FROM deleted_users WHERE username = ?').get('helper_two')).reason, 'Bot deleted');
  assert.deepEqual(JSON.parse((await audits(db, 'bot_delete'))[0].details), { messagesCleared: true });
  // A message still being saved counts as posted.
  if (db.kind === 'postgres') {
    let answer;
    await db.withTransaction(async tx => {
      await tx.prepare("INSERT INTO messages (channel_id, user_id, content) VALUES (?, ?, 'just now')").run(channel.id, other.id);
      answer = ask(M, 'delete-bot', { botId: other.id });
      await wait(300);
    });
    assert.deepEqual(await answer, { error: 'This bot has posted messages, so only the admin can delete it' });
    await db.prepare('DELETE FROM messages WHERE user_id = ?').run(other.id);
  }
  // One that never posted, a Bot Manager deletes.
  assert.deepEqual(await ask(M, 'delete-bot', { botId: other.id }), { success: true });
  assert.ok(manager.id);
});

onBothServers('the audit log reaches bots that may read it, while they may', async (t, server) => {
  const { db, connect } = server;
  const { A, M, B, bob } = await staff(server);
  const made = await makeBot(A, 'auditor');
  const botId = made.bot.id;
  const R = await connect(made.token);
  const rows = [];
  R.on('audit-entry', row => rows.push(row));
  const entry = action => packet(R, 'audit-entry', row => row.action === action);
  const makeChannel = name => A.emit('create-channel', { name });

  // The switch and the subscription each need View Audit Log.
  assert.deepEqual(await ask(B, 'subscribe-audit-log', {}), { error: 'Only bot accounts can follow the audit log' });
  assert.deepEqual(await ask(R, 'subscribe-audit-log', {}), { error: 'This bot no longer has View Audit Log' });
  assert.deepEqual(await ask(M, 'set-bot-audit-stream', { botId, on: true }), { error: 'You need View Audit Log to change this' });
  assert.deepEqual(await ask(A, 'set-bot-audit-stream', { botId, on: true }), { error: 'Give this bot the View Audit Log permission first, then turn this on.' });
  const reader = await role(db, 'Reader', 5, ['view_audit_log'], [botId]);
  assert.match((await ask(R, 'subscribe-audit-log', {})).error, /is off for this bot/);
  assert.deepEqual(await ask(A, 'set-bot-audit-stream', { botId, on: true }), { ok: true });
  assert.deepEqual(await ask(A, 'set-bot-audit-stream', { botId, on: true }), { ok: true });
  assert.equal((await audits(db, 'bot_audit_stream_on')).length, 1);
  assert.equal((await ask(A, 'get-bots', {})).bots[0].auditStream, true);
  for (const actions of [[], 'user_ban', [7], [''], ['x'.repeat(61)], Array(201).fill('a')]) {
    assert.match((await ask(R, 'subscribe-audit-log', { actions })).error, /actions must be a list/);
  }

  // Each entry as get-audit-log gives it, with the channel's code hidden.
  const sub = await ask(R, 'subscribe-audit-log', { actions: ['channel_create', 'bot_disable'] });
  assert.equal(sub.ok, true, JSON.stringify(sub));
  assert.equal(sub.lastId, (await db.prepare('SELECT MAX(id) AS id FROM audit_log').get()).id);
  const { bot: spare } = await makeBot(A, 'spare');
  let next = entry('channel_create');
  makeChannel('news');
  const row = await next;
  assert.equal(JSON.parse(row.details).code, '(code hidden)');
  assert.match(row.created_at, /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/);
  assert.deepEqual((await ask(R, 'get-audit-log', { afterId: sub.lastId, action: 'channel_create' })).rows, [row]);
  next = entry('bot_disable');
  await ask(A, 'set-bot-disabled', { botId: spare.id, disabled: true });
  await next;
  assert.deepEqual(rows.map(r => r.action), ['channel_create', 'bot_disable'], 'only the actions asked for');

  // Several at once: every one arrives, once.
  rows.length = 0;
  for (let i = 0; i < 8; i++) (i % 2 ? A : M).emit('rename-bot', { botId: spare.id, name: 'spare_' + i });
  await ask(R, 'subscribe-audit-log');
  await Promise.all(Array.from({ length: 6 }, (_, i) => ask(i % 2 ? A : M, 'create-bot', { name: 'batch_' + i })));
  await wait(300);
  const sent = rows.filter(r => r.action === 'bot_create').map(r => r.id);
  assert.equal(sent.length, 6);
  assert.equal(new Set(rows.map(r => r.id)).size, rows.length);
  assert.deepEqual([...sent].sort((a, b) => a - b), (await audits(db, 'bot_create')).slice(-6).map(r => r.id));
  // A refused change writes nothing and sends nothing.
  rows.length = 0;
  await ask(B, 'delete-bot', { botId });
  await wait(150);
  assert.equal(rows.length, 0);

  assert.deepEqual(await ask(R, 'unsubscribe-audit-log'), { ok: true });
  await ask(A, 'set-bot-disabled', { botId: spare.id, disabled: false });
  await wait(150);
  assert.equal(rows.length, 0, 'unsubscribed');

  // The switch going off ends it at once.
  await ask(R, 'subscribe-audit-log', {});
  let dropped = packet(R, 'audit-log-unsubscribed');
  assert.deepEqual(await ask(A, 'set-bot-audit-stream', { botId, on: false }), { ok: true });
  assert.deepEqual(await dropped, { reason: 'Stream audit log events was turned off for this bot' });
  makeChannel('unheard');
  await ask(A, 'get-bots', {});
  await wait(150);
  assert.equal(rows.length, 0);

  // Losing View Audit Log ends it at the next entry, and turns the switch off.
  await ask(A, 'set-bot-audit-stream', { botId, on: true });
  await ask(R, 'subscribe-audit-log', {});
  await db.prepare('DELETE FROM role_permissions WHERE role_id = ?').run(reader);
  dropped = packet(R, 'audit-log-unsubscribed');
  makeChannel('secret');
  assert.match((await dropped).reason, /no longer has View Audit Log/);
  await wait(300);
  assert.equal(rows.length, 0);
  assert.equal((await db.prepare('SELECT bot_audit_stream FROM users WHERE id = ?').get(botId)).bot_audit_stream, 0);
  const off = (await audits(db, 'bot_audit_stream_off')).at(-1);
  assert.deepEqual([off.actor_id, off.target_id, JSON.parse(off.details)], [null, botId, { reason: 'lost View Audit Log' }]);
  assert.ok(bob.id);
});
