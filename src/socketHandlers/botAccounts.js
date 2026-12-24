'use strict';

// The Bots page in Settings (src/botAccounts.js has who may do what).
//
//   get-bots                       gives { bots, canCreate }
//   create-bot { name }            gives { bot, token }
//   regenerate-bot-token { botId } gives { token }
//   set-bot-disabled { botId, disabled }
//   rename-bot { botId, name }     also open to the bot itself
//   bot-avatar-changed { botId }   after a new picture was uploaded or removed
//   add-bot-creator / remove-bot-creator { botId, userId or username }
//   set-bot-audit-stream { botId, on }  whether it hears audit log entries
//                                       and message changes as they happen
//   delete-bot { botId }
//
// Each answers through its callback: what was asked for, or { error }.
// Anyone who could be looking at a bot is told to load the list again.
//
// The checks and the change they allow are one transaction, and nobody is
// told of a change before it is saved.

const bots = require('../botAccounts');
const { issueBotToken, forgetSession, provisionNewUser } = require('../auth');
const { joinDefaultSteps } = require('./channelList');
const { runSync, runAsync, deliverSteps, inOrder } = require('../db/transactionSteps');
const { lockAccountNames } = require('../db/userProfiles');
const { provision } = require('../db/postgres/register');
const writeAudit = require('../db/postgres/audit');
const removeBot = require('../db/botRemoval');
const createPermissions = require('./asyncPermissions');

module.exports = function register(socket, ctx, on = socket.on.bind(socket)) {
  const { io, db, logAudit, auditStream, messageLog } = ctx;
  const pg = db.kind === 'postgres';
  const botId = (data) => (data && Number.isInteger(data.botId) ? data.botId : null);

  // Every live connection of the bot.
  const botSockets = (id) => [...io.sockets.sockets.values()].filter(s => s.user && s.user.id === id);
  const signOut = (id) => botSockets(id).forEach(s => s.disconnect(true));
  const changed = () => io.except('bot-sockets').emit('bots-changed');

  // One event: work checks and changes, then returns what to do once that is
  // saved, or refuse(why). names: it takes a name, so nobody else may take
  // one until it is done.
  function action(event, failure, work, { names = false } = {}) {
    on(event, (data, cb) => {
      const done = typeof cb === 'function' ? cb : () => {};
      return deliverSteps(db, function* (tx) {
        if (names) yield lockAccountNames(tx);
        const perms = pg ? createPermissions(tx) : ctx;
        const actor = socket.user;
        const may = function* (permission) { return !!actor.isAdmin || !!(yield perms.userHasPermission(actor.id, permission)); };
        return yield* work({
          tx, data, done, actor, perms, may,
          // What this person may do with the bot, whose row nobody else
          // changes meanwhile.
          access: () => bots.accessSteps(tx, actor, botId(data), perms, tx.kind === 'postgres' ? tx.sql.lock('update') : ''),
          refuse: (error) => () => done({ error }),
          audit: (entry) => (pg ? writeAudit(tx, { actor, target_type: 'user', ...entry }, { inTransaction: true })
            : logAudit?.({ actor, target_type: 'user', ...entry })),
        });
      }, (err) => {
        console.error(`[bots] ${event} failed:`, err.message);
        done({ error: failure });
      });
    });
  }

  // A new name or picture, wherever the bot is shown right now.
  function* showChange(id) {
    const row = yield db.prepare('SELECT username, display_name, avatar FROM users WHERE id = ?').get(id);
    if (!row) return;
    const name = row.display_name || row.username;
    for (const s of botSockets(id)) {
      s.user.username = row.username;
      s.user.displayName = name;
      s.user.avatar = row.avatar || null;
    }
    if (pg) return yield ctx.refreshMember(id);
    const { channelUsers, voiceUsers } = ctx.state;
    for (const [code, users] of channelUsers) {
      if (!users.has(id)) continue;
      Object.assign(users.get(id), { username: name, avatar: row.avatar || null });
      ctx.emitOnlineUsers(code);
    }
    for (const [code, users] of voiceUsers) {
      if (!users.has(id)) continue;
      users.get(id).username = name;
      ctx.broadcastVoiceUsers(code);
    }
  }
  function refreshLive(id) {
    if (!pg) return runSync(showChange(id));
    return inOrder(ctx.botChanges, id, () => runAsync(showChange(id)))
      .catch(err => console.warn('[bots] could not show the change:', err.message));
  }

  function* describe({ tx, actor, may }, bot, full) {
    const creators = yield tx.prepare(`
      SELECT u.id, COALESCE(u.display_name, u.username) AS name FROM bot_creators c
      JOIN users u ON u.id = c.user_id WHERE c.bot_id = ? ORDER BY LOWER(COALESCE(u.display_name, u.username))
    `).all(bot.id);
    const madeBy = bot.bot_created_by
      ? yield tx.prepare('SELECT id, COALESCE(display_name, username) AS name FROM users WHERE id = ?').get(bot.bot_created_by)
      : null;
    const posted = yield* bots.hasPosted(tx, bot.id);
    return {
      id: bot.id, name: bot.display_name || bot.username, avatar: bot.avatar || null,
      disabled: !!bot.bot_disabled, madeBy: madeBy || null, creators,
      editCreators: full, hasMessages: posted,
      canDelete: !!actor.isAdmin || (full && !posted),
      auditStream: !!bot.bot_audit_stream, canAuditStream: yield* may('view_audit_log'),
    };
  }

  // The stream switch is for whoever can edit the bot and read the audit
  // log themselves.
  action('set-bot-audit-stream', 'Could not change the bot', function* ({ tx, data, done, perms, may, access, refuse, audit }) {
    const a = yield* access();
    if (!a) return refuse('Bot not found');
    if (!(yield* may('view_audit_log'))) return refuse('You need View Audit Log to change this');
    const turnOn = !!data.on;
    if (turnOn && !a.bot.is_admin && !(yield perms.userHasPermission(a.bot.id, 'view_audit_log'))) {
      return refuse('Give this bot the View Audit Log permission first, then turn this on.');
    }
    if (!!a.bot.bot_audit_stream === turnOn) return () => done({ ok: true });
    yield tx.prepare('UPDATE users SET bot_audit_stream = ? WHERE id = ?').run(turnOn ? 1 : 0, a.bot.id);
    yield audit({ action: turnOn ? 'bot_audit_stream_on' : 'bot_audit_stream_off', target_id: a.bot.id, target_name: a.bot.username });
    return () => {
      if (!turnOn) {
        const reason = 'Stream audit log events was turned off for this bot';
        auditStream?.dropUser(a.bot.id, reason);
        messageLog?.dropUser(a.bot.id, reason);
      }
      changed();
      done({ ok: true });
    };
  });

  action('get-bots', 'Could not load bots', function* (turn) {
    const { tx, actor, perms, may, done } = turn;
    const all = yield* may('manage_bots');
    const rows = all
      ? yield tx.prepare('SELECT id FROM users WHERE is_bot = 1 ORDER BY LOWER(username)').all()
      : yield tx.prepare(`
          SELECT u.id FROM users u WHERE u.is_bot = 1 AND (u.bot_created_by = ?
            OR EXISTS (SELECT 1 FROM bot_creators c WHERE c.bot_id = u.id AND c.user_id = ?))
          ORDER BY LOWER(u.username)
        `).all(actor.id, actor.id);
    const list = [];
    for (const { id } of rows) {
      const a = yield* bots.accessSteps(tx, actor, id, perms);
      if (a) list.push(yield* describe(turn, a.bot, a.full));
    }
    return () => done({ bots: list, canCreate: all });
  });

  action('create-bot', 'Could not make the bot', function* (turn) {
    const { tx, data, done, actor, may, refuse, audit } = turn;
    if (!(yield* may('manage_bots'))) return refuse("You don't have permission to make bots");
    const checked = yield* bots.checkNameSteps(tx, data && data.name);
    if (checked.error) return refuse(checked.error);
    const { id } = yield tx.prepare('INSERT INTO users (username, password_hash, is_bot, bot_created_by) VALUES (?, ?, 1, ?) RETURNING id')
      .get(checked.name, bots.NO_PASSWORD, actor.id);
    // The roles and channels a new member gets, without the welcome post.
    // A member with no channel by then joins the default ones when they
    // first connect; a bot joins them now, so its page shows them.
    if (pg) yield provision(tx, id, checked.name, { welcome: false });
    else provisionNewUser(tx, id, checked.name, io, { welcome: false });
    if (!(yield tx.prepare('SELECT 1 FROM channel_members WHERE user_id = ?').get(id))) yield* joinDefaultSteps(tx, id);
    const bot = yield bots.getBot(tx, id);
    const token = yield* issueBotToken(tx, bot);
    yield audit({ action: 'bot_create', target_id: id, target_name: bot.username });
    const a = yield* bots.accessSteps(tx, actor, id, turn.perms);
    const shown = yield* describe(turn, bot, !!a?.full);
    return () => {
      changed();
      done({ bot: shown, token });
    };
  }, { names: true });

  action('regenerate-bot-token', 'Could not make a new token', function* ({ tx, done, access, refuse, audit }) {
    const a = yield* access();
    if (!a) return refuse('Bot not found');
    const token = yield* issueBotToken(tx, a.bot);
    yield audit({ action: 'bot_token_regenerate', target_id: a.bot.id, target_name: a.bot.username });
    return () => {
      // The old token is dead; so are the connections made with it.
      signOut(a.bot.id);
      done({ token });
    };
  });

  action('set-bot-disabled', 'Could not change the bot', function* ({ tx, data, done, access, refuse, audit }) {
    const a = yield* access();
    if (!a) return refuse('Bot not found');
    const disabled = !!data.disabled;
    yield tx.prepare('UPDATE users SET bot_disabled = ? WHERE id = ?').run(disabled ? 1 : 0, a.bot.id);
    yield audit({ action: disabled ? 'bot_disable' : 'bot_enable', target_id: a.bot.id, target_name: a.bot.username });
    return () => {
      forgetSession(a.bot.id);
      if (disabled) signOut(a.bot.id);
      changed();
      done({ success: true, disabled });
    };
  });

  action('rename-bot', 'Could not rename the bot', function* ({ tx, data, done, actor, access, refuse, audit }) {
    const id = botId(data);
    // A bot may rename itself; otherwise its Bot Creators or Bot Manager.
    const self = id === actor.id && !!actor.botAccount;
    const bot = self ? yield bots.getBot(tx, id) : (yield* access())?.bot;
    if (!bot) return refuse('Bot not found');
    const checked = yield* bots.checkNameSteps(tx, data.name, bot.id);
    if (checked.error) return refuse(checked.error);
    yield tx.prepare('UPDATE users SET username = ?, display_name = ? WHERE id = ?').run(checked.name, checked.name, bot.id);
    yield audit({ action: 'bot_rename', target_id: bot.id, target_name: checked.name, details: { from: bot.username } });
    const finish = () => {
      changed();
      done({ success: true, name: checked.name });
    };
    return () => {
      const shown = refreshLive(bot.id);
      return pg ? shown.then(finish) : finish();
    };
  }, { names: true });

  // The picture is stored by /api/upload-avatar (or cleared by
  // /api/remove-avatar) with the bot's id; this shows it where the bot is live.
  action('bot-avatar-changed', 'Could not show the picture', function* ({ access }) {
    const a = yield* access();
    if (!a) return;
    return () => {
      const shown = refreshLive(a.bot.id);
      return pg ? shown.then(changed) : changed();
    };
  });

  // Only the admin and Bot Manager change who a bot's Bot Creators are.
  function editCreators(event, add) {
    action(event, "Could not change the bot's Bot Creators", function* ({ tx, data, done, access, refuse, audit }) {
      const a = yield* access();
      if (!a || !a.full) return refuse("You can't change this bot's Bot Creators");
      // By id, or by the name typed into the page.
      const name = typeof data.username === 'string' ? data.username.trim() : '';
      const person = Number.isInteger(data.userId)
        ? yield tx.prepare('SELECT id, is_bot FROM users WHERE id = ?').get(data.userId)
        : name && (yield tx.prepare('SELECT id, is_bot FROM users WHERE LOWER(username) = LOWER(?) OR LOWER(display_name) = LOWER(?) LIMIT 1').get(name, name));
      if (!person || person.is_bot) return refuse('User not found');
      if (add) yield tx.prepare('INSERT INTO bot_creators (bot_id, user_id) VALUES (?, ?) ON CONFLICT DO NOTHING').run(a.bot.id, person.id);
      else yield tx.prepare('DELETE FROM bot_creators WHERE bot_id = ? AND user_id = ?').run(a.bot.id, person.id);
      yield audit({ action: add ? 'bot_creator_add' : 'bot_creator_remove', target_id: a.bot.id, target_name: a.bot.username, details: { user: person.id } });
      return () => {
        changed();
        done({ success: true });
      };
    });
  }
  editCreators('add-bot-creator', true);
  editCreators('remove-bot-creator', false);

  action('delete-bot', 'Could not delete the bot', function* ({ tx, done, actor, access, refuse, audit }) {
    const a = yield* access();
    if (!a) return refuse('Bot not found');
    // Once a bot has posted, deleting it clears what it said, which only the
    // admin decides.
    const posted = yield* bots.hasPosted(tx, a.bot.id);
    if (posted ? !actor.isAdmin : !a.full) {
      return refuse(posted ? 'This bot has posted messages, so only the admin can delete it' : "You don't have permission to delete bots");
    }
    const entry = { action: 'bot_delete', target_id: a.bot.id, target_name: a.bot.username, details: { messagesCleared: posted } };
    const reason = 'Bot deleted';
    if (pg) {
      yield* removeBot(tx, a.bot, actor.id, reason);
      yield audit(entry);
    }
    return () => {
      if (pg) {
        for (const s of botSockets(a.bot.id)) s.emit('banned', { reason: 'Your account has been deleted by an admin.' });
        signOut(a.bot.id);
      } else {
        // Also takes it out of calls and member lists, so it runs by itself.
        try {
          ctx.removeAccount({ id: a.bot.id, username: a.bot.username, display_name: a.bot.display_name }, posted, reason);
        } catch (err) {
          console.error('[bots] delete failed:', err.message);
          return done({ error: 'Could not delete the bot' });
        }
        audit(entry);
      }
      changed();
      done({ success: true });
    };
  });
};
