'use strict';

// Webhooks, which the app calls bots, for both backends:
//
//   get-webhooks    { channelCode? }        one channel's, or every one
//   create-webhook  { channelCode, name } or { channel_id, name, avatar_url? }
//   update-webhook  { id, ...fields }
//   toggle-webhook  { webhookId } or { id }
//   delete-webhook  { webhookId } or { id }
//   test-webhook    { id }                  sends its callback a test event
//
// A channel's menu sends channelCode or webhookId and gets a small answer;
// the Bot Manager sends id and gets the whole list again.
//
// Having manage_webhooks is not enough on its own: a bot reads every message
// in its channel through its callback, so a person only reaches bots in
// channels they are in, through the role gate. Someone else's bot they see
// without its token or callback secret, and only the admin or its maker
// changes it (where it sends messages, with what secret).

const crypto = require('node:crypto');
const createPermissions = require('./asyncPermissions');
const { canReach } = require('./channelAccess');
const { roomCode } = require('../db/channelSettings');
const { deliverSteps, serializableSteps } = require('../db/transactionSteps');
const { cleanWebhookName, cleanWebhookAvatarUrl } = require('../webhookFields');

const EVENTS = ['message', 'reaction-added', 'member-joined'];
const FIELDS = `w.id, w.channel_id, w.name, w.token, w.avatar_url, w.is_active, w.created_at, w.created_by,
  w.callback_url, w.callback_secret, w.subscribed_events, w.last_delivery_status, w.last_delivery_at,
  w.last_delivery_error, w.failure_count, w.can_moderate, w.can_use_voice`;
const BAD_AVATAR = 'Bot avatar must be an uploaded image or an https link';

// Which events a bot hears, from a list or a comma-separated string: '*' for
// all of them, and when none of those asked for exists.
function subscribedEvents(raw) {
  const list = Array.isArray(raw) ? raw.join(',') : raw;
  if (typeof list !== 'string') return '*';
  return list.split(',').map(name => name.trim()).filter(name => EVENTS.includes(name)).join(',') || '*';
}

function callbackUrl(raw) {
  const url = typeof raw === 'string' ? raw.trim().slice(0, 1024) : '';
  return /^https?:\/\//i.test(url) ? url : null;
}

module.exports = function register(socket, ctx, on = socket.on.bind(socket)) {
  const { db } = ctx;
  const pg = db.kind === 'postgres';
  const tell = text => socket.emit('error-msg', text);
  const refuse = text => () => tell(text);
  const ownsBot = hook => socket.user.isAdmin || hook.created_by === socket.user.id;

  // Bots post and listen over HTTP, which the PostgreSQL preview does not
  // serve yet, so making one there or switching it on says so.
  const notYet = () => { if (pg) socket.emit('toast', { message: 'Bots cannot post or hear anything on this server yet', type: 'info' }); };

  // The channel a bot can be in for this person, or null. Never a DM.
  function* botChannel(tx, perms, column, value) {
    const room = yield tx.prepare(`SELECT id, code, name, is_dm, role_gate FROM channels WHERE ${column} = ?`).get(value);
    return room && !room.is_dm && (yield* canReach(tx, socket.user, perms, room)) ? room : null;
  }

  function* visibleHooks(tx, perms, channel = null) {
    const rows = channel
      ? yield tx.prepare(`SELECT ${FIELDS} FROM webhooks w WHERE w.channel_id = ? ORDER BY w.created_at DESC, w.id DESC`).all(channel.id)
      : yield tx.prepare(`SELECT ${FIELDS}, c.name AS channel_name, c.code AS channel_code
          FROM webhooks w JOIN channels c ON w.channel_id = c.id ORDER BY w.created_at DESC, w.id DESC`).all();
    const reached = new Map();
    const visible = [];
    for (const hook of rows) {
      const id = hook.channel_id;
      if (!reached.has(id)) reached.set(id, socket.user.isAdmin || !!(yield* botChannel(tx, perms, 'id', id)));
      if (reached.get(id)) visible.push(ownsBot(hook) ? hook : { ...hook, token: null, callback_secret: null });
    }
    return visible;
  }

  // update() answers with a refusal to run, with nothing, or with what was
  // changed: { audit, revoke, then }. revoke says why the bot must leave the
  // voice call it may be in.
  function action(event, failure, update, { quiet = false } = {}) {
    on(event, data => deliverSteps(db, function* (tx) {
      const perms = pg ? createPermissions(tx) : ctx;
      if (!socket.user.isAdmin && !(yield perms.userHasPermission(socket.user.id, 'manage_webhooks'))) {
        return quiet ? undefined : refuse('You don\'t have permission to manage webhooks');
      }
      const change = yield* update(tx, data && typeof data === 'object' ? data : null, perms);
      if (!change || typeof change === 'function') return change;
      return async () => {
        // SQLite must not wait here: everything goes out in this turn.
        if (change.revoke) ctx.revokeBotVoiceAccess?.(change.id, change.revoke);
        const audited = change.audit && ctx.logAudit?.({ actor: socket.user, ...change.audit });
        if (pg) await audited;
        change.then();
      };
    }, err => {
      console.error(failure + ':', err);
      tell(failure);
    }, serializableSteps));
  }

  // The bot a request names, or a refusal to run in its place.
  // `denied` is what is wrong with the request itself, if anything.
  function* ownBot(tx, perms, id, what, denied = null) {
    const hook = yield tx.prepare('SELECT * FROM webhooks WHERE id = ?').get(id);
    if (!hook || !(yield* botChannel(tx, perms, 'id', hook.channel_id))) return refuse('Webhook not found');
    if (denied) return refuse(denied);
    return ownsBot(hook) ? hook : refuse(`Only the person who made this bot, or the admin, can ${what}`);
  }
  const botId = raw => { const id = parseInt(raw, 10); return Number.isSafeInteger(id) ? id : 0; };

  action('get-webhooks', 'Failed to load webhooks', function* (tx, data, perms) {
    if (!data?.channelCode) {
      const webhooks = yield* visibleHooks(tx, perms);
      return () => socket.emit('webhooks-list', { webhooks });
    }
    const channelCode = roomCode(data.channelCode);
    const channel = channelCode && (yield* botChannel(tx, perms, 'code', channelCode));
    if (!channel) return;
    const webhooks = yield* visibleHooks(tx, perms, channel);
    return () => socket.emit('webhooks-list', { channelCode, webhooks });
  }, { quiet: true });

  action('create-webhook', 'Failed to create webhook', function* (tx, data, perms) {
    if (!data) return;
    const inMenu = !!data.channelCode;
    let channel, name, avatarUrl = null;
    if (inMenu) {
      const code = roomCode(data.channelCode);
      if (!code) return;
      channel = yield* botChannel(tx, perms, 'code', code);
      if (!channel) return refuse('Channel not found');
      name = typeof data.name === 'string' ? cleanWebhookName(data.name) : 'Bot';
      if (!name) return refuse('Webhook name is required');
    } else {
      name = cleanWebhookName(data.name);
      const channelId = botId(data.channel_id);
      if (!name || !channelId) return refuse('Name and channel required');
      // Only this server's uploads or https images, as for a message's avatar.
      avatarUrl = cleanWebhookAvatarUrl(data.avatar_url);
      if (typeof data.avatar_url === 'string' && data.avatar_url.trim() && !avatarUrl) return refuse(BAD_AVATAR);
      channel = yield* botChannel(tx, perms, 'id', channelId);
      if (!channel) return refuse('Channel not found');
    }
    const token = crypto.randomBytes(32).toString('hex');
    const { id } = yield tx.prepare('INSERT INTO webhooks (channel_id, name, token, avatar_url, created_by) VALUES (?, ?, ?, ?, ?) RETURNING id')
      .get(channel.id, name, token, avatarUrl, socket.user.id);
    const webhooks = inMenu ? null : yield* visibleHooks(tx, perms);
    return {
      audit: { action: 'webhook_create', target_name: name, details: { channel: channel.name } },
      then() {
        if (inMenu) {
          socket.emit('webhook-created', {
            id, channel_id: channel.id, channel_code: channel.code, name, token, is_active: 1, created_at: new Date().toISOString(),
          });
        } else {
          socket.emit('webhooks-list', { webhooks });
          socket.emit('toast', { message: `Webhook "${name}" created for #${channel.name}`, type: 'success' });
        }
        notYet();
      },
    };
  });

  action('delete-webhook', 'Failed to delete webhook', function* (tx, data, perms) {
    const id = botId(data?.webhookId || data?.id);
    if (!id) return;
    const hook = yield* ownBot(tx, perms, id, 'delete it');
    if (typeof hook === 'function') return hook;
    yield tx.prepare('DELETE FROM webhooks WHERE id = ?').run(id);
    const webhooks = data.webhookId ? null : yield* visibleHooks(tx, perms);
    return {
      id, revoke: 'Webhook was deleted', audit: { action: 'webhook_delete', target_name: hook.name },
      then() {
        if (!webhooks) return socket.emit('webhook-deleted', { webhookId: id });
        socket.emit('webhooks-list', { webhooks });
        tell('Webhook deleted');
      },
    };
  });

  action('toggle-webhook', 'Failed to change webhook', function* (tx, data, perms) {
    const id = botId(data?.webhookId || data?.id);
    if (!id) return;
    const hook = yield* ownBot(tx, perms, id, 'turn it on or off');
    if (typeof hook === 'function') return hook;
    const active = hook.is_active ? 0 : 1;
    yield tx.prepare('UPDATE webhooks SET is_active = ? WHERE id = ?').run(active, id);
    const webhooks = data.webhookId ? null : yield* visibleHooks(tx, perms);
    return {
      id, revoke: active ? null : 'Webhook was disabled',
      audit: { action: 'webhook_update', target_name: hook.name, details: { active: !!active } },
      then() {
        if (webhooks) socket.emit('webhooks-list', { webhooks });
        else socket.emit('webhook-toggled', { webhookId: id, is_active: active });
        if (active) notYet();
      },
    };
  });

  action('update-webhook', 'Failed to update webhook', function* (tx, data, perms) {
    const id = botId(data?.id);
    if (!id) return;
    const { isAdmin } = socket.user;
    // Everything is checked before anything is written, so a refusal leaves
    // the bot exactly as it was. Only admins give a bot more rights:
    // manage_webhooks alone would let mods promote their own.
    const hook = yield* ownBot(tx, perms, id, 'change it',
      !isAdmin && data.can_use_voice !== undefined ? 'Only admins can change a bot\'s voice permission' : null);
    if (typeof hook === 'function') return hook;
    if (!isAdmin && data.can_moderate !== undefined) return refuse('Only admins can change a bot\'s moderation permission');
    if (!isAdmin && data.channel_id !== undefined && parseInt(data.channel_id, 10) !== hook.channel_id && (hook.can_use_voice || hook.can_moderate)) {
      return refuse('Only admins can move a bot with privileged permissions');
    }
    const avatarUrl = cleanWebhookAvatarUrl(data.avatar_url);
    if (typeof data.avatar_url === 'string' && data.avatar_url.trim() && !avatarUrl) return refuse(BAD_AVATAR);

    const values = {};
    const name = cleanWebhookName(data.name);
    if (name) values.name = name;
    // A channel this person cannot put a bot in is left out of the change.
    const channel = data.channel_id === undefined ? null : yield* botChannel(tx, perms, 'id', botId(data.channel_id));
    if (channel) values.channel_id = channel.id;
    if (data.avatar_url !== undefined) values.avatar_url = avatarUrl;
    if (data.callback_url !== undefined) values.callback_url = callbackUrl(data.callback_url);
    if (data.callback_secret !== undefined) {
      values.callback_secret = (typeof data.callback_secret === 'string' && data.callback_secret.trim().slice(0, 256)) || null;
    }
    if (data.subscribed_events !== undefined) values.subscribed_events = subscribedEvents(data.subscribed_events);
    if (data.can_moderate !== undefined) values.can_moderate = data.can_moderate ? 1 : 0;
    if (data.can_use_voice !== undefined) values.can_use_voice = data.can_use_voice ? 1 : 0;
    const columns = Object.keys(values);
    if (columns.length) {
      yield tx.prepare(`UPDATE webhooks SET ${columns.map(column => column + ' = ?').join(', ')} WHERE id = ?`).run(...Object.values(values), id);
    }

    // What changed, with the callback secret named but never written down.
    const after = { ...hook, ...values };
    const differs = column => after[column] !== hook[column];
    const details = {};
    if (differs('name')) details.name = { from: hook.name, to: after.name };
    if (differs('channel_id')) details.channel = channel.name;
    if (differs('avatar_url')) details.avatar = after.avatar_url ? 'changed' : 'removed';
    if (differs('callback_url')) details.callbackUrl = after.callback_url || 'removed';
    if (differs('callback_secret')) details.callbackSecret = after.callback_secret ? 'changed' : 'removed';
    if (differs('subscribed_events')) details.events = after.subscribed_events;
    if (differs('can_moderate')) details.canModerate = !!after.can_moderate;
    if (differs('can_use_voice')) details.canUseVoice = !!after.can_use_voice;
    const webhooks = yield* visibleHooks(tx, perms);
    return {
      id,
      revoke: values.can_use_voice === 0 ? 'Bot voice permission was revoked'
        : differs('channel_id') ? 'Webhook voice channel scope changed' : null,
      audit: Object.keys(details).length ? { action: 'webhook_update', target_name: after.name, details } : null,
      then() {
        socket.emit('webhooks-list', { webhooks });
        socket.emit('bot-updated', 'Bot updated');
      },
    };
  });

  // Lets its maker see from the Bot Manager that the bot can be reached.
  // (3.13.0)
  action('test-webhook', 'Failed to test webhook', function* (tx, data, perms) {
    if (!data) return;
    const id = parseInt(data.id || data.webhookId, 10);
    if (Number.isNaN(id)) return;
    const hook = yield tx.prepare('SELECT id, channel_id, callback_url FROM webhooks WHERE id = ? AND is_active = 1').get(botId(id));
    const channel = hook && (yield* botChannel(tx, perms, 'id', hook.channel_id));
    if (!channel) return refuse('Webhook not found or inactive');
    if (!hook.callback_url) return refuse('Webhook has no callback URL');
    return () => {
      if (typeof ctx.fireWebhookEvent !== 'function') return tell('Webhook dispatcher unavailable');
      ctx.fireWebhookEvent(channel.id, channel.code, 'test', { triggered_by: { id: socket.user.id, username: socket.user.displayName } });
      tell('Test event dispatched. Check delivery status in a few seconds.');
    };
  });
};
