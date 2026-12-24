'use strict';

// Showing a saved change to someone's roles, or to a role, on every device
// people have open and in the member lists, on PostgreSQL. roleRefresh.js and
// roles.js do this for SQLite.

const { inOrder } = require('../db/transactionSteps');

module.exports = function createRoleDisplay({ io, db, permissions, presence, viewers, currentAccount, sendChannelList }) {
  async function showDevices(userId, lost) {
    const devices = [...io.sockets.sockets.values()].filter(s => s.user?.id === userId);
    if (!devices.length) return;
    function leave() {
      for (const socket of devices) {
        for (const code of lost) socket.leave('channel:' + code);
        if (lost.includes(socket.currentChannel)) socket.currentChannel = null;
        if (lost.includes(viewers.get(socket.id))) viewers.delete(socket.id);
      }
    }
    leave();
    const [roles, effectiveLevel, all, globalPermissions, uploadMb] = await Promise.all([
      permissions.getUserRoles(userId), permissions.getUserEffectiveLevel(userId), permissions.getUserPermissions(userId),
      permissions.getUserGlobalPermissions(userId), permissions.getUserUploadMb(userId),
    ]);
    const accounts = await Promise.all(devices.map(currentAccount));
    // Again, for a room joined by a request that was already under way.
    // The new list puts them back into the rooms that are still theirs.
    leave();
    await Promise.all(devices.map(async (socket, i) => {
      if (!accounts[i] || !socket.connected) return;
      socket.emit('roles-updated', { roles, effectiveLevel, permissions: all, globalPermissions });
      socket.emit('server-setting-changed', { key: 'max_upload_mb_effective', value: String(uploadMb) });
      await sendChannelList(socket, !!accounts[i].is_admin);
    }));
  }

  // One person's roles changed; lost are codes of channels they left.
  async function showRoleChange(userId, lost) {
    await showDevices(userId, lost);
    // Only the member lists this person is or was in.
    const theirs = await db.prepare('SELECT c.code FROM channels c JOIN channel_members m ON m.channel_id = c.id WHERE m.user_id = ?').all(userId);
    const codes = new Set([...lost, ...theirs.map(ch => ch.code)]);
    for (const code of new Set(viewers.values())) if (codes.has(code)) await presence.emitMembers(code);
  }

  // A role itself changed, for these people or for everyone connected (null).
  // lost has the codes of the channels it closed, by person.
  async function showRolesChange(roleChanges, userIds, lost) {
    const connected = new Set([...io.sockets.sockets.values()].filter(s => s.user).map(s => s.user.id));
    const people = new Set([...(userIds || connected), ...lost.keys()]);
    for (const userId of people) {
      if (connected.has(userId)) await inOrder(roleChanges, userId, () => showDevices(userId, lost.get(userId) || []));
    }
    for (const code of new Set(viewers.values())) await presence.emitMembers(code);
  }

  return { showRoleChange, showRolesChange };
};
