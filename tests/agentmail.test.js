import test from 'node:test';
import assert from 'node:assert/strict';
import { createAgentMailAdapter } from '../lib/agentmail.js';

function createFakeClient() {
  const calls = { create: [], send: [], reply: [], subscribe: [] };
  const handlers = {};
  let sequence = 0;
  const client = {
    inboxes: {
      async create(request) {
        calls.create.push(request);
        return { inboxId: 'inbox_1', email: 'agent@agentmail.to' };
      },
      messages: {
        async send(inboxId, request) {
          calls.send.push({ inboxId, request });
          sequence += 1;
          return { messageId: `out_${sequence}`, threadId: `thread_${sequence}` };
        },
        async reply(inboxId, messageId, request) {
          calls.reply.push({ inboxId, messageId, request });
          sequence += 1;
          return { messageId: `reply_${sequence}`, threadId: `thread_${sequence}` };
        },
      },
    },
    websockets: {
      async connect() {
        const socket = {
          on(event, handler) {
            handlers[event] = handler;
            return socket;
          },
          sendSubscribe(message) {
            calls.subscribe.push(message);
          },
          close() {},
        };
        return socket;
      },
    },
  };
  return { client, calls, handlers };
}

function inboundEvent({ eventId = 'evt_1', message = {} } = {}) {
  return {
    type: 'event',
    eventType: 'message.received',
    eventId,
    message: {
      inboxId: 'inbox_1',
      messageId: 'msg_in_1',
      threadId: 'thr_in_1',
      from: 'customer@example.com',
      to: ['agent@agentmail.to'],
      subject: 'Hello',
      text: 'Untrusted sender text that must never trigger a send by itself.',
      ...message,
    },
  };
}

test('creates inbox once, requires approval, and sends/replies on exact SDK routes with thread IDs', async () => {
  const { client, calls } = createFakeClient();
  const adapter = createAgentMailAdapter({ client });

  const first = await adapter.ensureInbox({ displayName: 'Support' });
  const second = await adapter.ensureInbox({ displayName: 'Other' });
  assert.equal(first.reused, false);
  assert.equal(first.inboxId, 'inbox_1');
  assert.equal(second.reused, true);
  assert.equal(second.inboxId, 'inbox_1');
  assert.equal(calls.create.length, 1);
  assert.deepEqual(calls.create[0], { displayName: 'Support' });

  const sendRequest = { to: ['customer@example.com'], subject: 'Update', text: 'Approved body' };
  const unapprovedSend = await adapter.sendMessage(sendRequest, null);
  assert.deepEqual(unapprovedSend, { sent: false, reason: 'human_approval_required' });
  const declinedSend = await adapter.sendMessage(sendRequest, { approved: false, approvedBy: 'analyst' });
  assert.deepEqual(declinedSend, { sent: false, reason: 'human_approval_required' });
  assert.equal(calls.send.length, 0);

  const unapprovedReply = await adapter.replyToMessage('msg_in_1', { text: 'No approval' });
  assert.deepEqual(unapprovedReply, { sent: false, reason: 'human_approval_required' });
  assert.equal(calls.reply.length, 0);

  const approval = { approved: true, approvedBy: 'analyst' };
  const sent = await adapter.sendMessage(sendRequest, approval);
  assert.equal(sent.sent, true);
  assert.equal(sent.inboxId, 'inbox_1');
  assert.equal(sent.messageId, 'out_1');
  assert.equal(sent.threadId, 'thread_1');
  assert.equal(sent.approvedBy, 'analyst');
  assert.deepEqual(calls.send, [{
    inboxId: 'inbox_1',
    request: { to: ['customer@example.com'], subject: 'Update', text: 'Approved body' },
  }]);
  assert.deepEqual(adapter.getOutboundMessage('out_1'), {
    kind: 'send',
    inboxId: 'inbox_1',
    messageId: 'out_1',
    threadId: 'thread_1',
    approvedBy: 'analyst',
  });

  const replied = await adapter.replyToMessage('msg_in_1', { text: 'Approved reply' }, approval);
  assert.equal(replied.sent, true);
  assert.equal(replied.replyToMessageId, 'msg_in_1');
  assert.equal(replied.messageId, 'reply_2');
  assert.equal(replied.threadId, 'thread_2');
  assert.deepEqual(calls.reply, [{
    inboxId: 'inbox_1',
    messageId: 'msg_in_1',
    request: { text: 'Approved reply' },
  }]);
  assert.deepEqual(adapter.getOutboundMessage('reply_2'), {
    kind: 'reply',
    inboxId: 'inbox_1',
    replyToMessageId: 'msg_in_1',
    messageId: 'reply_2',
    threadId: 'thread_2',
    approvedBy: 'analyst',
  });
});

test('inbound events are routed, deduplicated, filtered and kept pending without automatic replies', async () => {
  const { client, calls, handlers } = createFakeClient();
  const adapter = createAgentMailAdapter({ client });
  await adapter.ensureInbox();
  const started = await adapter.startInboundListener();
  assert.equal(started.started, true);
  assert.deepEqual(calls.subscribe, [{
    type: 'subscribe',
    eventTypes: ['message.received'],
    inboxIds: ['inbox_1'],
  }]);
  assert.equal(typeof handlers.message, 'function');

  const accepted = handlers.message(inboundEvent());
  assert.equal(accepted.accepted, true);
  assert.equal(accepted.pendingReply.untrusted, true);
  assert.equal(accepted.pendingReply.requiresApproval, true);
  assert.equal(accepted.pendingReply.messageId, 'msg_in_1');
  assert.equal(accepted.pendingReply.threadId, 'thr_in_1');
  assert.equal(adapter.getPendingReplies().length, 1);
  assert.equal(calls.send.length, 0, 'inbound mail must not send automatically');
  assert.equal(calls.reply.length, 0, 'inbound mail must not reply automatically');

  const duplicate = handlers.message(inboundEvent());
  assert.deepEqual(duplicate, { accepted: false, reason: 'duplicate_event' });
  assert.equal(adapter.getPendingReplies().length, 1, 'duplicate event makes no second pending reply');

  const wrongInbox = inboundEvent({ eventId: 'evt_2', message: { inboxId: 'inbox_other' } });
  let contentRead = false;
  Object.defineProperty(wrongInbox.message, 'text', {
    get() {
      contentRead = true;
      return 'should not be parsed';
    },
  });
  assert.deepEqual(handlers.message(wrongInbox), { accepted: false, reason: 'wrong_inbox' });
  assert.equal(contentRead, false, 'wrong-inbox content must not be read');

  const selfMail = inboundEvent({
    eventId: 'evt_3',
    message: { from: 'Agent <agent@agentmail.to>' },
  });
  let selfContentRead = false;
  Object.defineProperty(selfMail.message, 'text', {
    get() {
      selfContentRead = true;
      return 'should not be parsed';
    },
  });
  assert.deepEqual(handlers.message(selfMail), { accepted: false, reason: 'self_mail' });
  assert.equal(selfContentRead, false, 'self-mail content must not be read');

  assert.deepEqual(handlers.message({ type: 'subscribed' }), { accepted: false, reason: 'invalid_event' });
  assert.deepEqual(
    handlers.message({ type: 'event', eventType: 'message.sent', eventId: 'evt_4', message: {} }),
    { accepted: false, reason: 'unsupported_event' },
  );

  assert.equal(adapter.getPendingReplies().length, 1);
  assert.equal(calls.send.length, 0);
  assert.equal(calls.reply.length, 0);

  const pending = adapter.getPendingReplies()[0];
  const reply = await adapter.replyToMessage(pending.messageId, { text: 'Approved' }, { approved: true, approvedBy: 'analyst' });
  assert.equal(reply.sent, true);
  assert.equal(reply.threadId, 'thread_1');
  assert.equal(calls.reply.length, 1);
});
