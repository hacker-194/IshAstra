import { AgentMailClient } from 'agentmail';

const SEND_FIELDS = [
  'labels', 'replyTo', 'to', 'cc', 'bcc', 'subject', 'text', 'html', 'attachments', 'headers', 'trackOpens',
];
const REPLY_FIELDS = [
  'labels', 'replyTo', 'to', 'cc', 'bcc', 'replyAll', 'text', 'html', 'attachments', 'headers', 'trackOpens',
];

function pickFields(request, fields) {
  const picked = {};
  for (const field of fields) {
    if (request?.[field] !== undefined) picked[field] = request[field];
  }
  return picked;
}

function normalizeAddress(value) {
  if (typeof value !== 'string') return '';
  const match = value.match(/<([^>]+)>/);
  return (match ? match[1] : value).trim().toLowerCase();
}

function approvedByOf(approval) {
  const approvedBy = typeof approval?.approvedBy === 'string' ? approval.approvedBy.trim() : '';
  return approval?.approved === true && approvedBy ? approvedBy : null;
}

// Adapter with an injectable AgentMail client. Importing this file does nothing;
// every network action runs only when a caller invokes a method.
export function createAgentMailAdapter({ client, inboxId = null, inboxEmail = null } = {}) {
  let inbox = inboxId ? { inboxId, email: inboxEmail || '' } : null;
  const seenEventIds = new Set();
  const pendingReplies = new Map();
  const outbound = new Map();
  let inboundSocket = null;

  async function ensureInbox(request = {}) {
    if (inbox) return { inboxId: inbox.inboxId, email: inbox.email, reused: true };
    const created = await client.inboxes.create(request);
    if (!created?.inboxId) throw new Error('AgentMail did not return an inbox ID.');
    inbox = { inboxId: created.inboxId, email: created.email || '' };
    return { inboxId: inbox.inboxId, email: inbox.email, reused: false };
  }

  async function sendMessage(request, approval) {
    const approvedBy = approvedByOf(approval);
    if (!approvedBy) return { sent: false, reason: 'human_approval_required' };
    if (!inbox) return { sent: false, reason: 'inbox_not_ready' };
    const payload = pickFields(request, SEND_FIELDS);
    const response = await client.inboxes.messages.send(inbox.inboxId, payload);
    const record = {
      kind: 'send',
      inboxId: inbox.inboxId,
      messageId: response.messageId,
      threadId: response.threadId,
      approvedBy,
    };
    outbound.set(response.messageId, record);
    return { sent: true, ...record };
  }

  async function replyToMessage(messageId, request, approval) {
    const approvedBy = approvedByOf(approval);
    if (!approvedBy) return { sent: false, reason: 'human_approval_required' };
    if (!inbox) return { sent: false, reason: 'inbox_not_ready' };
    const payload = pickFields(request, REPLY_FIELDS);
    const response = await client.inboxes.messages.reply(inbox.inboxId, messageId, payload);
    const record = {
      kind: 'reply',
      inboxId: inbox.inboxId,
      replyToMessageId: messageId,
      messageId: response.messageId,
      threadId: response.threadId,
      approvedBy,
    };
    outbound.set(response.messageId, record);
    return { sent: true, ...record };
  }

  // Events arrive on the SDK's API-key-authenticated WebSocket. Check the
  // envelope, inbox and sender before reading untrusted message content.
  function handleInboundEvent(event) {
    if (!event || typeof event !== 'object' || event.type !== 'event') {
      return { accepted: false, reason: 'invalid_event' };
    }
    if (event.eventType !== 'message.received') {
      return { accepted: false, reason: 'unsupported_event' };
    }
    if (typeof event.eventId !== 'string' || !event.eventId) {
      return { accepted: false, reason: 'invalid_event_id' };
    }
    if (seenEventIds.has(event.eventId)) {
      return { accepted: false, reason: 'duplicate_event' };
    }
    const message = event.message;
    if (!message || typeof message !== 'object') {
      return { accepted: false, reason: 'invalid_message' };
    }
    if (!inbox || message.inboxId !== inbox.inboxId) {
      return { accepted: false, reason: 'wrong_inbox' };
    }
    const from = normalizeAddress(message.from);
    if (from && inbox.email && from === normalizeAddress(inbox.email)) {
      return { accepted: false, reason: 'self_mail' };
    }
    if (typeof message.messageId !== 'string' || !message.messageId) {
      return { accepted: false, reason: 'invalid_message' };
    }

    seenEventIds.add(event.eventId);
    const pending = {
      eventId: event.eventId,
      inboxId: message.inboxId,
      messageId: message.messageId,
      threadId: message.threadId || null,
      from: from || String(message.from || ''),
      subject: typeof message.subject === 'string' ? message.subject : '',
      text: typeof message.text === 'string'
        ? message.text
        : (typeof message.extractedText === 'string' ? message.extractedText : ''),
      untrusted: true,
      requiresApproval: true,
    };
    pendingReplies.set(event.eventId, pending);
    return { accepted: true, pendingReply: { ...pending } };
  }

  async function startInboundListener() {
    if (inboundSocket) return { started: false, reused: true };
    if (!inbox) throw new Error('Create or reuse the inbox before starting the inbound listener.');
    const socket = await client.websockets.connect();
    socket.on('message', handleInboundEvent);
    socket.sendSubscribe({
      type: 'subscribe',
      eventTypes: ['message.received'],
      inboxIds: [inbox.inboxId],
    });
    inboundSocket = socket;
    return { started: true, reused: false };
  }

  function stopInboundListener() {
    inboundSocket?.close?.();
    inboundSocket = null;
  }

  return {
    ensureInbox,
    sendMessage,
    replyToMessage,
    handleInboundEvent,
    startInboundListener,
    stopInboundListener,
    getInbox: () => (inbox ? { ...inbox } : null),
    getOutboundMessage: (messageId) => {
      const record = outbound.get(messageId);
      return record ? { ...record } : null;
    },
    getPendingReplies: () => Array.from(pendingReplies.values(), (item) => ({ ...item })),
  };
}

// Live factory: requires AGENTMAIL_API_KEY from the process environment.
export function createLiveAgentMailAdapter(options = {}) {
  const apiKey = typeof process.env.AGENTMAIL_API_KEY === 'string'
    ? process.env.AGENTMAIL_API_KEY.trim()
    : '';
  if (!apiKey) {
    throw new Error('AGENTMAIL_API_KEY is not set. Set it in the environment to use AgentMail.');
  }
  const client = new AgentMailClient({ apiKey });
  return createAgentMailAdapter({ ...options, client });
}
