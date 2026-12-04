const chatList = document.getElementById('chatList');
const chatSearch = document.getElementById('chatSearch');
const conversationHeader = document.getElementById('conversationHeader');
const messageStream = document.getElementById('messageStream');
const messageForm = document.getElementById('messageForm');
const messageInput = document.getElementById('messageInput');
const messageFile = document.getElementById('messageFile');
const cameraFile = document.getElementById('cameraFile');
const attachButton = document.getElementById('attachButton');
const attachmentMenu = document.getElementById('attachmentMenu');
const attachmentBackdrop = document.getElementById('attachmentBackdrop');
const attachmentPreview = document.getElementById('attachmentPreview');
const attachmentSelection = document.getElementById('attachmentSelection');
const attachmentName = document.getElementById('attachmentName');
const attachmentSize = document.getElementById('attachmentSize');
const removeAttachment = document.getElementById('removeAttachment');
const retryAttachment = document.getElementById('retryAttachment');
const composerStatus = document.getElementById('composerStatus');
const composerError = document.getElementById('composerError');
const sendButton = document.getElementById('sendButton');
const authScreen = document.getElementById('authScreen');
const authStatus = document.getElementById('authStatus');
const loginForm = document.getElementById('loginForm');
const newChatButton = document.getElementById('newChatButton');
const contactDialog = document.getElementById('contactDialog');
const contactForm = document.getElementById('contactForm');
const contactClose = document.getElementById('contactClose');
const devicesButton = document.getElementById('devicesButton');
const devicesDialog = document.getElementById('devicesDialog');
const devicesClose = document.getElementById('devicesClose');
const devicesList = document.getElementById('devicesList');
const accountButton = document.getElementById('accountButton');
const accountMenu = document.getElementById('accountMenu');
const accountSignOut = document.getElementById('accountSignOut');
const cameraDialog = document.getElementById('cameraDialog');
const cameraPreview = document.getElementById('cameraPreview');
const cameraCanvas = document.getElementById('cameraCanvas');
const cameraClose = document.getElementById('cameraClose');
const captureButton = document.getElementById('captureButton');
const pollDialog = document.getElementById('pollDialog');
const pollForm = document.getElementById('pollForm');
const pollClose = document.getElementById('pollClose');
const addPollOption = document.getElementById('addPollOption');
const eventDialog = document.getElementById('eventDialog');
const eventForm = document.getElementById('eventForm');
const eventClose = document.getElementById('eventClose');

let chats = [];
let activeChat = null;
const drafts = new Map();
const renderedMessages = new WeakMap();
let currentUser = null;
let cameraStream = null;
let csrfToken = '';

const nativeFetch = window.fetch.bind(window);
window.fetch = async (input, init = {}) => {
  const method = String(init.method || 'GET').toUpperCase();
  if (method !== 'GET' && method !== 'HEAD' && csrfToken) {
    const headers = new Headers(init.headers || {});
    headers.set('X-CSRF-Token', csrfToken);
    init.headers = headers;
  }
  const response = await nativeFetch(input, init);
  if (response.status === 401 && currentUser && method === 'GET') window.location.reload();
  return response;
};


/* =========================================================
   AUTOMATIC MESSAGE REFRESH
   ========================================================= */

const AUTO_REFRESH_MS = 2000;

let autoRefreshTimer = null;
let autoRefreshBusy = false;
let conversationView = null;
let messageRequest = 0;
let renderedRequest = 0;

async function refreshMessages(chatId) {
  const requestId = ++messageRequest;
  const response = await fetch(`/api/messages/${encodeURIComponent(chatId)}`, {cache: 'no-store'});
  if (!response.ok) return;
  const messages = await response.json();
  if (chatId !== activeChat || chatId !== conversationView || requestId < renderedRequest) return;
  renderedRequest = requestId;
  renderMessages(messages);
}

async function autoRefreshMessages() {
  if (autoRefreshBusy || document.hidden || !currentUser || !activeChat) return;
  autoRefreshBusy = true;
  try {
    await refreshMessages(activeChat);
  } catch {
    // Keep the current conversation visible and retry on the next poll.
  } finally {
    autoRefreshBusy = false;
  }
}


function startAutoRefresh() {
  if (autoRefreshTimer) {
    clearInterval(autoRefreshTimer);
  }

  autoRefreshTimer = setInterval(async () => {
    await autoRefreshMessages();
    await autoRefreshChats();
  }, AUTO_REFRESH_MS);
}


function stopAutoRefresh() {
  if (autoRefreshTimer) {
    clearInterval(autoRefreshTimer);
    autoRefreshTimer = null;
  }
}


async function autoRefreshChats() {
  if (document.hidden || !currentUser) return;
  try {
    await loadChats();
  } catch {
    // Retain the current list while the connection recovers.
  }
}


window.addEventListener(
  'beforeunload',
  stopAutoRefresh
);


document.addEventListener(
  'visibilitychange',
  () => {
    if (document.hidden) {
      return;
    }

    autoRefreshMessages();
    autoRefreshChats();
  }
);


/* =========================================================
   ATTACHMENT MENU
   ========================================================= */

function closeAttachmentMenu() {
  attachmentMenu.classList.remove('open');
  attachmentBackdrop.classList.add('hidden');
}


function openAttachmentMenu() {
  const buttonRect =
    attachButton.getBoundingClientRect();

  attachmentMenu.style.left =
    `${buttonRect.left}px`;

  attachmentMenu.style.bottom =
    `${window.innerHeight - buttonRect.top + 8}px`;

  attachmentMenu.style.right = 'auto';

  attachmentMenu.classList.toggle('open');

  attachmentBackdrop.classList.toggle(
    'hidden'
  );
}


/* =========================================================
   LOCATION
   ========================================================= */

async function shareLocation() {
  if (!navigator.geolocation) {
    alert(
      'Location sharing is not available in this browser.'
    );
    return;
  }

  navigator.geolocation.getCurrentPosition(
    async (position) => {
      const formData = new FormData();

      formData.append(
        'chat_id',
        activeChat
      );

      formData.append(
        'location',
        JSON.stringify({
          latitude:
            position.coords.latitude.toFixed(6),

          longitude:
            position.coords.longitude.toFixed(6),
        })
      );

      const response = await fetch(
        '/api/send',
        {
          method: 'POST',
          body: formData,
        }
      );

      if (!response.ok) {
        alert(
          'Location could not be shared.'
        );
      }

      closeAttachmentMenu();

      await autoRefreshChats();
      await loadMessages(activeChat);
    },
    () => {
      alert(
        'Location permission was not granted.'
      );
    }
  );
}


/* =========================================================
   SERVICE WORKER
   ========================================================= */

if ('serviceWorker' in navigator) {
  window.addEventListener(
    'load',
    () =>
      navigator.serviceWorker.register(
        '/static/service-worker.js'
      )
  );
}


/* =========================================================
   AUTHENTICATION
   ========================================================= */

async function refreshSessionToken(passive = false) {
  const response = await fetch('/api/session' + (passive ? '?passive=1' : ''), {cache: 'no-store'});
  if (!response.ok) throw new Error('Session unavailable');
  const currentSession = await response.json();
  if (typeof currentSession.csrf_token !== 'string' && (!passive || currentSession.authenticated)) {
    throw new Error('Session unavailable');
  }
  csrfToken = currentSession.csrf_token || '';
  return currentSession;
}

let authFormToken;
function getAuthFormToken() {
  if (!authFormToken) {
    authFormToken = fetch('/api/auth/form-token', {cache: 'no-store'}).then(async response => {
      const data = await response.json();
      if (!response.ok || typeof data.form_token !== 'string' || !data.form_token) {
        throw new Error('Form session is unavailable. Reload this page and try again.');
      }
      return data.form_token;
    }).catch(error => {
      authFormToken = undefined;
      throw error;
    });
  }
  return authFormToken;
}

async function submitAuthForm(endpoint, fields) {
  const body = JSON.stringify(fields);
  const submit = async () => {
    const token = await getAuthFormToken();
    const response = await fetch(endpoint, {
      method: 'POST',
      headers: {'Content-Type': 'application/json', 'X-Auth-CSRF-Token': token},
      body,
    });
    return {response, data: await response.json()};
  };
  const stale = result => result.response.status === 403 && result.data.code === 'stale_csrf';
  let result = await submit();
  if (!stale(result)) return result;
  authFormToken = undefined;
  const reload = 'Your form session changed. Reload this page and try again.';
  try {
    result = await submit();
  } catch {
    throw new Error(reload);
  }
  if (stale(result)) throw new Error(reload);
  return result;
}

async function startAuth() {
  const currentSession = await refreshSessionToken(true);
  if (currentSession.authenticated) {
    await showConversation(currentSession.user);
  } else {
    void getAuthFormToken().catch(() => {});
    loginForm.querySelector('[type=submit]').disabled = false;
    if (pairingToken && pairingApprovalDialog) authStatus.textContent = 'Sign in to the intended account to review the device link.';
  }
}

async function showConversation(user) {
  currentUser = user;
  updateAccount(user);
  authScreen.classList.add('hidden');
  await loadChats();
  const previous = sessionStorage.getItem('banksentry-chat:' + user.id);
  const peer = user.demo ? chats.find(chat => chat.id.startsWith('seed:' + user.username + ':')) : null;
  const initial = chats.find(chat => chat.id === previous) || peer || chats[0];
  if (initial) {
    await openChat(initial.id);
  } else {
    renderChats();
    messageForm.classList.add('hidden');
    messageStream.innerHTML = '<div class="empty-chat"><h2>No conversations yet</h2><p>Use Start conversation to find someone by username.</p></div>';
  }
  startAutoRefresh();
  if (pairingToken && pairingApprovalDialog) {
    document.getElementById('pairingAccount').textContent = '@' + user.username;
    pairingApprovalDialog.showModal();
  }
}

function updateAccount(user) {
  if (!user) {
    return;
  }

  const avatar =
    user.avatar || 'B';

  document.getElementById(
    'accountAvatar'
  ).textContent = avatar;

  document.getElementById(
    'accountName'
  ).textContent = user.name;

  document.getElementById(
    'accountPhone'
  ).textContent = user.username ? '@' + user.username : user.phone;

  document.getElementById(
    'accountMenuName'
  ).textContent = user.name;

  document.getElementById(
    'accountMenuPhone'
  ).textContent = user.username ? '@' + user.username : user.phone;
}


/* =========================================================
   CHATS
   ========================================================= */

async function loadChats() {
  const response = await fetch('/api/chats', {cache: 'no-store'});
  if (!response.ok) return;
  const updatedChats = await response.json();
  if (!Array.isArray(updatedChats) || JSON.stringify(updatedChats) === JSON.stringify(chats)) return;
  chats = updatedChats;
  renderChats();
}

function renderChats() {
  const query = chatSearch.value.trim().toLowerCase();
  const selected = document.activeElement?.dataset?.chatId;
  const fragment = document.createDocumentFragment();
  let restoreFocus;
  for (const chat of chats.filter((item) => item.name.toLowerCase().includes(query))) {
    const button = document.createElement('button');
    const last = chat.last_message;
    const preview = last ? (last.sender === 'me' ? 'You: ' : '') + last.body : 'No messages yet';
    button.type = 'button';
    button.className = 'chat-row';
    button.dataset.chatId = chat.id;
    if (chat.id === activeChat) {
      button.classList.add('active');
      button.setAttribute('aria-current', 'true');
    }
    button.innerHTML = `<span class="avatar">${escapeHtml(chat.avatar)}</span>
      <span class="chat-row-copy">
        <strong>${escapeHtml(chat.name)}</strong>
        <small>${escapeHtml(preview)}</small>
      </span>
      <span class="chat-time">${escapeHtml(last?.created_at || '')}</span>`;
    button.addEventListener('click', () => openChat(chat.id));
    fragment.appendChild(button);
    if (selected === chat.id) restoreFocus = button;
  }
  if (!fragment.childNodes.length) {
    const empty = document.createElement('p');
    empty.className = 'chat-list-empty';
    empty.textContent = query ? 'No chats match your search.' : 'No conversations yet.';
    fragment.appendChild(empty);
  }
  chatList.replaceChildren(fragment);
  restoreFocus?.focus({preventScroll: true});
}

async function openChat(chatId) {
  activeChat = chatId;
  sessionStorage.setItem('banksentry-chat:' + currentUser.id, chatId);
  messageForm.classList.remove('hidden');
  document.body.classList.add('mobile-chat-open');
  renderChats();
  await loadMessages(chatId);
}


/* =========================================================
   MESSAGES
   ========================================================= */

async function loadMessages(chatId) {
  const chat = chats.find((item) => item.id === chatId);
  if (!chat) return;
  if (conversationView !== chatId) {
    conversationView = chatId;
    resetMessageActions();
    renderedRequest = ++messageRequest;
    messageStream.replaceChildren();
    conversationHeader.innerHTML = `
      <button class="mobile-back" id="mobileBack" type="button" aria-label="Back to chats">‹</button>
      <span class="avatar">${escapeHtml(chat.avatar)}</span>
      <div><strong>${escapeHtml(chat.name)}</strong><small>${escapeHtml(chat.status)}</small></div>`;
    document.getElementById('mobileBack').addEventListener('click', () => {
      document.body.classList.remove('mobile-chat-open');
      chatList.querySelector('[aria-current="true"]')?.focus();
    });
    renderComposer();
  }
  try {
    await refreshMessages(chatId);
  } catch {
    // Polling will retry without changing the current draft or conversation.
  }
}

function renderMessages(messages) {
  if (!Array.isArray(messages)) return;
  rememberChatMessages(messages);
  if (!messages.length) {
    if (!messageStream.querySelector('.empty-chat')) {
      messageStream.innerHTML = '<div class="empty-chat"><h2>Start a conversation</h2><p>Send a message or attach a file.</p></div>';
    }
    return;
  }

  messageStream.querySelector('.empty-chat')?.remove();
  const previous = new Map(Array.from(messageStream.children, (node) => [node.dataset.messageId, node]));
  const previousScroll = messageStream.scrollTop;
  const atBottom = !openMessagePopover &&
    messageStream.scrollHeight - previousScroll - messageStream.clientHeight < 48;
  const top = messageStream.getBoundingClientRect().top;
  const anchor = atBottom ? null : [...previous.values()].find((node) => node.getBoundingClientRect().bottom > top);
  const anchorOffset = anchor ? anchor.getBoundingClientRect().top - top : 0;
  let next = messageStream.firstElementChild;
  let changed = false;

  for (const message of messages) {
    const row = previous.get(message.id) || createMessageRow(message);
    previous.delete(message.id);
    const bubble = row.querySelector('.message-bubble');
    const signature = JSON.stringify(message);
    if (renderedMessages.get(bubble) !== signature) {
      const button = bubble.contains(document.activeElement) ? document.activeElement : null;
      const focusAction = button?.dataset.action;
      const keepMedia = bubble.querySelector('.attachment-media');
      renderedMessages.set(bubble, signature);
      bubble.innerHTML = renderMessageContent(message);
      const nextMedia = bubble.querySelector('.attachment-media');
      if (keepMedia && nextMedia && keepMedia.getAttribute('src') === nextMedia.getAttribute('src')) {
        nextMedia.replaceWith(keepMedia);
      }
      if (focusAction) bubble.querySelector(`[data-action="${focusAction}"]`)?.focus({preventScroll: true});
      changed = true;
    }
    updateMessageRow(row, message);
    if (row !== next) {
      messageStream.insertBefore(row, next);
      changed = true;
    }
    next = row.nextElementSibling;
  }
  for (const node of previous.values()) {
    node.remove();
    changed = true;
  }

  if (!changed) return;
  if (atBottom) {
    messageStream.scrollTop = messageStream.scrollHeight;
  } else if (anchor?.isConnected) {
    messageStream.scrollTop += anchor.getBoundingClientRect().top - top - anchorOffset;
  } else {
    messageStream.scrollTop = previousScroll;
  }
}


/* =========================================================
   BANKSENTRY SECURITY SCAN UI
   ========================================================= */

function renderAttachmentPreview(attachment, name) {
  const source = escapeHtml(attachment.download_url) + '?preview=1';
  if (attachment.preview_type.startsWith('image/')) {
    return `<button class="image-open" type="button" data-action="view" aria-label="Open image preview"><img class="attachment-media" src="${source}" alt="${name}"></button>`;
  }
  const tag = attachment.preview_type.startsWith('audio/') ? 'audio' : 'video';
  return `<${tag} class="attachment-media" controls preload="metadata" src="${source}" aria-label="${name}"></${tag}>`;
}

function renderMessageContent(message) {
  const reply = message.reply_id
    ? `<button class="quoted-message" type="button" data-action="jump">↪ ${escapeHtml(message.reply_body)}</button>` : '';
  const reactions = [message.own_reaction, message.peer_reaction].filter(Boolean);
  const badges = reactions.length ? `<small class="reaction-badges" aria-label="Reactions ${reactions.join(' ')}">${reactions.join(' ')}</small>` : '';
  return reply + renderBubbleBody(message) + badges;
}

function renderBubbleBody(message) {
  const meta =
    `<small class="message-meta">
      ${escapeHtml(message.created_at || '')}
      ${message.sender === 'me' && message.attachment?.status !== 'sent'
        ? '<span aria-label="Sent" title="Sent"> · ✓</span>' : ''}
    </small>`;

  const attachment =
    message.attachment || {};

  const scan =
    attachment.scan;


  /* -------------------------
     LOCATION
     ------------------------- */

  if (message.type === 'location') {
    return `
      <div class="location-card">
        <span>⌖</span>

        <div>
          <strong>
            Shared location
          </strong>

          <small>
            ${escapeHtml(
              attachment.latitude
            )},
            ${escapeHtml(
              attachment.longitude
            )}
          </small>
        </div>
      </div>

      ${meta}
    `;
  }


  /* -------------------------
     LINK
     ------------------------- */

  if (attachment.status === 'sent' && (message.type === 'attachment' || message.type === 'link')) {
    const name = escapeHtml(attachment.name || message.body || 'Attachment');
    return `<div class="file-card"><div><strong>${name}</strong><small>Sent</small></div></div>${meta}`;
  }

  if (message.type === 'link' && attachment.parts?.length) {
    const parts = attachment.parts.map(part => {
      const text = escapeHtml(part.text);
      if (!part.scan) return text;
      if (part.scan.decision === 'allowed' && part.scan.url) {
        return `<a class="message-link" href="${escapeHtml(part.scan.url)}" target="_blank" rel="noopener noreferrer">${text}</a>`;
      }
      return `<span class="unsafe-link">${text} <small>(${part.scan.decision === "blocked" ? "Blocked" : "Couldn’t verify"})</small></span>`;
    });
    return `<p class="message-text">${parts.join('')}</p>${meta}`;
  }

  /* -------------------------
     FILE ATTACHMENT
     ------------------------- */

  if (message.type === 'attachment') {
    const name = escapeHtml(attachment.name || message.body || 'Attachment');
    const state = scan?.availability === 'unavailable' ? 'unavailable' : scan?.decision;
    const label = {
      pending: ['apk', 'zip'].includes(attachment.format) ? 'Checking' : 'Preparing attachment',
      blocked: 'Blocked by policy', unverified: 'Couldn’t verify', unavailable: 'Attachment unavailable. Ask the sender to resend.',
    }[state];
    if (attachment.download_url && attachment.preview_type) {
      return `${renderAttachmentPreview(attachment, name)}${meta}`;
    }
    const details = [attachment.format?.toUpperCase(), attachment.size == null ? null : formatBytes(attachment.size)].filter(Boolean);
    const download = attachment.download_url
      ? `<a class="compact-download" data-action="download" href="${escapeHtml(attachment.download_url)}" download>Download</a>` : '';
    const unavailableReason = (state !== 'unavailable' && !['apk', 'zip'].includes(attachment.format) && label && state !== 'pending')
      ? `<small>${escapeHtml(scan.explanation)}</small>` : '';
    return `<div class="document-tile"><div><strong>${name}</strong><small>${escapeHtml(details.join(' · '))}</small></div>
      ${download || (label ? `<small class="attachment-state" role="status">${label}</small>` : '')}
      ${unavailableReason}</div>${meta}`;
  }

  /* -------------------------
     NORMAL TEXT
     ------------------------- */

  return `<p class="message-text">${escapeHtml(message.body || '')}</p>${meta}`;
}


/* =========================================================
   FILE SIZE
   ========================================================= */

function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`;
}


/* =========================================================
   HTML ESCAPING
   ========================================================= */

function escapeHtml(value) {
  return String(value).replace(
    /[&<>'\"]/g,
    (character) =>
      ({
        '&': '&amp;',
        '<': '&lt;',
        '>': '&gt;',
        "'": '&#39;',
        '\"': '&quot;',
      }[character])
  );
}


/* =========================================================
   SELECTED FILE
   ========================================================= */

function draftFor(chatId) {
  if (!drafts.has(chatId)) {
    drafts.set(chatId, {text: '', reply: null, file: null, uploadToken: null, sending: false, error: '', retryable: false, sent: null});
  }
  return drafts.get(chatId);
}

function renderComposer() {
  document.getElementById('emojiButton').disabled = !activeChat;
  const draft = draftFor(activeChat);
  if (messageInput.value !== draft.text) messageInput.value = draft.text;
  renderReplyDraft(draft.reply);
  const {file, sending, error, retryable, sent} = draft;
  sendButton.disabled = sending || Boolean(file && error && !retryable);
  const sendLabel = file ? (error ? 'Retry attachment' : 'Send attachment') : 'Send message';
  sendButton.setAttribute('aria-label', sendLabel);
  sendButton.title = sendLabel;
  attachButton.disabled = sending;
  removeAttachment.disabled = sending;
  retryAttachment.hidden = !file || !retryable || sending;
  attachmentSelection.hidden = !file;
  attachmentName.textContent = file?.name || '';
  const size = file ? formatBytes(file.size) : '';
  attachmentSize.textContent = file && draft.text.trim() ? size + ' · Text draft kept' : size;
  composerStatus.textContent = sending ? 'Sending…' : (sent?.label || '');
  composerError.textContent = error;
  attachmentPreview.classList.toggle('hidden', !(file || sending || error || sent));
}

function setSelectedFile(file, chatId = activeChat) {
  const draft = draftFor(chatId);
  if (draft.sending) return false;
  draft.file = file;
  draft.uploadToken = file
    ? Array.from(crypto.getRandomValues(new Uint8Array(16)), part => part.toString(16).padStart(2, '0')).join('')
    : null;
  draft.error = '';
  draft.retryable = false;
  draft.sent = null;
  if (chatId === activeChat) renderComposer();
  return true;
}

messageInput.addEventListener('input', () => {
  const draft = draftFor(activeChat);
  draft.text = messageInput.value;
  draft.sent = null;
  renderComposer();
});
removeAttachment.addEventListener('click', () => {
  setSelectedFile(null);
  messageInput.focus();
});
retryAttachment.addEventListener('click', () => sendCurrentMessage());

async function sendCurrentMessage() {
  const chatId = activeChat;
  const draft = draftFor(chatId);
  const {file, text, reply} = draft;
  if (draft.sending || (file && draft.error && !draft.retryable) || (!file && !text.trim())) return;

  const formData = new FormData();
  formData.append('chat_id', chatId);
  if (file) {
    formData.append('file', file);
    formData.append('upload_token', draft.uploadToken);
  } else {
    formData.append('body', text.trim());
    if (reply) formData.append('reply_to', reply.id);
  }

  draft.sending = true;
  draft.error = '';
  draft.retryable = false;
  draft.sent = null;
  renderComposer();

  let confirmed = false;
  try {
    const response = await fetch('/api/send', {method: 'POST', body: formData});
    const data = await response.json().catch(() => null);
    if (response.ok && typeof data?.id === 'string') {
      confirmed = true;
      if (file) {
        const notice = {label: 'Sent · ' + file.name};
        draft.sent = notice;
        setTimeout(() => {
          if (draft.sent !== notice) return;
          draft.sent = null;
          if (activeChat === chatId) renderComposer();
        }, 2500);
        draft.file = null;
        draft.uploadToken = null;
      } else {
        if (draft.text === text) draft.text = '';
        if (draft.reply === reply) draft.reply = null;
      }
    } else if (response.status === 413 && file) {
      draft.error = 'Attachment wasn’t sent. Choose a file of 12 MiB or less.';
    } else if (!response.ok) {
      draft.error = (file ? 'Attachment wasn’t sent. ' : 'Message wasn’t sent. ') +
        (data?.error || ('The server returned HTTP ' + response.status + '.'));
      draft.retryable = Boolean(file) && (response.status >= 500 || response.status === 429);
    } else {
      throw new Error('Missing send confirmation');
    }
  } catch {
    draft.error = file
      ? 'Connection lost before the upload was confirmed. Retry upload when you’re back online.'
      : 'The server did not confirm this send. Check the chat before trying again.';
    draft.retryable = Boolean(file);
  } finally {
    draft.sending = false;
    if (activeChat === chatId) renderComposer();
  }
  if (confirmed) {
    if (activeChat === chatId) await loadMessages(chatId);
    await autoRefreshChats();
  }
}


/* =========================================================
   CAMERA
   ========================================================= */

async function openCamera() {
  closeAttachmentMenu();

  if (
    !navigator.mediaDevices?.getUserMedia
  ) {
    cameraFile.click();
    return;
  }

  try {
    cameraStream =
      await navigator.mediaDevices.getUserMedia(
        {
          video: {
            facingMode:
              'environment',
          },
          audio: false,
        }
      );

    cameraPreview.srcObject =
      cameraStream;

    cameraDialog.showModal();
  } catch (error) {
    alert(
      'Camera permission was not granted.'
    );
  }
}


function closeCamera() {
  cameraStream
    ?.getTracks()
    .forEach(
      (track) =>
        track.stop()
    );

  cameraStream =
    null;

  cameraPreview.srcObject =
    null;

  cameraDialog.close();
}


/* =========================================================
   FILE INPUTS
   ========================================================= */

for (const input of [messageFile, cameraFile]) {
  input.addEventListener('change', () => {
    const file = input.files[0];
    input.value = '';
    if (file && setSelectedFile(file)) void sendCurrentMessage();
  });
}


/* =========================================================
   MESSAGE FORM
   ========================================================= */

messageForm.addEventListener(
  'submit',
  async (event) => {
    event.preventDefault();

    await sendCurrentMessage();
  }
);


/* =========================================================
   ATTACHMENT MENU EVENTS
   ========================================================= */

attachButton.addEventListener(
  'click',
  openAttachmentMenu
);

attachmentBackdrop.addEventListener(
  'click',
  closeAttachmentMenu
);


document.querySelectorAll('[data-attachment]').forEach(button => {
  button.addEventListener('click', () => {
    closeAttachmentMenu();
    const action = button.dataset.attachment;
    if (action === 'contact') {
      contactDialog.showModal();
      return;
    }
    messageFile.accept = messageFile.dataset[action] || {document: '.apk,.zip,.txt', gallery: 'image/*,video/*', audio: 'audio/*'}[action];
    messageFile.click();
  });
});




/* =========================================================
   LOGIN
   ========================================================= */

document.querySelectorAll('[data-demo-user]').forEach(button => {
  button.addEventListener('click', () => {
    const username = button.dataset.demoUser;
    document.getElementById('loginUsername').value = username;
    document.getElementById('loginPassword').value = username + '-local-demo';
    loginForm.querySelector('[type=submit]').focus();
    authStatus.textContent = 'Demo credentials entered. Select Sign in.';
  });
});

loginForm.addEventListener('submit', async (event) => {
  event.preventDefault();
  const button = loginForm.querySelector('[type=submit]');
  button.disabled = true;
  authStatus.textContent = 'Signing in…';
  try {
    const {response, data} = await submitAuthForm('/api/auth/login', {
      username: document.getElementById('loginUsername').value,
      password: document.getElementById('loginPassword').value,
    });
    if (!response.ok) {
      authStatus.textContent = data.error || 'Sign-in failed. Try again.';
      return;
    }
    csrfToken = data.csrf_token;
    loginForm.reset();
    await showConversation(data.user);
  } catch (error) {
    authStatus.textContent = error.message.includes('Reload this page') ? error.message : 'The sign-in service is unavailable. Check the connection and try again.';
  } finally {
    button.disabled = false;
  }
});

const pairingToken = document.body.dataset.pairingToken;
const pairingDialog = document.getElementById('pairingDialog');
const pairingApprovalDialog = document.getElementById('pairingApprovalDialog');
const pairingForm = document.getElementById('pairingForm');
const pairingStatus = document.getElementById('pairingStatus');
const pairingApprovalForm = document.getElementById('pairingApprovalForm');
const pairingApprovalStatus = document.getElementById('pairingApprovalStatus');
const pairingImage = document.getElementById('pairingImage');
const pairingApprovalLink = document.getElementById('pairingApprovalLink');
let pairingAttempt = 0;

document.getElementById('pairingLink')?.addEventListener('click', event => {
  event.preventDefault();
  pairingDialog.showModal();
});
document.querySelectorAll('[data-close-dialog]').forEach(button => {
  button.addEventListener('click', () => button.closest('dialog').close());
});
pairingDialog?.addEventListener('close', () => {
  pairingAttempt++;
  pairingImage.hidden = true;
  pairingApprovalLink.hidden = true;
  pairingStatus.textContent = '';
});

pairingForm?.addEventListener('submit', async event => {
  event.preventDefault();
  const attempt = ++pairingAttempt;
  const button = pairingForm.querySelector('[type=submit]');
  button.disabled = true;
  pairingImage.hidden = true;
  pairingApprovalLink.hidden = true;
  pairingStatus.textContent = 'Creating QR code…';
  try {
    await refreshSessionToken();
    const response = await fetch('/api/device-links', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({username: document.getElementById('pairingUsername').value}),
    });
    const data = await response.json();
    if (attempt !== pairingAttempt) return;
    if (!response.ok) throw new Error(data.error || 'Could not create a QR code.');
    pairingImage.src = 'data:image/svg+xml;base64,' + data.qr;
    pairingImage.hidden = false;
    pairingApprovalLink.href = data.url;
    pairingApprovalLink.hidden = false;
    pairingStatus.textContent = 'Waiting for approval. This code expires in ' + data.expires_in + ' seconds.';
    await claimPairing(data.token, attempt);
  } catch (error) {
    if (attempt === pairingAttempt) pairingStatus.textContent = error.message || 'Could not link this device.';
  } finally {
    button.disabled = false;
  }
});

async function claimPairing(token, attempt) {
  while (attempt === pairingAttempt && pairingDialog.open) {
    await new Promise(resolve => setTimeout(resolve, 1000));
    if (attempt !== pairingAttempt || !pairingDialog.open) return;
    const response = await fetch('/api/device-links/' + encodeURIComponent(token) + '/claim', {method: 'POST'});
    if (response.status === 202) continue;
    const data = await response.json();
    if (attempt !== pairingAttempt || !pairingDialog.open) return;
    if (!response.ok) {
      pairingImage.hidden = true;
      pairingApprovalLink.hidden = true;
      throw new Error(data.error || 'Could not link this device.');
    }
    csrfToken = data.csrf_token;
    pairingDialog.close();
    await showConversation(data.user);
    return;
  }
}

pairingApprovalForm?.addEventListener('submit', async event => {
  event.preventDefault();
  const button = pairingApprovalForm.querySelector('[type=submit]');
  button.disabled = true;
  try {
    const response = await fetch('/api/device-links/' + encodeURIComponent(pairingToken) + '/approve', {method: 'POST'});
    const data = await response.json();
    pairingApprovalStatus.textContent = response.ok ? data.message : data.error || 'Could not approve this device.';
    button.disabled = response.ok;
  } catch {
    pairingApprovalStatus.textContent = 'The approval service is unavailable. Please retry.';
    button.disabled = false;
  }
});

const createAccountDialog = document.getElementById('createAccountDialog');
const createAccountForm = document.getElementById('createAccountForm');
const registerStatus = document.getElementById('registerStatus');
document.getElementById('createAccountLink').addEventListener('click', event => {
  event.preventDefault();
  registerStatus.textContent = '';
  createAccountDialog.showModal();
});
document.getElementById('createAccountClose').addEventListener('click', () => createAccountDialog.close());
createAccountForm.addEventListener('submit', async event => {
  event.preventDefault();
  const submit = createAccountForm.querySelector('[type="submit"]');
  submit.disabled = true;
  registerStatus.textContent = '';
  try {
    const {response, data} = await submitAuthForm('/api/auth/register', {
      name: document.getElementById('registerName').value,
      username: document.getElementById('registerUsername').value,
      password: document.getElementById('registerPassword').value,
    });
    if (!response.ok) {
      registerStatus.textContent = data.error || 'Account creation failed.';
      return;
    }
    createAccountForm.reset();
    createAccountDialog.close();
    loginForm.reset();
    document.getElementById('loginUsername').value = data.username;
    authStatus.textContent = data.message;
    document.getElementById('loginPassword').focus();
  } catch (error) {
    registerStatus.textContent = error.message.includes('Reload this page') ? error.message : 'Account creation is unavailable. Check the connection and try again.';
  } finally {
    submit.disabled = false;
  }
});

const auditDialog = document.getElementById('auditDialog');
const auditEvents = document.getElementById('auditEvents');
async function openAudit(url) {
  auditEvents.textContent = 'Loading decision log…';
  auditDialog.showModal();
  try {
    const response = await fetch(url);
    if (!response.ok) throw new Error('Audit unavailable');
    const entries = await response.json();
    auditEvents.textContent = entries.length ? entries.map((entry) => [
      new Date(entry.timestamp * 1000).toLocaleString(),
      entry.event + ' ' + entry.outcome,
      'Attachment ' + entry.attachment_id,
      'Verdict ' + entry.evidence.decision + ' · ' + entry.evidence.reason_codes.join(', '),
      entry.evidence.explanation,
      entry.evidence.limitation,
      'Detected ' + entry.evidence.detected_type + ' · Scan type ' + entry.scan_type,
      entry.digest && 'Content SHA-256 ' + entry.digest,
      'Policy ' + entry.policy,
      'Model ' + entry.model,
    ].filter(Boolean).join('\n')).join('\n\n') : 'No scan or download decisions recorded yet.';
  } catch {
    auditEvents.textContent = 'The decision log is unavailable.';
  }
}

/* =========================================================
   NEW CHAT
   ========================================================= */

newChatButton.addEventListener(
  'click',
  () =>
    contactDialog.showModal()
);


contactClose.addEventListener(
  'click',
  () =>
    contactDialog.close()
);


/* =========================================================
   DEVICES
   ========================================================= */

devicesButton.addEventListener(
  'click',
  async () => {
    const response =
      await fetch(
        '/api/devices'
      );

    const data =
      await response.json();

    devicesList.innerHTML =
      '';

    (data || []).forEach(
      (device) => {
        const row =
          document.createElement(
            'div'
          );

        row.className =
          'device-row';

        row.innerHTML =
          `<strong>
            ${escapeHtml(
              device.name
            )}
            ${
              device.current
                ? ' (this device)'
                : ''
            }
          </strong>

          <small>
            Signed in
            ${escapeHtml(
              device.last_seen
            )}
          </small>

          ${
            device.current
              ? ''
              : `
                <button
                  data-device-id="${device.id}"
                >
                  Sign out
                </button>
              `
          }`;

        devicesList.appendChild(
          row
        );
      }
    );


    devicesDialog.showModal();


    devicesList
      .querySelectorAll(
        '[data-device-id]'
      )
      .forEach(
        (button) => {
          button.addEventListener(
            'click',
            async () => {
              const response = await fetch(
                `/api/devices/${button.dataset.deviceId}`,
                {
                  method:
                    'DELETE',
                }
              );

              if (response.ok) button.parentElement.remove();
              else alert('The browser session could not be revoked.');
            }
          );
        }
      );
  }
);


devicesClose.addEventListener(
  'click',
  () =>
    devicesDialog.close()
);


/* =========================================================
   SIGN OUT
   ========================================================= */

async function signOut() {
  stopAutoRefresh();

  await fetch(
    '/api/auth/logout',
    {
      method: 'POST',
    }
  );

  window.location.reload();
}


accountButton.addEventListener(
  'click',
  () =>
    accountMenu.classList.toggle(
      'open'
    )
);


accountSignOut.addEventListener(
  'click',
  signOut
);


/* =========================================================
   CAMERA CAPTURE
   ========================================================= */

cameraClose.addEventListener(
  'click',
  closeCamera
);


captureButton.addEventListener(
  'click',
  () => {
    if (!cameraStream) {
      return;
    }

    cameraCanvas.width =
      cameraPreview.videoWidth;

    cameraCanvas.height =
      cameraPreview.videoHeight;

    cameraCanvas
      .getContext('2d')
      .drawImage(
        cameraPreview,
        0,
        0
      );

    const chatId = activeChat;
    cameraCanvas.toBlob(
      (blob) => {
        if (!blob) return;
        setSelectedFile(
          new File(
            [blob],
            `photo-${Date.now()}.jpg`,
            {
              type:
                'image/jpeg',
            }
          ),
          chatId
        );
        closeCamera();
      },
      'image/jpeg',
      0.92
    );
  }
);


/* =========================================================
   POLLS
   ========================================================= */

pollClose.addEventListener(
  'click',
  () =>
    pollDialog.close()
);


addPollOption.addEventListener(
  'click',
  () => {
    const option =
      document.createElement(
        'input'
      );

    option.className =
      'poll-option';

    option.required =
      true;

    option.placeholder =
      `Option ${
        document.querySelectorAll(
          '.poll-option'
        ).length + 1
      }`;

    addPollOption.before(
      option
    );
  }
);


pollForm.addEventListener(
  'submit',
  (event) => {
    event.preventDefault();

    const options =
      [
        ...document.querySelectorAll(
          '.poll-option'
        ),
      ]
        .map(
          (input) =>
            input.value.trim()
        )
        .filter(Boolean);

    messageInput.value =
      `Poll: ${
        document.getElementById(
          'pollQuestion'
        ).value.trim()
      } | ${
        options.join(' / ')
      }`;

    draftFor(activeChat).text = messageInput.value;
    renderComposer();
    pollForm.reset();

    pollDialog.close();

    messageInput.focus();
  }
);


/* =========================================================
   EVENTS
   ========================================================= */

eventClose.addEventListener(
  'click',
  () =>
    eventDialog.close()
);


eventForm.addEventListener(
  'submit',
  (event) => {
    event.preventDefault();

    messageInput.value =
      `Event: ${
        document.getElementById(
          'eventTitle'
        ).value.trim()
      } | ${
        document.getElementById(
          'eventDate'
        ).value
      } ${
        document.getElementById(
          'eventTime'
        ).value
      }`;

    draftFor(activeChat).text = messageInput.value;
    renderComposer();
    eventForm.reset();

    eventDialog.close();

    messageInput.focus();
  }
);


/* =========================================================
   CONTACTS
   ========================================================= */

contactForm.addEventListener('submit', async event => {
  event.preventDefault();
  const feedback = document.getElementById('contactStatus');
  const submit = contactForm.querySelector('[type="submit"]');
  feedback.textContent = '';
  submit.disabled = true;
  try {
    const response = await fetch('/api/conversations', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({username: document.getElementById('contactUsername').value}),
    });
    const data = await response.json();
    if (!response.ok) {
      feedback.textContent = data.error || 'The conversation could not be opened.';
      return;
    }
    contactForm.reset();
    contactDialog.close();
    await loadChats();
    await openChat(data.id);
  } catch {
    feedback.textContent = 'The conversation service is unavailable. Try again.';
  } finally {
    submit.disabled = false;
  }
});


/* =========================================================
   CHAT SEARCH
   ========================================================= */

chatSearch.addEventListener(
  'input',
  renderChats
);


/* =========================================================
   START APPLICATION
   ========================================================= */

startAuth().catch(
  () =>
    alert(
      'Messaging service is unavailable. Restart the BankSentry server.'
    )
);