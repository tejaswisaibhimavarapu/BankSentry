const actionPopover = document.getElementById('messagePopover');
const actionDialog = document.getElementById('messageActionDialog');
const actionTitle = document.getElementById('messageActionTitle');
const actionBody = document.getElementById('messageActionBody');
const actionStatus = document.getElementById('messageActionStatus');
const selectionBar = document.getElementById('messageSelectionBar');
const selectionCount = document.getElementById('selectionCount');
const deleteSelection = document.getElementById('deleteSelection');
const replyDraft = document.getElementById('replyDraft');
const replyDraftText = document.getElementById('replyDraftText');
const messageIcons = {react: '☺', forward: '↪', more: '⋯'};
const messageLabels = {
  pending: 'Checking', allowed: 'Allowed by policy', blocked: 'Blocked by policy',
  unverified: 'Couldn’t verify', unavailable: 'Attachment unavailable',
};
const selectedMessages = new Set();
let chatMessages = new Map();
let selectingMessages = false;
let openMessagePopover = null;
let dialogReturnFocus = null;

function scanDetails(message) {
  const attachment = message.attachment;
  if (!attachment || message.sender === 'me') return [];
  if (message.type === 'link') {
    const checked = (attachment.parts || []).filter(part => part.scan).map(part => ({...part.scan, address: part.text}));
    return checked.length || !attachment.scan ? checked : [{...attachment.scan, address: attachment.url || ''}];
  }
  return message.type === 'attachment' && ['apk', 'zip'].includes(attachment.format) && attachment.scan ? [attachment.scan] : [];
}

function scanState(scan) {
  return scan.availability === 'unavailable' ? 'unavailable' : scan.decision;
}

function canForward(message) {
  return message.type === 'text' || message.type === 'link' ||
    (message.type === 'attachment' && message.sender === 'them' && Boolean(message.attachment?.download_url));
}

function createMessageRow(message) {
  const row = document.createElement('div');
  row.dataset.messageId = message.id;
  row.className = 'message-row ' + (message.sender === 'me' ? 'row-outgoing' : 'row-incoming');
  row.innerHTML = `
    <article class="message-bubble ${message.sender === 'me' ? 'outgoing-message' : 'incoming-message'}"></article>
    <div class="message-actions" role="group" aria-label="Message actions">
      <button type="button" class="side-action" data-action="react" aria-haspopup="dialog" aria-expanded="false" aria-label="React" title="React">${messageIcons.react}</button>
      <button type="button" class="side-action" data-action="forward" aria-haspopup="dialog" aria-label="Forward" title="Forward">${messageIcons.forward}</button>
      <button type="button" class="side-action security-action" data-action="security" aria-haspopup="dialog" aria-expanded="false" hidden></button>
      <button type="button" class="side-action" data-action="more" aria-haspopup="menu" aria-expanded="false" aria-label="More message actions" title="More message actions">${messageIcons.more}</button>
    </div>
    <label class="message-select" hidden><input type="checkbox" aria-label="Select message"></label>`;
  return row;
}

function updateMessageRow(row, message) {
  const [scan] = scanDetails(message).sort((a, b) =>
    ['unavailable', 'blocked', 'unverified', 'pending', 'allowed'].indexOf(scanState(a)) -
    ['unavailable', 'blocked', 'unverified', 'pending', 'allowed'].indexOf(scanState(b)));
  const actions = row.querySelector('.message-actions');
  actions.hidden = selectingMessages;
  row.querySelector('.message-select').hidden = !selectingMessages;
  row.querySelector('.message-select input').checked = selectedMessages.has(message.id);
  row.querySelector('[data-action=forward]').disabled = !canForward(message);
  const security = row.querySelector('[data-action=security]');
  security.hidden = !scan;
  if (scan) {
    const state = scanState(scan);
    security.className = 'side-action security-action scan-' + state;
    security.setAttribute('aria-label', messageLabels[state]);
    security.setAttribute('aria-description', scan.explanation || '');
    if (security.dataset.reason !== scan.explanation || security.dataset.state !== state) {
      security.dataset.reason = scan.explanation || '';
      security.dataset.state = state;
      security.innerHTML = `<span class="inspection-mark" aria-hidden="true">!</span><span class="status-hint" aria-hidden="true">${escapeHtml(scan.explanation || '')}</span>`;
    }
  }
}

function rememberChatMessages(messages) {
  chatMessages = new Map(messages.map(message => [message.id, message]));
  for (const id of selectedMessages) {
    if (!chatMessages.has(id)) selectedMessages.delete(id);
  }
  if (openMessagePopover) {
    const message = chatMessages.get(openMessagePopover.id);
    if (!message) closeMessagePopover(false);
    else if (openMessagePopover.kind !== 'react') {
      const markup = openMessagePopover.kind === 'security' ? securityPopover(message) : messageMenu(message);
      if (markup !== openMessagePopover.markup) {
        const focused = actionPopover.contains(document.activeElement) ? document.activeElement : null;
        const focusAction = focused?.dataset.action;
        actionPopover.innerHTML = markup;
        openMessagePopover.markup = markup;
        positionMessagePopover();
        if (focused && focused !== actionPopover) {
          (actionPopover.querySelector(`[data-action="${focusAction}"]`) || actionPopover).focus({preventScroll: true});
        }
      }
    }
  }
  if (selectingMessages) renderSelection();
}

function positionMessagePopover() {
  if (!openMessagePopover || !openMessagePopover.anchor.isConnected) return;
  const rect = openMessagePopover.anchor.getBoundingClientRect();
  const streamRect = messageStream.getBoundingClientRect();
  if (rect.bottom < streamRect.top || rect.top > streamRect.bottom) {
    closeMessagePopover(false);
    return;
  }
  const gutter = 8;
  const width = actionPopover.offsetWidth;
  const height = actionPopover.offsetHeight;
  const left = Math.max(gutter, Math.min(rect.left, window.innerWidth - width - gutter));
  const idealTop = rect.bottom + 6 + height <= window.innerHeight - gutter ? rect.bottom + 6 : rect.top - height - 6;
  actionPopover.style.left = left + 'px';
  actionPopover.style.top = Math.max(gutter, Math.min(idealTop, window.innerHeight - height - gutter)) + 'px';
}

function closeMessagePopover(restoreFocus = true) {
  if (!openMessagePopover) return;
  const {anchor} = openMessagePopover;
  openMessagePopover = null;
  anchor.setAttribute('aria-expanded', 'false');
  actionPopover.hidden = true;
  actionPopover.replaceChildren();
  if (restoreFocus && anchor.isConnected) anchor.focus({preventScroll: true});
}

function displayMessagePopover(kind, message, anchor) {
  if (openMessagePopover?.anchor === anchor) {
    closeMessagePopover();
    return;
  }
  closeMessagePopover(false);
  openMessagePopover = {kind, id: message.id, anchor, markup: ''};
  actionPopover.setAttribute('role', kind === 'more' ? 'menu' : 'dialog');
  actionPopover.setAttribute('aria-label', {more: 'Message menu', security: 'Security details', react: 'Choose a reaction'}[kind]);
  actionPopover.tabIndex = -1;
  if (kind === 'security') {
    openMessagePopover.markup = securityPopover(message);
    actionPopover.innerHTML = openMessagePopover.markup;
  } else if (kind === 'more') {
    openMessagePopover.markup = messageMenu(message);
    actionPopover.innerHTML = openMessagePopover.markup;
  } else {
    actionPopover.innerHTML = `<div class="reaction-choices">
      ${[['👍', 'Thumbs up'], ['❤️', 'Heart'], ['😊', 'Smile'], ['🎉', 'Party']].map(([emoji, label]) =>
        `<button type="button" data-action="set-reaction" data-reaction="${emoji}" aria-label="${label}" aria-pressed="${emoji === message.own_reaction}">${emoji}</button>`).join('')}
      ${message.own_reaction ? '<button type="button" data-action="set-reaction">Remove reaction</button>' : ''}</div>`;
  }
  actionPopover.hidden = false;
  anchor.setAttribute('aria-expanded', 'true');
  positionMessagePopover();
  (kind === 'more' || kind === 'react' ? actionPopover.querySelector('button') : actionPopover)?.focus({preventScroll: true});
}

function messageMenu(message) {
  const item = (key, label) => `<button type="button" role="menuitem" data-action="${key}">${label}</button>`;
  const fileURL = message.type === 'attachment' && message.sender === 'them' && message.attachment?.download_url;
  return item('info', 'Message info') + item('reply', 'Reply') +
    (message.type !== 'attachment' ? item('copy', 'Copy') : '') +
    (canForward(message) ? item('forward', 'Forward') : '') +
    item('save', message.saved ? 'Remove from Saved' : 'Save for later') +
    item('select', 'Select') +
    (fileURL ? `<a role="menuitem" href="${escapeHtml(fileURL)}" download>Download</a>` : '') +
    item('delete', 'Delete for me');
}

function modelScoreText(scan) {
  return Number.isFinite(scan.model_score) && Number.isFinite(scan.model_threshold)
    ? `Score ${(scan.model_score * 100).toFixed(2)}% · threshold ${(scan.model_threshold * 100).toFixed(2)}%` : '';
}

function securityPopover(message) {
  const details = scanDetails(message).map(scan => {
    const modelScore = modelScoreText(scan);
    const score = Number.isFinite(scan.risk_score)
      ? `Heuristic score ${scan.risk_score}/100 · threshold 50/100`
      : modelScore && !scan.explanation?.includes((scan.model_score * 100).toFixed(2) + '%') ? modelScore : '';
    const embedded = (scan.embedded_results || []).map((result, index) => {
      const score = modelScoreText(result);
      return score ? `<p>Embedded APK ${index + 1} · ${score}</p>` : '';
    }).join('');
    return `<section class="security-detail">
      ${scan.address ? `<small>${escapeHtml(scan.address)}</small>` : ''}
      <strong>${messageLabels[scanState(scan)]}</strong>
      <p>${escapeHtml(scan.explanation || '')}</p>
      ${score ? `<p>${score}</p>` : ''}
      ${embedded}
      ${(scan.indicators || []).map(reason => `<p>${escapeHtml(reason)}</p>`).join('')}
      ${scan.limitation ? `<small>${escapeHtml(scan.limitation)}</small>` : ''}
    </section>`;
  }).join('');
  const audit = message.attachment?.audit_url;
  return details + (audit ? '<button type="button" data-action="audit">View decision log</button>' : '');
}

function announceMessageAction(text) {
  actionStatus.hidden = !text;
  actionStatus.textContent = text;
}

async function writeMessageAction(path, payload) {
  const response = await fetch(path, {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify(payload),
  });
  const result = await response.json();
  if (!response.ok) throw new Error(result.error || 'Could not complete this action.');
  return result;
}

function messageActionPath(id) {
  return '/api/message-actions/' + encodeURIComponent(id);
}

function renderSelection() {
  selectionBar.hidden = !selectingMessages;
  selectionCount.textContent = selectedMessages.size + ' selected';
  deleteSelection.disabled = selectedMessages.size === 0;
}

function changeSelection(active, messageId = null) {
  selectingMessages = active;
  selectedMessages.clear();
  if (messageId) selectedMessages.add(messageId);
  renderSelection();
  for (const row of messageStream.querySelectorAll('.message-row')) {
    updateMessageRow(row, chatMessages.get(row.dataset.messageId));
  }
}

function resetMessageActions() {
  closeMessagePopover(false);
  changeSelection(false);
  chatMessages = new Map();
  announceMessageAction('');
}

function jumpToMessage(id) {
  const row = Array.from(messageStream.querySelectorAll('.message-row')).find(item => item.dataset.messageId === id);
  if (!row) {
    announceMessageAction('This message is no longer available in the conversation.');
    return;
  }
  row.tabIndex = -1;
  row.scrollIntoView({block: 'center'});
  row.focus({preventScroll: true});
  row.classList.add('message-highlight');
  setTimeout(() => row.classList.remove('message-highlight'), 1800);
}

function renderReplyDraft(reply) {
  replyDraft.hidden = !reply;
  replyDraftText.textContent = reply ? 'Replying to ' + reply.body : '';
}

function showActionDialog(title, html) {
  dialogReturnFocus = document.activeElement;
  actionTitle.textContent = title;
  actionBody.innerHTML = html;
  actionDialog.showModal();
}

function closeActionDialog() {
  actionDialog.close();
}

function previewMessage(message) {
  const attachment = message.attachment;
  if (!attachment?.download_url || !attachment.preview_type?.startsWith('image/')) return;
  const file = escapeHtml(attachment.download_url);
  showActionDialog('Image preview', `
    <img class="viewer-image" alt="${escapeHtml(message.body)}" src="${file}?preview=1">
    <p>${escapeHtml(message.body)} · ${formatBytes(attachment.size)}</p>
    <a class="compact-download" href="${file}" download>Download</a>`);
}

function forwardMessage(message) {
  const destinations = chats.filter(chat => chat.phone);
  showActionDialog('Forward message', destinations.length ? `
    <form id="forwardForm">
      <label for="forwardChat">Conversation</label>
      <select id="forwardChat">${destinations.map(chat => `<option value="${escapeHtml(chat.id)}">${escapeHtml(chat.name)}</option>`).join('')}</select>
      <button class="primary-btn" type="submit">Send forward</button>
      <p role="status"></p>
    </form>` : '<p>Start a conversation before forwarding.</p>');
  const forwardForm = document.getElementById('forwardForm');
  forwardForm?.addEventListener('submit', async event => {
    event.preventDefault();
    const submit = forwardForm.querySelector('[type=submit]');
    submit.disabled = true;
    try {
      await writeMessageAction(messageActionPath(message.id), {action: 'forward', chat_id: document.getElementById('forwardChat').value});
      closeActionDialog();
      announceMessageAction('Message forwarded.');
      await Promise.all([loadMessages(activeChat), autoRefreshChats()]);
    } catch (error) {
      forwardForm.querySelector('[role=status]').textContent = error.message;
      submit.disabled = false;
    }
  });
}

function confirmMessageDeletion(ids) {
  showActionDialog('Delete for me', `
    <p>Remove ${ids.length === 1 ? 'this message' : ids.length + ' messages'} from your chat?</p>
    <button class="primary-btn" type="button" id="confirmMessageDelete">Delete for me</button>
    <p role="status"></p>`);
  const button = document.getElementById('confirmMessageDelete');
  button.addEventListener('click', async () => {
    button.disabled = true;
    try {
      await writeMessageAction('/api/message-actions/delete', {ids});
      closeActionDialog();
      changeSelection(false);
      const draft = draftFor(activeChat);
      if (draft.reply && ids.includes(draft.reply.id)) {
        draft.reply = null;
        renderComposer();
      }
      await Promise.all([loadMessages(activeChat), autoRefreshChats()]);
      announceMessageAction('Removed from your chat.');
    } catch (error) {
      actionBody.querySelector('[role=status]').textContent = error.message;
      button.disabled = false;
    }
  });
}

function showSavedMessages() {
  showActionDialog('Saved messages', `
    <form id="savedSearch"><label for="savedQuery">Search saved messages</label>
    <input type="search" id="savedQuery" maxlength="120"><button type="submit">Search</button></form>
    <p id="savedStatus" role="status"></p><div id="savedResults"></div>`);
  const form = document.getElementById('savedSearch');
  const results = document.getElementById('savedResults');
  const status = document.getElementById('savedStatus');
  let requestNumber = 0;
  async function search() {
    const id = ++requestNumber;
    status.textContent = 'Searching…';
    try {
      const response = await fetch('/api/saved?q=' + encodeURIComponent(form.querySelector('input').value));
      if (!response.ok) throw new Error('Saved messages are unavailable.');
      const messages = await response.json();
      if (id !== requestNumber || !form.isConnected) return;
      status.textContent = messages.length ? '' : 'No saved messages found.';
      results.replaceChildren();
      for (const message of messages) {
        const button = document.createElement('button');
        button.type = 'button';
        button.innerHTML = `<strong>${escapeHtml(message.excerpt)}</strong><small>${escapeHtml(message.chat)} · ${escapeHtml(message.created_at)}</small>`;
        button.addEventListener('click', async () => {
          closeActionDialog();
          await loadChats();
          await openChat(message.chat_id);
          jumpToMessage(message.id);
        });
        results.append(button);
      }
    } catch (error) {
      if (id === requestNumber && form.isConnected) status.textContent = error.message;
    }
  }
  form.addEventListener('submit', event => {
    event.preventDefault();
    void search();
  });
  void search();
}

async function runMessageAction(action, message, button) {
  if (['more', 'security', 'react'].includes(action)) {
    displayMessagePopover(action, message, button);
    return;
  }
  closeMessagePopover(true);
  try {
    if (action === 'forward') forwardMessage(message);
    if (action === 'view') previewMessage(message);
    if (action === 'audit') await openAudit(message.attachment.audit_url);
    if (action === 'jump') jumpToMessage(message.reply_id);
    if (action === 'info') showActionDialog('Message info', `
      <p>${message.sender === 'me' ? 'Sent at ' : 'Received message · sent at '}${escapeHtml(message.created_at)}</p>
      ${message.type === 'attachment' ? `<p>${escapeHtml(message.body)}${message.attachment?.size == null ? '' : ' · ' + formatBytes(message.attachment.size)}</p>` : ''}`);
    if (action === 'reply') {
      draftFor(activeChat).reply = {id: message.id, body: message.body.slice(0, 240)};
      renderComposer();
      messageInput.focus();
    }
    if (action === 'copy') {
      try {
        await navigator.clipboard.writeText(message.body);
        announceMessageAction('Message copied.');
      } catch {
        showActionDialog('Copy message', `<textarea readonly aria-label="Message text">${escapeHtml(message.body)}</textarea>`);
        actionBody.querySelector('textarea').select();
      }
    }
    if (action === 'select') {
      changeSelection(true, message.id);
      document.querySelector('.message-select input:checked')?.focus({preventScroll: true});
    }
    if (action === 'delete') confirmMessageDeletion([message.id]);
    if (action === 'save' || action === 'set-reaction') {
      const payload = action === 'save' ? {action, saved: !message.saved} :
        {action: 'react', reaction: button.dataset.reaction || null};
      await writeMessageAction(messageActionPath(message.id), payload);
      await loadMessages(activeChat);
      if (action === 'save') announceMessageAction(payload.saved ? 'Saved privately.' : 'Removed from Saved.');
    }
  } catch (error) {
    announceMessageAction(error.message || 'Could not complete this action.');
  }
}

messageStream.addEventListener('click', event => {
  const button = event.target.closest('button[data-action]');
  if (!button) return;
  const message = chatMessages.get(button.closest('.message-row')?.dataset.messageId);
  if (message) void runMessageAction(button.dataset.action, message, button);
});
messageStream.addEventListener('change', event => {
  if (!event.target.matches('.message-select input')) return;
  const id = event.target.closest('.message-row').dataset.messageId;
  if (event.target.checked) selectedMessages.add(id);
  else selectedMessages.delete(id);
  renderSelection();
});
actionPopover.addEventListener('click', event => {
  const button = event.target.closest('button[data-action]');
  const message = chatMessages.get(openMessagePopover?.id);
  if (button && message) void runMessageAction(button.dataset.action, message, button);
  else if (event.target.closest('a[download]')) setTimeout(closeMessagePopover, 0);
});
document.addEventListener('pointerdown', event => {
  if (openMessagePopover && !actionPopover.contains(event.target) && !openMessagePopover.anchor.contains(event.target)) {
    closeMessagePopover(false);
  }
});
document.addEventListener('keydown', event => {
  if (event.key === 'Escape' && openMessagePopover) {
    event.preventDefault();
    closeMessagePopover();
  }
});
actionPopover.addEventListener('keydown', event => {
  if (!['ArrowDown', 'ArrowUp', 'Home', 'End'].includes(event.key) || openMessagePopover?.kind !== 'more') return;
  const items = [...actionPopover.querySelectorAll('[role=menuitem]')];
  const index = items.indexOf(document.activeElement);
  const target = {Home: 0, End: items.length - 1, ArrowDown: (index + 1) % items.length,
    ArrowUp: (index - 1 + items.length) % items.length}[event.key];
  event.preventDefault();
  items[target]?.focus();
});
messageStream.addEventListener('scroll', positionMessagePopover, {passive: true});
window.addEventListener('resize', positionMessagePopover);
document.getElementById('cancelSelection').addEventListener('click', () => {
  changeSelection(false);
  messageInput.focus();
});
deleteSelection.addEventListener('click', () => confirmMessageDeletion([...selectedMessages]));
document.getElementById('cancelReply').addEventListener('click', () => {
  draftFor(activeChat).reply = null;
  renderComposer();
  messageInput.focus();
});
document.getElementById('messageActionClose').addEventListener('click', closeActionDialog);
actionDialog.addEventListener('close', () => {
  if (dialogReturnFocus?.isConnected) dialogReturnFocus.focus({preventScroll: true});
});
document.getElementById('savedButton').addEventListener('click', showSavedMessages);
