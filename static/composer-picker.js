const pickerButton = document.getElementById('emojiButton');
const composerPicker = document.getElementById('emojiPicker');
const pickerSearch = document.getElementById('pickerSearch');
const pickerResults = document.getElementById('pickerResults');
const pickerContent = document.getElementById('pickerContent');
const emojiCategories = document.getElementById('emojiCategories');
const emojiTab = document.getElementById('emojiTab');
const gifTab = document.getElementById('gifTab');
const gifConfirmation = document.getElementById('gifConfirmation');
const confirmGif = document.getElementById('confirmGif');
const pickerStatus = document.getElementById('pickerStatus');

const emojiLibrary = {
  'Faces': [
    ['😊', 'Smile', 'happy pleased'], ['😀', 'Grin', 'happy smiling'], ['😂', 'Laugh', 'joy tears funny'],
    ['🤣', 'Rolling with laughter', 'laughing funny'], ['😉', 'Wink', 'friendly'], ['😍', 'Heart eyes', 'love'],
    ['😎', 'Sunglasses', 'cool sunny'], ['🤔', 'Thinking', 'hmm question'], ['😮', 'Surprised', 'wow'],
    ['😴', 'Sleepy', 'tired night'], ['🥹', 'Holding back tears', 'thankful'], ['😅', 'Nervous smile', 'relief'],
  ],
  'Gestures': [
    ['👋', 'Wave', 'hello hi bye'], ['👍', 'Thumbs up', 'yes like good'], ['👎', 'Thumbs down', 'no dislike'],
    ['👏', 'Clap', 'applause bravo'], ['🙌', 'Raised hands', 'celebrate'], ['🙏', 'Folded hands', 'thanks please'],
    ['🤝', 'Handshake', 'agreement'], ['✌️', 'Peace', 'victory two'],
  ],
  'Hearts': [
    ['❤️', 'Red heart', 'love'], ['💚', 'Green heart', 'love'], ['💙', 'Blue heart', 'love'],
    ['💜', 'Purple heart', 'love'], ['💛', 'Yellow heart', 'love'], ['💔', 'Broken heart', 'sad'],
    ['💕', 'Two hearts', 'love affection'], ['🫶', 'Heart hands', 'care love'],
  ],
  'Celebration': [
    ['🎉', 'Party popper', 'celebrate confetti'], ['✨', 'Sparkles', 'star shine'], ['⭐', 'Star', 'favorite'],
    ['🎈', 'Balloon', 'party birthday'], ['🎂', 'Birthday cake', 'party'], ['🎁', 'Gift', 'present'],
    ['🏆', 'Trophy', 'winner award'], ['🚀', 'Rocket', 'launch space'],
  ],
  'Everyday': [
    ['☕', 'Coffee', 'tea drink morning'], ['🍕', 'Pizza', 'food'], ['🐱', 'Cat', 'pet animal'],
    ['🐶', 'Dog', 'pet animal'], ['🌞', 'Sun', 'weather morning'], ['🌈', 'Rainbow', 'weather'],
    ['📎', 'Paperclip', 'attachment'], ['✅', 'Check mark', 'done yes'],
  ],
};

const gifLibrary = [
  {name: 'Wave', file: 'wave.gif', keywords: 'hello hi greeting goodbye'},
  {name: 'Celebrate', file: 'celebrate.gif', keywords: 'party congrats confetti birthday'},
  {name: 'Heart', file: 'heart.gif', keywords: 'love care thanks'},
  {name: 'Laugh', file: 'laugh.gif', keywords: 'funny joy smile tears'},
];
const allEmoji = Object.values(emojiLibrary).flat();
const pickerQueries = {emoji: '', gif: ''};
let pickerMode = 'emoji';
let pickerCategory = 'Faces';
let pickerSelection = [0, 0];
let pendingGif = null;
let gifRequest = null;

function emojiRecents() {
  try {
    const stored = JSON.parse(localStorage.getItem('banksentry-recent-emoji:' + currentUser?.id) || '[]');
    return Array.isArray(stored) ? stored : [];
  } catch {
    return [];
  }
}

function rememberEmoji(symbol) {
  try {
    const latest = [symbol, ...emojiRecents().filter(item => item !== symbol)].slice(0, 16);
    localStorage.setItem('banksentry-recent-emoji:' + currentUser?.id, JSON.stringify(latest));
  } catch {
    // In-memory search remains usable if the browser disables storage.
  }
}

function closeComposerPicker(focus = pickerButton) {
  gifRequest?.abort();
  composerPicker.hidden = true;
  pickerButton.setAttribute('aria-expanded', 'false');
  pendingGif = null;
  gifConfirmation.hidden = true;
  pickerStatus.hidden = true;
  focus?.focus({preventScroll: true});
}

function showPickerMessage(text) {
  pickerStatus.hidden = !text;
  pickerStatus.textContent = text;
}

function switchPicker(tab, focusTab = false) {
  pickerMode = tab;
  pendingGif = null;
  gifConfirmation.hidden = true;
  showPickerMessage('');
  for (const button of [emojiTab, gifTab]) {
    const active = button === (tab === 'emoji' ? emojiTab : gifTab);
    button.setAttribute('aria-selected', String(active));
    button.tabIndex = active ? 0 : -1;
    if (active && focusTab) button.focus();
  }
  pickerContent.setAttribute('aria-labelledby', tab === 'emoji' ? emojiTab.id : gifTab.id);
  pickerSearch.placeholder = tab === 'emoji' ? 'Search emoji' : 'Search GIFs';
  pickerSearch.setAttribute('aria-label', pickerSearch.placeholder);
  pickerSearch.value = pickerQueries[tab];
  renderComposerPicker();
}

function renderComposerPicker() {
  const query = pickerSearch.value.trim().toLowerCase();
  emojiCategories.hidden = pickerMode !== 'emoji' || Boolean(query);
  emojiCategories.innerHTML = ['Recent', ...Object.keys(emojiLibrary)].map(category =>
    `<button type="button" data-picker-category="${category}" aria-pressed="${category === pickerCategory}">${category}</button>`
  ).join('');
  if (pickerMode === 'emoji') {
    const recent = emojiRecents().map(symbol => allEmoji.find(entry => entry[0] === symbol)).filter(Boolean);
    const source = query ? allEmoji : pickerCategory === 'Recent' ? recent : emojiLibrary[pickerCategory];
    const matches = source.filter(entry => entry.join(' ').toLowerCase().includes(query));
    pickerResults.className = 'picker-results emoji-results';
    pickerResults.innerHTML = matches.length ? matches.map(([symbol, name]) =>
      `<button type="button" aria-label="${name}" title="${name}" data-emoji="${symbol}">${symbol}</button>`
    ).join('') : `<p>${query ? 'No emoji found.' : 'Your recent emoji will appear here.'}</p>`;
  } else {
    const matches = gifLibrary.filter(item => (item.name + ' ' + item.keywords).toLowerCase().includes(query));
    pickerResults.className = 'picker-results gif-results';
    pickerResults.innerHTML = matches.length ? matches.map(item =>
      `<button type="button" data-gif="${item.file}">
        <img src="/static/gifs/${item.file}" alt="" width="144" height="112"><span>${item.name}</span>
      </button>`
    ).join('') : '<p>No GIFs found in the starter collection.</p>';
  }
}

pickerButton.addEventListener('click', () => {
  if (!composerPicker.hidden) {
    closeComposerPicker();
    return;
  }
  if (!activeChat) return;
  closeAttachmentMenu();
  pickerSelection = [messageInput.selectionStart, messageInput.selectionEnd];
  composerPicker.hidden = false;
  pickerButton.setAttribute('aria-expanded', 'true');
  switchPicker(pickerMode);
  pickerSearch.focus({preventScroll: true});
});
document.getElementById('closeComposerPicker').addEventListener('click', () => closeComposerPicker());
emojiTab.addEventListener('click', () => switchPicker('emoji'));
gifTab.addEventListener('click', () => switchPicker('gif'));
composerPicker.addEventListener('keydown', event => {
  if (!event.target.matches('[role=tab]') || !['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) return;
  event.preventDefault();
  const next = event.key === 'Home' ? 'emoji' : event.key === 'End' ? 'gif' : pickerMode === 'emoji' ? 'gif' : 'emoji';
  switchPicker(next, true);
});
document.addEventListener('keydown', event => {
  if (event.key === 'Escape' && !composerPicker.hidden) {
    event.preventDefault();
    closeComposerPicker();
  }
});
document.addEventListener('pointerdown', event => {
  if (!composerPicker.hidden && !composerPicker.contains(event.target) && !pickerButton.contains(event.target)) {
    closeComposerPicker(null);
  }
});
pickerSearch.addEventListener('input', () => {
  pickerQueries[pickerMode] = pickerSearch.value;
  pendingGif = null;
  gifConfirmation.hidden = true;
  renderComposerPicker();
});
emojiCategories.addEventListener('click', event => {
  const button = event.target.closest('[data-picker-category]');
  if (!button) return;
  pickerCategory = button.dataset.pickerCategory;
  renderComposerPicker();
  emojiCategories.querySelector('[aria-pressed=true]')?.focus();
});
pickerResults.addEventListener('click', event => {
  const button = event.target.closest('button');
  if (button?.dataset.emoji) {
    const symbol = button.dataset.emoji;
    const end = messageInput.value.length;
    messageInput.setRangeText(symbol, Math.min(pickerSelection[0], end), Math.min(pickerSelection[1], end), 'end');
    messageInput.dispatchEvent(new Event('input', {bubbles: true}));
    rememberEmoji(symbol);
    closeComposerPicker(messageInput);
  } else if (button?.dataset.gif) {
    pendingGif = gifLibrary.find(item => item.file === button.dataset.gif);
    document.getElementById('gifConfirmationText').textContent = 'Send ' + pendingGif.name + ' to this chat?';
    gifConfirmation.hidden = false;
    confirmGif.focus();
  }
});
document.getElementById('cancelGif').addEventListener('click', () => {
  const previous = pendingGif;
  pendingGif = null;
  gifConfirmation.hidden = true;
  pickerResults.querySelector(`[data-gif="${previous?.file}"]`)?.focus();
});
confirmGif.addEventListener('click', async () => {
  const gif = pendingGif;
  const chat = activeChat;
  if (!gif || !chat || gifRequest) return;
  if (draftFor(chat).sending) {
    showPickerMessage('Wait for the current upload to finish.');
    return;
  }
  const controller = new AbortController();
  gifRequest = controller;
  confirmGif.disabled = true;
  try {
    const response = await fetch('/static/gifs/' + gif.file, {signal: controller.signal});
    if (!response.ok) throw new Error('GIF unavailable');
    const data = await response.blob();
    if (controller.signal.aborted || chat !== activeChat || pendingGif !== gif) return;
    if (!setSelectedFile(new File([data], gif.file, {type: 'image/gif'}), chat)) {
      showPickerMessage('Wait for the current upload to finish.');
      return;
    }
    gifRequest = null;
    closeComposerPicker(messageInput);
    void sendCurrentMessage();
  } catch {
    if (!controller.signal.aborted) showPickerMessage('Could not load the GIF. Try again.');
  } finally {
    if (gifRequest === controller) gifRequest = null;
    confirmGif.disabled = false;
  }
});
