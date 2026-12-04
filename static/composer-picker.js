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

const emojiTone = document.getElementById('emojiTone');
const toneControl = document.getElementById('toneControl');
const gifMore = document.getElementById('gifMore');
const gifControls = document.getElementById('gifCatalogControls');
const gifSource = document.getElementById('gifSource');
const gifSourceToggle = document.getElementById('gifSourceToggle');
const gifPreview = document.getElementById('gifPreview');
let emojiData = null;
let emojiLoading = null;
let emojiBySymbol = new Map();
let gifSearchRequest = null;
let gifSearchTimer = null;
let displayedGifs = [];
let nextGifOffset = null;
let localGifsOnly = false;
let primaryGifSource = '';

const gifLibrary = [
  {name: 'Happy bounce', file: 'happy.gif', keywords: 'happy happiness joy smile excited cheerful'},
  {name: 'Thank you', file: 'thanks.gif', keywords: 'thanks thank you grateful appreciation'},
  {name: 'Sad tear', file: 'sad.gif', keywords: 'sad crying upset sympathy sorry'},
  {name: 'Wave', file: 'wave.gif', keywords: 'hello hi greeting goodbye'},
  {name: 'Celebrate', file: 'celebrate.gif', keywords: 'party congrats confetti birthday happy'},
  {name: 'Heart', file: 'heart.gif', keywords: 'love care thanks'},
  {name: 'Laugh', file: 'laugh.gif', keywords: 'funny joy smile tears happy laugh'},
];
const pickerQueries = {emoji: '', gif: ''};
let pickerMode = 'emoji';
let pickerCategory = '0';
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
  cancelGifSearch();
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
  cancelGifSearch();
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
  toneControl.hidden = tab !== 'emoji';
  gifControls.hidden = tab !== 'gif';
  if (tab === 'emoji') renderEmojiResults();
  else void searchGifs();
}

function loadEmojiData() {
  if (!emojiLoading) {
    emojiLoading = fetch('/static/emoji/en.json').then(response => {
      if (!response.ok) throw new Error('Emoji data unavailable');
      return response.json();
    }).then(data => {
      emojiData = data;
      const variants = data.items.flatMap(item => [item, ...(item.skins || [])]);
      emojiBySymbol = new Map(variants.map(item => [item.emoji, item]));
    }).finally(() => { emojiLoading = null; });
  }
  return emojiLoading;
}

function renderEmojiResults() {
  if (!emojiData) {
    pickerResults.className = 'picker-results emoji-results';
    pickerResults.textContent = 'Loading emoji…';
    gifMore.hidden = true;
    void loadEmojiData().then(() => {
      if (!composerPicker.hidden && pickerMode === 'emoji') renderEmojiResults();
    }).catch(() => {
      if (pickerMode === 'emoji') pickerResults.textContent = 'Emoji could not load. Reopen the picker to retry.';
    });
    return;
  }
  const query = pickerSearch.value.trim().toLowerCase().split(/\s+/).filter(Boolean);
  emojiCategories.hidden = Boolean(query.length);
  gifMore.hidden = true;
  emojiCategories.innerHTML = Object.entries({recent: 'Recent', ...emojiData.groups})
    .sort(([keyA], [keyB]) => Number(keyA !== 'recent') - Number(keyB !== 'recent'))
    .map(([key, name]) => `<button type="button" data-picker-category="${key}" aria-pressed="${key === pickerCategory}">${escapeHtml(name)}</button>`)
    .join('');
  const fromRecents = !query.length && pickerCategory === 'recent';
  const candidates = query.length ? emojiData.items : fromRecents
    ? emojiRecents().map(symbol => emojiBySymbol.get(symbol)).filter(Boolean)
    : emojiData.items.filter(item => String(item.group) === pickerCategory);
  const tone = Number(emojiTone.value);
  const matches = candidates.filter(item => {
    const keywords = [item.emoji, item.label, ...(item.tags || [])].join(' ').toLowerCase();
    return query.every(term => keywords.includes(term));
  });
  pickerResults.className = 'picker-results emoji-results';
  pickerResults.innerHTML = matches.length ? matches.map(item => {
    const shown = !fromRecents && tone && item.skins?.find(variant =>
      variant.tone === tone || (Array.isArray(variant.tone) && variant.tone.every(value => value === tone))) || item;
    return `<button type="button" aria-label="${escapeHtml(shown.label)}" title="${escapeHtml(shown.label)}" data-emoji="${escapeHtml(shown.emoji)}">${escapeHtml(shown.emoji)}</button>`;
  }).join('') : `<p>${query.length ? 'No emoji found.' : 'Your recent emoji will appear here.'}</p>`;
  pickerResults.scrollTop = 0;
}

function cancelGifSearch() {
  clearTimeout(gifSearchTimer);
  gifSearchRequest?.abort();
  gifSearchRequest = null;
}

function renderGifResults(items, append = false) {
  const markup = items.map(item => `<button type="button" data-gif="${escapeHtml(item.file)}" aria-label="${escapeHtml(item.name)}">
    <img src="${escapeHtml(item.preview_url || item.url)}" alt="" width="144" height="112" loading="lazy" referrerpolicy="no-referrer">
    <strong>${escapeHtml(item.name)}</strong><small>${escapeHtml(item.attribution)}</small>
  </button>`).join('');
  pickerResults.className = 'picker-results gif-results';
  if (append) pickerResults.insertAdjacentHTML('beforeend', markup);
  else pickerResults.innerHTML = markup || '<p><span>No GIFs matched this search.</span> <button type="button" data-clear-gif-search>Clear search</button></p>';
  gifMore.hidden = nextGifOffset === null;
  gifMore.disabled = false;
}

function showGifSource(source) {
  const names = {klipy: 'Powered by KLIPY', catalog: 'Configured GIF catalog', local: 'Local collection'};
  gifSource.textContent = names[source];
  gifSourceToggle.hidden = !primaryGifSource;
  gifSourceToggle.textContent = localGifsOnly ? (primaryGifSource === 'klipy' ? 'KLIPY feed' : 'GIF catalog') : 'Local collection';
}

function showLocalGifs(query) {
  const words = query.toLowerCase().split(/\s+/);
  nextGifOffset = null;
  displayedGifs = gifLibrary
    .filter(item => words.every(word => (item.name + ' ' + item.keywords).toLowerCase().includes(word)))
    .map(item => ({...item, url: '/static/gifs/' + item.file, attribution: 'BankSentry · CC0'}));
  showGifSource('local');
  renderGifResults(displayedGifs);
}

async function searchGifs(offset = 0) {
  cancelGifSearch();
  const query = pickerSearch.value.trim();
  emojiCategories.hidden = true;
  if (localGifsOnly) {
    showPickerMessage('');
    showLocalGifs(query);
    return;
  }
  const controller = new AbortController();
  gifSearchRequest = controller;
  gifMore.disabled = true;
  if (offset) showPickerMessage('Loading more GIFs?');
  if (!offset) {
    displayedGifs = [];
    nextGifOffset = null;
    pickerResults.textContent = 'Loading GIFs…';
    gifSourceToggle.hidden = true;
    showPickerMessage('');
    gifMore.hidden = true;
  }
  try {
    const response = await fetch('/api/gifs?' + new URLSearchParams({q: query, offset}), {signal: controller.signal});
    const result = await response.json().catch(() => null);
    if (controller.signal.aborted) return;
    if (response.ok && result?.configured) {
      primaryGifSource = result.source;
      showGifSource(result.source);
      nextGifOffset = result.next_offset;
      const oldCount = displayedGifs.length;
      const moveFocus = offset && document.activeElement === gifMore;
      displayedGifs = offset ? [...displayedGifs, ...result.items] : result.items;
      renderGifResults(result.items, Boolean(offset));
      if (moveFocus) pickerResults.querySelectorAll('[data-gif]')[oldCount]?.focus();
      showPickerMessage('');
      return;
    }
    if (!response.ok || !result) {
      primaryGifSource = result?.source || primaryGifSource || 'catalog';
      throw new Error(result?.error || 'The GIF catalog is unavailable.');
    }
    primaryGifSource = '';
  } catch (error) {
    if (controller.signal.aborted) return;
    showPickerMessage(error.message + ' Showing the local collection.');
    localGifsOnly = Boolean(primaryGifSource);
  }
  showLocalGifs(query);
}

gifSourceToggle.addEventListener('click', () => {
  localGifsOnly = !localGifsOnly;
  pendingGif = null;
  gifConfirmation.hidden = true;
  void searchGifs();
});
gifMore.addEventListener('click', () => {
  if (nextGifOffset !== null) void searchGifs(nextGifOffset);
});
emojiTone.addEventListener('change', () => renderEmojiResults());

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
  if (pickerMode === 'emoji') renderEmojiResults();
  else {
    cancelGifSearch();
    gifMore.hidden = true;
    gifSearchTimer = setTimeout(() => void searchGifs(), 175);
  }
});
pickerSearch.addEventListener('keydown', event => {
  if (event.key === 'Enter') event.preventDefault();
});
emojiCategories.addEventListener('click', event => {
  const button = event.target.closest('[data-picker-category]');
  if (!button) return;
  pickerCategory = button.dataset.pickerCategory;
  renderEmojiResults();
  emojiCategories.querySelector('[aria-pressed=true]')?.focus();
});
pickerResults.addEventListener('click', event => {
  const button = event.target.closest('button');
  if (button?.hasAttribute('data-clear-gif-search')) {
    pickerSearch.value = '';
    pickerSearch.dispatchEvent(new Event('input', {bubbles: true}));
    pickerSearch.focus();
  } else if (button?.dataset.emoji) {
    const symbol = button.dataset.emoji;
    const end = messageInput.value.length;
    messageInput.setRangeText(symbol, Math.min(pickerSelection[0], end), Math.min(pickerSelection[1], end), 'end');
    messageInput.dispatchEvent(new Event('input', {bubbles: true}));
    rememberEmoji(symbol);
    closeComposerPicker(messageInput);
  } else if (button?.dataset.gif) {
    pendingGif = displayedGifs.find(item => item.file === button.dataset.gif);
    if (!pendingGif) return;
    gifPreview.referrerPolicy = 'no-referrer';
    gifPreview.src = pendingGif.preview_url || pendingGif.url;
    gifPreview.alt = pendingGif.name + ' preview';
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
    showPickerMessage('Loading selected GIF…');
    const options = {signal: controller.signal};
    if (gif.provider === 'klipy') Object.assign(options, {credentials: 'omit', referrerPolicy: 'no-referrer', redirect: 'error'});
    const response = await (gif.provider === 'klipy' ? nativeFetch : fetch)(gif.url, options);
    if (!response.ok) throw new Error('GIF unavailable');
    const data = await response.blob();
    if (data.size > 12 * 1024 * 1024) {
      showPickerMessage('This GIF exceeds the 12 MiB attachment limit. Choose another GIF.');
      return;
    }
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
