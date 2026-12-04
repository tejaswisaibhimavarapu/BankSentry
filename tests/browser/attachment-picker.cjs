const assert = require('node:assert/strict');
const {spawn} = require('node:child_process');
const {createHash} = require('node:crypto');
const {once} = require('node:events');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const readline = require('node:readline');
const test = require('node:test');
const {chromium} = require('playwright-core');

const root = path.resolve(__dirname, '../..');
const digest = bytes => createHash('sha256').update(bytes).digest('hex');

function launchServer(directory, slowFile, retention = false, inspection = false, options = {}) {
  const child = spawn(process.env.BANKSENTRY_PYTHON || 'python', [path.join(__dirname, 'server.py')], {
    cwd: root,
    env: {
      ...process.env,
      PYTHONPATH: root,
      PYTHONDONTWRITEBYTECODE: '1',
      BANKSENTRY_DEMO: '1',
      BANKSENTRY_HTTPS: '0',
      BANKSENTRY_SECRET: '',
      BANKSENTRY_DATABASE: path.join(directory, 'test.db'),
      BANKSENTRY_UPLOAD_FOLDER: path.join(directory, 'attachments'),
      BANKSENTRY_BROWSER_TEST_DIR: directory,
      BANKSENTRY_BROWSER_PORT: String(options.port || 0),
      BANKSENTRY_BROWSER_KLIPY: options.provider ? '1' : '0',
      BANKSENTRY_KLIPY_APP_KEY: options.provider ? 'private-test-provider-key' : '',
      BANKSENTRY_BROWSER_RETENTION: retention ? '1' : '0',
      BANKSENTRY_BROWSER_INSPECTION: inspection ? '1' : '0',
      BANKSENTRY_GIF_CATALOG: inspection ? path.join(directory, 'catalog.json') : '',
      BANKSENTRY_ATTACHMENT_RETENTION_HOURS: '0',
      BANKSENTRY_TEST_SCAN_DELAY: inspection ? '4' : '2',
      BANKSENTRY_TEST_SLOW_DIGEST: digest(fs.readFileSync(slowFile)),
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  const scans = [];
  let stderr = '';
  child.stderr.on('data', data => { stderr += data; });
  const lines = readline.createInterface({input: child.stdout});
  const ready = new Promise((resolve, reject) => {
    const timeout = setTimeout(() => reject(new Error('Flask did not start. ' + stderr)), 30_000);
    lines.on('line', line => {
      let event;
      try { event = JSON.parse(line); } catch { return; }
      if (event.event === 'ready') {
        clearTimeout(timeout);
        resolve('http://127.0.0.1:' + event.port);
      } else if (event.event === 'scan') {
        scans.push(event);
      }
    });
    child.once('error', error => {
      clearTimeout(timeout);
      reject(error);
    });
    child.once('exit', code => {
      clearTimeout(timeout);
      reject(new Error('Flask exited with ' + code + '. ' + stderr));
    });
  });
  return {child, ready, scans};
}

async function account(browser, base, username, peer, options) {
  const context = await browser.newContext(options);
  await context.route('**/*', route => route.request().url().startsWith(base + '/') ? route.continue() : route.abort());
  const page = await context.newPage();
  const requests = [];
  const errors = [];
  page.on('request', request => {
    if (request.method() === 'POST' && request.url() === base + '/api/send') requests.push(request);
  });
  page.on('pageerror', error => errors.push(error.message));
  await page.addInitScript(() => {
    window.pickerEvents = [];
    window.sendFeedback = [];
    document.addEventListener('change', event => {
      if (event.target.id === 'messageFile' && event.target.files.length) {
        window.pickerEvents.push(performance.now());
      }
    }, true);
    document.addEventListener('DOMContentLoaded', () => {
      const status = document.getElementById('composerStatus');
      new MutationObserver(() => {
        window.sendFeedback.push({text: status.textContent, time: performance.now()});
      }).observe(status, {childList: true});
    });
  });
  await page.goto(base);
  await page.locator('#loginUsername').fill(username);
  await page.locator('#loginPassword').fill(username + '-local-demo');
  await page.getByRole('button', {name: 'Sign in', exact: true}).click();
  const current = page.locator('.chat-row[aria-current="true"]');
  await current.waitFor();
  assert.equal(await current.getAttribute('data-chat-id'), 'seed:' + username + ':' + peer);
  const label = peer[0].toUpperCase() + peer.slice(1);
  await page.locator('.chat-row').filter({has: page.getByText(label, {exact: true})}).click();
  return {context, page, requests, errors, messagesPath: '/api/messages/seed:' + username + ':' + peer};
}

const isSend = response => new URL(response.url()).pathname === '/api/send' && response.request().method() === 'POST';
const bubble = (account, text) => account.page.locator('.message-bubble').filter({
  has: account.page.getByText(text, {exact: true})
    .or(account.page.getByAltText(text, {exact: true}))
    .or(account.page.getByLabel(text, {exact: true})),
});
const row = (account, text) => bubble(account, text).locator('..');
const input = account => account.page.getByRole('textbox', {name: 'Write a message'});

async function choose(account, file, category = 'File') {
  await account.page.getByRole('button', {name: 'Attach', exact: true}).click();
  const [chooser] = await Promise.all([
    account.page.waitForEvent('filechooser'),
    account.page.getByRole('button', {name: category, exact: true}).click(),
  ]);
  await chooser.setFiles(file);
}

async function messages(base, account) {
  const response = await account.context.request.get(base + account.messagesPath);
  assert.equal(response.status(), 200);
  return response.json();
}

async function sendText(sender, receiver, body) {
  const count = sender.requests.length;
  await input(sender).fill(body);
  const acknowledgment = sender.page.waitForResponse(isSend);
  await input(sender).press('Enter');
  assert.equal((await acknowledgment).status(), 200);
  await bubble(sender, body).waitFor();
  await bubble(receiver, body).waitFor();
  assert.equal(sender.requests.length, count + 1);
}

async function sendFile(base, sender, receiver, file, scans, slow = false, expectedDownload = 200) {
  const name = path.basename(file);
  const count = sender.requests.length;
  const draft = 'Draft kept while sending ' + name;
  await input(sender).fill(draft);
  const acknowledgment = sender.page.waitForResponse(isSend);
  await choose(sender, file);
  const response = await acknowledgment;
  assert.equal(response.status(), 200);
  const record = await response.json();
  const incoming = (await messages(base, receiver)).find(message => message.id === record.id);
  assert.ok(incoming);
  await bubble(sender, name).getByText('Sent', {exact: true}).waitFor();
  assert.equal(await input(sender).inputValue(), draft);
  assert.equal(sender.requests.length, count + 1);
  assert.equal(await bubble(sender, name).locator('[data-audit-url], [download], .security-scan').count(), 0);
  const timing = await sender.page.evaluate(filename => {
    const request = performance.getEntriesByName(location.origin + '/api/send').at(-1);
    const selection = window.pickerEvents.at(-1);
    const feedback = window.sendFeedback.filter(event => event.time >= selection);
    const sending = feedback.find(event => event.text === 'Sending…');
    const sent = feedback.find(event => event.text === 'Sent · ' + filename);
    const ms = value => Math.round(value * 10) / 10;
    return {
      selection_to_request_ms: ms(request.startTime - selection),
      request_ms: ms(request.duration),
      selection_to_ack_ms: ms(sent?.time - selection),
      saw_sending: Boolean(sending),
    };
  }, name);
  if (slow) {
    assert.equal(incoming.attachment.scan_status, 'pending');
    assert.ok(timing.selection_to_ack_ms < 2000, JSON.stringify(timing));
  }
  assert.ok(timing.saw_sending && Number.isFinite(timing.selection_to_ack_ms));
  assert.ok(timing.selection_to_request_ms >= 0);
  await row(receiver, name).getByRole('button', {
    name: expectedDownload === 200 ? 'Allowed by policy' : 'Blocked by policy', exact: true,
  }).waitFor({timeout: 40_000});

  const sent = (await messages(base, sender)).filter(message => message.body === name);
  assert.deepEqual(sent.map(message => message.id), [record.id]);
  assert.deepEqual(sent[0].attachment, {kind: 'file', name, status: 'sent'});
  const received = (await messages(base, receiver)).filter(message => message.body === name);
  assert.deepEqual(received.map(message => message.id), [record.id]);
  const verdict = received[0].attachment.scan;
  const bytes = fs.readFileSync(file);
  const scan = scans.findLast(event => event.digest === digest(bytes));
  assert.ok(scan, 'Missing receiver scan timing');
  const download = await receiver.context.request.get(base + '/api/download/' + record.id);
  assert.equal(download.status(), verdict.decision === 'allowed' ? 200 : 403);
  assert.equal(download.status(), expectedDownload);
  if (download.ok()) assert.deepEqual(await download.body(), bytes);
  const audit = await receiver.context.request.get(base + '/api/attachments/' + record.id + '/audit');
  const events = await audit.json();
  assert.equal(events.filter(event => event.event === 'scan').length, 1);
  await sender.page.locator('#composerStatus').waitFor({state: 'hidden'});
  await bubble(sender, name).getByText('Sent', {exact: true}).waitFor();
  if (expectedDownload === 403) {
    assert.deepEqual((await download.json()).reason_codes, ['unsupported_executable']);
    assert.ok(events.some(event => event.event === 'download' && event.outcome === 'denied'));
    const card = bubble(receiver, name);
    await card.getByText('Blocked by policy', {exact: true}).waitFor();
    if (process.env.BANKSENTRY_DEMO_SCREENSHOT) {
      await row(receiver, name).getByRole('button', {name: 'Blocked by policy'}).click();
      await receiver.page.getByRole('dialog', {name: 'Security details'}).getByRole('button', {name: 'View decision log'}).click();
      await receiver.page.getByRole('dialog').getByText(/download denied/).waitFor();
      await receiver.page.screenshot({path: process.env.BANKSENTRY_DEMO_SCREENSHOT});
      await receiver.page.getByRole('dialog').getByRole('button', {name: 'Close'}).click();
    }
  }
  for (const route of ['/api/download/' + record.id, '/api/attachments/' + record.id + '/audit']) {
    assert.equal((await sender.context.request.get(base + route)).status(), 404);
  }
  console.log(JSON.stringify({
    file: name, post: response.status(), requests: 1, messages: 1,
    ...timing, receiver_scan_ms: scan.verdict_ms, inspection_ms: scan.inspection_ms,
    injected_delay_ms: scan.injected_delay_ms, cache_hit: scan.cache_hit,
    verdict: verdict.decision, model_score: verdict.model_score, download: download.status(),
  }));
}

async function checkFailures(base, alice) {
  const oversized = alice.page.waitForResponse(isSend);
  await choose(alice, {name: 'oversized.zip', mimeType: 'application/zip', buffer: Buffer.alloc(13 * 1024 * 1024)});
  assert.equal((await oversized).status(), 413);
  await alice.page.locator('#composerError').getByText(/12 MiB/).waitFor();
  assert.ok(!(await messages(base, alice)).some(message => message.body === 'oversized.zip'));
  assert.equal(await bubble(alice, 'oversized.zip').count(), 0);
  await alice.page.getByRole('button', {name: 'Remove attachment'}).click();
  console.log('Oversized upload HTTP 413. No message persisted.');

  await alice.page.route('**/api/send', route => route.fulfill({status: 503, json: {error: 'Test server unavailable.'}}), {times: 1});
  const serverError = alice.page.waitForResponse(isSend);
  await choose(alice, {name: 'server-error.txt', mimeType: 'text/plain', buffer: Buffer.from('Harmless file')});
  assert.equal((await serverError).status(), 503);
  await alice.page.locator('#composerError').getByText(/Test server unavailable/).waitFor();
  assert.ok(!(await messages(base, alice)).some(message => message.body === 'server-error.txt'));
  await alice.page.getByRole('button', {name: 'Retry upload'}).waitFor();
  await alice.page.getByRole('button', {name: 'Remove attachment'}).click();

  let persisted;
  await alice.page.route('**/api/send', async route => {
    const response = await route.fetch();
    assert.equal(response.status(), 200);
    persisted = await response.json();
    await route.abort('connectionreset');
  }, {times: 1});
  await choose(alice, {name: 'lost-reply.txt', mimeType: 'text/plain', buffer: Buffer.from('Harmless file')});
  await alice.page.locator('#composerError').getByText(/Connection lost/).waitFor();
  assert.ok(persisted);
  const retry = alice.page.waitForResponse(isSend);
  await alice.page.getByRole('button', {name: 'Retry upload'}).click();
  const retried = await retry;
  assert.equal(retried.status(), 200);
  assert.deepEqual(await retried.json(), persisted);
  assert.deepEqual((await messages(base, alice)).filter(message => message.body === 'lost-reply.txt').map(message => message.id), [persisted.id]);
  console.log('Simulated HTTP 503 and lost response showed retry controls. The retry reused the committed message.');
}

test('File → Open uploads once and acknowledges before receiver scanning', {timeout: 180_000}, async () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'banksentry-picker-'));
  const bundled = path.join(root, 'tests', 'fixtures', 'androguard-TestActivity.apk');
  const local = process.env.BANKSENTRY_SEND_FIXTURES;
  const vat = local ? path.join(local, 'biz.binarysolutions.vatcalculator_11.apk') : path.join(directory, 'alice-fixture.apk');
  const calculator = local ? path.join(local, 'com.marktka.calculatorYou_33.apk') : path.join(directory, 'bob-fixture.apk');
  let flask;
  let browser;
  try {
    if (!local) {
      for (const file of [vat, calculator]) fs.copyFileSync(bundled, file);
    }
    flask = launchServer(directory, vat);
    const base = await flask.ready;
    browser = await chromium.launch({executablePath: process.env.BANKSENTRY_BROWSER_EXECUTABLE});
    const alice = await account(browser, base, 'alice', 'bob');
    const bob = await account(browser, base, 'bob', 'alice');
    await alice.page.locator('.chat-row').getByText('Help Desk', {exact: true}).click();
    await alice.page.waitForResponse(response => new URL(response.url()).pathname === '/api/chats');
    assert.equal(await alice.page.locator('.chat-row[aria-current="true"]').getAttribute('data-chat-id'), 'help-desk');
    await alice.page.reload();
    await alice.page.locator('.chat-row[aria-current="true"]').getByText('Help Desk', {exact: true}).waitFor();
    await alice.page.locator('.chat-row').getByText('Bob', {exact: true}).click();
    await sendText(alice, bob, 'Alice before attachments');
    await sendText(bob, alice, 'Bob before attachments');

    const empty = alice.requests.length;
    await choose(alice, []);
    await alice.page.waitForResponse(response => decodeURIComponent(new URL(response.url()).pathname) === alice.messagesPath);
    assert.equal(alice.requests.length, empty);
    console.log('Empty file chooser selection issued no POST.');

    await sendFile(base, alice, bob, vat, flask.scans, true);
    await sendFile(base, bob, alice, calculator, flask.scans);
    await sendFile(base, alice, bob, path.join(directory, 'alice.zip'), flask.scans);
    await sendFile(base, bob, alice, path.join(directory, 'bob.zip'), flask.scans);
    await sendFile(base, alice, bob, path.join(directory, 'policy-denied.zip'), flask.scans, false, 403);
    await checkFailures(base, alice);

    await alice.page.locator('#attachmentSelection').waitFor({state: 'hidden'});
    await sendText(alice, bob, 'Alice after attachments');
    await sendText(bob, alice, 'Bob after attachments');
    assert.deepEqual([...alice.errors, ...bob.errors], []);
  } finally {
    await browser?.close();
    const child = flask?.child;
    if (child?.pid && child.exitCode === null && child.signalCode === null) {
      const exited = once(child, 'exit');
      child.kill();
      await exited;
    }
    fs.rmSync(directory, {recursive: true, force: true});
  }
});


async function registerAccount(browser, base, name, username) {
  const context = await browser.newContext();
  await context.route('**/*', route => route.request().url().startsWith(base + '/') ? route.continue() : route.abort());
  const page = await context.newPage();
  await page.goto(base);
  await page.getByRole('link', {name: 'Create account'}).click();
  const form = page.getByRole('dialog', {name: 'Create account'});
  await form.getByLabel('Display name').fill(name);
  await form.getByLabel('Username').fill(username);
  await form.getByLabel('Password', {exact: true}).fill('fictional test passphrase');
  await form.getByRole('button', {name: 'Create account'}).click();
  await page.getByText('Account created. Sign in with your new username.', {exact: true}).waitFor();
  await page.locator('#loginPassword').fill('fictional test passphrase');
  await page.getByRole('button', {name: 'Sign in', exact: true}).click();
  await page.locator('#authScreen').waitFor({state: 'hidden'});
  assert.deepEqual(await (await context.request.get(base + '/api/chats')).json(), []);
  return {context, page};
}

test('registered users can send by username and a third account is isolated', {timeout: 150_000}, async () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'banksentry-accounts-'));
  const fixture = path.join(root, 'tests', 'fixtures', 'androguard-TestActivity.apk');
  const flask = launchServer(directory, fixture);
  let browser;
  try {
    const base = await flask.ready;
    browser = await chromium.launch({executablePath: process.env.BANKSENTRY_BROWSER_EXECUTABLE});
    const first = await registerAccount(browser, base, 'Casey Example', 'casey.demo');
    const second = await registerAccount(browser, base, 'Jordan Example', 'jordan.demo');
    const third = await registerAccount(browser, base, 'Taylor Example', 'taylor.demo');
    await first.page.getByRole('button', {name: 'Start conversation'}).click();
    await first.page.getByLabel('Contact username').fill('JORDAN.DEMO');
    await first.page.getByRole('button', {name: 'Open chat'}).click();
    const wanted = first.page.locator('.chat-row[aria-current="true"]');
    await wanted.getByText('Jordan Example', {exact: true}).waitFor();
    const firstChat = await wanted.getAttribute('data-chat-id');
    await input(first).fill('Hello from a new account');
    const textResponse = first.page.waitForResponse(isSend);
    await input(first).press('Enter');
    assert.equal((await textResponse).status(), 200);
    await second.page.locator('.chat-row').getByText('Casey Example', {exact: true}).click();
    await bubble(second, 'Hello from a new account').waitFor();
    const secondChat = await second.page.locator('.chat-row[aria-current="true"]').getAttribute('data-chat-id');

    const file = path.join(directory, 'alice.zip');
    const reply = first.page.waitForResponse(isSend);
    await choose(first, file);
    const uploaded = await reply;
    assert.equal(uploaded.status(), 200);
    const {id} = await uploaded.json();
    const out = bubble(first, 'alice.zip');
    await out.getByText('Sent', {exact: true}).waitFor();
    assert.equal(await out.locator('.security-scan,[data-audit-url],a[download]').count(), 0);
    const incoming = bubble(second, 'alice.zip');
    await incoming.locator('..').getByRole('button', {name: 'Allowed by policy', exact: true}).waitFor();
    const download = '/api/download/' + id;
    const audit = '/api/attachments/' + id + '/audit';
    const result = await second.context.request.get(base + download);
    assert.equal(result.status(), 200);
    assert.deepEqual(await result.body(), fs.readFileSync(file));
    assert.equal((await second.context.request.get(base + audit)).status(), 200);
    for (const item of [download, audit]) {
      assert.equal((await first.context.request.get(base + item)).status(), 404);
      assert.equal((await third.context.request.get(base + item)).status(), 404);
    }
    for (const chatId of [firstChat, secondChat]) {
      assert.equal((await third.context.request.get(base + '/api/messages/' + encodeURIComponent(chatId))).status(), 404);
    }
    const rows = await (await first.context.request.get(base + '/api/messages/' + firstChat)).json();
    assert.deepEqual(rows.find(row => row.id === id).attachment, {kind: 'file', name: 'alice.zip', status: 'sent'});
    console.log('Three registrations verified. Username lookup, text, ZIP HTTP 200, and third-account isolation passed.');
  } finally {
    await browser?.close();
    const child = flask.child;
    if (child.pid && child.exitCode === null && child.signalCode === null) {
      const exited = once(child, 'exit');
      child.kill();
      await exited;
    }
    fs.rmSync(directory, {recursive: true, force: true});
  }
});

async function verifyOrdinary(base, sender, receiver, file, category, media) {
  const name = path.basename(file);
  const count = sender.requests.length;
  const [response] = await Promise.all([sender.page.waitForResponse(isSend), choose(sender, file, category)]);
  assert.equal(response.status(), 200, name + ' upload: ' + await response.text());
  const {id} = await response.json();
  await bubble(sender, name).getByText('Sent', {exact: true}).waitFor();
  assert.equal(sender.requests.length, count + 1);
  const senderRows = (await messages(base, sender)).filter(row => row.body === name);
  assert.equal(senderRows.length, 1);
  assert.deepEqual(senderRows[0].attachment, {kind: 'file', name, status: 'sent'});
  const card = bubble(receiver, name);
  await card.waitFor();
  await card.locator('.attachment-media, .compact-download').first().waitFor();
  assert.equal(await card.locator('.security-scan, [data-audit-url]').count(), 0);
  assert.equal(await card.locator('..').locator('.security-action:visible').count(), 0);
  if (media) {
    const preview = card.locator(media);
    await preview.waitFor();
    const supportsCodec = name !== 'sample.mp4' || await preview.evaluate(element => Boolean(element.canPlayType('video/mp4; codecs="avc1.42C00A"')));
    if (!supportsCodec) media = undefined;
    else await preview.evaluate(element => new Promise((resolve, reject) => {
      if (element.naturalWidth || element.readyState >= 1) return resolve();
      element.addEventListener('load', resolve, {once: true});
      element.addEventListener('loadedmetadata', resolve, {once: true});
      element.addEventListener('error', () => reject(new Error('Media preview failed')), {once: true});
      setTimeout(() => reject(new Error('Media preview timed out')), 10_000);
    }));
  }
  let downloadLink = card.getByRole('link', {name: 'Download', exact: true});
  if (await card.locator('.attachment-media').count()) {
    await card.locator('..').getByRole('button', {name: 'More message actions'}).click();
    downloadLink = receiver.page.getByRole('menuitem', {name: 'Download'});
  }
  const [downloadEvent] = await Promise.all([receiver.page.waitForEvent('download'), downloadLink.click()]);
  assert.equal(downloadEvent.suggestedFilename(), name);
  assert.deepEqual(fs.readFileSync(await downloadEvent.path()), fs.readFileSync(file));
  const result = await receiver.context.request.get(base + '/api/download/' + id);
  assert.equal(result.status(), 200);
  assert.match(result.headers()['content-disposition'], /^attachment/);
  assert.deepEqual(await result.body(), fs.readFileSync(file));
  assert.equal((await sender.context.request.get(base + '/api/download/' + id + '?preview=1')).status(), 404);
  console.log(JSON.stringify({ordinary: name, picker: category, preview: media || 'download only', upload: 200, download: result.status(), mime: result.headers()['content-type']}));
}

test('ordinary attachments, emoji, per-URL policy and approved QR sign-in', {timeout: 200_000}, async () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'banksentry-ordinary-'));
  const fixture = path.join(root, 'tests', 'fixtures', 'androguard-TestActivity.apk');
  const flask = launchServer(directory, fixture);
  let browser;
  try {
    const base = await flask.ready;
    browser = await chromium.launch({executablePath: process.env.BANKSENTRY_BROWSER_EXECUTABLE});
    const alice = await account(browser, base, 'alice', 'bob');
    const bob = await account(browser, base, 'bob', 'alice');
    const demo = await browser.newPage();
    await demo.goto(base);
    await demo.getByRole('button', {name: 'Use Bob', exact: true}).click();
    assert.equal(await demo.locator('#loginUsername').inputValue(), 'bob');
    const [login] = await Promise.all([
      demo.waitForResponse(response => new URL(response.url()).pathname === '/api/auth/login'),
      demo.getByRole('button', {name: 'Sign in', exact: true}).click(),
    ]);
    assert.equal(login.status(), 200);
    assert.equal((await login.json()).user.username, 'bob');
    await demo.close();

    await input(alice).fill('Hello ');
    await alice.page.getByRole('button', {name: 'Emoji', exact: true}).click();
    await alice.page.getByRole('button', {name: 'smiling face with smiling eyes', exact: true}).click();
    const emojiSent = alice.page.waitForResponse(isSend);
    await input(alice).press('Enter');
    assert.equal((await emojiSent).status(), 200);
    await bubble(bob, 'Hello 😊').waitFor();

    const body = 'See https://example.org/info, avoid https://bit.ly/bank/login/password/otp and https://127.1/.';
    await input(alice).fill(body);
    const linkSent = alice.page.waitForResponse(isSend);
    await input(alice).press('Enter');
    assert.equal((await linkSent).status(), 200);
    const flagged = bob.page.locator('.message-bubble').filter({hasText: 'https://bit.ly/bank/login/password/otp'});
    await flagged.getByRole('link', {name: 'https://example.org/info'}).waitFor();
    assert.equal(await flagged.getByRole('link').count(), 1);
    assert.equal(await flagged.getByRole('link').getAttribute('href'), 'https://example.org/info');
    await flagged.locator('..').getByRole('button', {name: 'Blocked by policy'}).click();
    const details = bob.page.getByRole('dialog', {name: 'Security details'});
    await details.getByText(/heuristic blocking threshold/).first().waitFor();
    await details.getByText(/valid HTTP/).waitFor();
    await bob.page.keyboard.press('Escape');

    for (const ext of ['webm', 'mp4']) {
      fs.copyFileSync(path.join(root, 'tests', 'fixtures', 'blue-frame.' + ext), path.join(directory, 'sample.' + ext));
    }
    for (const ext of ['pdf', 'txt', 'docx', 'xlsx', 'pptx', 'jpg', 'png', 'webp', 'gif', 'wav', 'webm', 'mp4']) {
      let category = 'File';
      let media;
      if (['jpg', 'png', 'webp', 'gif'].includes(ext)) [category, media] = ['Gallery', 'img'];
      if (['mp4', 'webm'].includes(ext)) [category, media] = ['Gallery', 'video'];
      if (ext === 'wav') [category, media] = ['Audio', 'audio'];
      await verifyOrdinary(base, alice, bob, path.join(directory, 'sample.' + ext), category, media);
    }

    for (const [name, status, reason] of [
      ['bad.svg', 415, /Choose a supported/],
      ['invalid.png', 422, /do not match/],
    ]) {
      const reply = alice.page.waitForResponse(isSend);
      await choose(alice, {name, mimeType: 'application/octet-stream', buffer: Buffer.from('Just text')});
      assert.equal((await reply).status(), status);
      await alice.page.locator('#composerError').getByText(reason).waitFor();
      assert.ok(!(await messages(base, alice)).some(row => row.body === name));
      await alice.page.getByRole('button', {name: 'Remove attachment'}).click();
    }
    console.log('Unsupported file HTTP 415 and mismatched PNG HTTP 422. No messages persisted.');

    const beforeLink = await (await bob.context.request.get(base + '/api/devices')).json();
    const linked = await browser.newContext();
    const desktop = await linked.newPage();
    await desktop.goto(base);
    await desktop.getByRole('link', {name: 'Link a device with QR'}).click();
    await desktop.getByLabel('Account username').fill('bob');
    await desktop.getByRole('button', {name: 'Create QR'}).click();
    const address = desktop.locator('#pairingApprovalLink');
    await address.waitFor();
    const link = await address.getAttribute('href');
    assert.match(link, /^http:\/\/127\.0\.0\.1:\d+\/link\//);
    await desktop.locator('#pairingImage').evaluate(image => image.decode());
    assert.equal((await (await linked.request.get(base + '/api/session')).json()).authenticated, false);
    const approval = await bob.context.newPage();
    await approval.goto(link);
    await approval.getByRole('dialog', {name: 'Approve a new device'}).getByText('@bob').waitFor();
    await approval.getByRole('button', {name: 'Approve device'}).click();
    await approval.getByText('Device approved. Return to the requesting browser.').waitFor();
    await desktop.locator('#authScreen').waitFor({state: 'hidden'});
    assert.equal((await (await linked.request.get(base + '/api/session')).json()).user.username, 'bob');
    const devices = await (await bob.context.request.get(base + '/api/devices')).json();
    const newDevice = devices.find(device => !beforeLink.some(previous => previous.id === device.id));
    assert.ok(newDevice);
    const session = await (await bob.context.request.get(base + '/api/session')).json();
    assert.equal((await bob.context.request.delete(base + '/api/devices/' + newDevice.id, {
      headers: {'X-CSRF-Token': session.csrf_token},
    })).status(), 200);
    assert.equal((await linked.request.get(base + '/api/chats')).status(), 401);
    console.log('QR image rendered. Bob explicitly approved in a second context. Linked account was Bob and revocation returned HTTP 401.');
    assert.deepEqual([...alice.errors, ...bob.errors], []);
  } finally {
    await browser?.close();
    const child = flask.child;
    if (child.pid && child.exitCode === null && child.signalCode === null) {
      const exited = once(child, 'exit');
      child.kill();
      await exited;
    }
    fs.rmSync(directory, {recursive: true, force: true});
  }
});

async function chooseMenu(account, text, action, keyboard = false) {
  const more = row(account, text).getByRole('button', {name: 'More message actions'});
  if (keyboard) {
    await more.focus();
    await more.press('Enter');
    await account.page.getByRole('menuitem', {name: 'Message info'}).waitFor();
    assert.equal(await account.page.evaluate(() => document.activeElement.textContent), 'Message info');
    await account.page.keyboard.press('ArrowDown');
    assert.equal(await account.page.evaluate(() => document.activeElement.textContent), 'Reply');
  } else {
    await more.click();
  }
  await account.page.getByRole('menuitem', {name: action, exact: true}).click();
}

test('compact chat actions, forwarding, private Saved and polling in Chrome', {timeout: 180_000}, async () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'banksentry-message-actions-'));
  const fixture = path.join(root, 'tests', 'fixtures', 'androguard-TestActivity.apk');
  const apk = path.join(directory, 'Demo.apk');
  fs.copyFileSync(fixture, apk);
  const flask = launchServer(directory, path.join(directory, 'Demo.apk'));
  let browser;
  try {
    const base = await flask.ready;
    browser = await chromium.launch({executablePath: process.env.BANKSENTRY_BROWSER_EXECUTABLE});
    const alice = await account(browser, base, 'alice', 'bob');
    const bob = await account(browser, base, 'bob', 'alice', {hasTouch: true});
    const docsDirectory = process.env.BANKSENTRY_CHAT_SCREENSHOTS;
    const photoFile = process.env.BANKSENTRY_CHAT_PHOTO || path.join(directory, 'sample.jpg');
    const photo = path.basename(photoFile);
    await sendText(alice, bob, 'Photo from the demo');
    const photoUpload = alice.page.waitForResponse(isSend);
    await choose(alice, photoFile, 'Gallery');
    const photoResponse = await photoUpload;
    assert.equal(photoResponse.status(), 200);
    const photoRecord = await photoResponse.json();
    await bob.page.bringToFront();
    assert.ok((await messages(base, bob)).find(message => message.id === photoRecord.id));
    const photoBubble = bubble(bob, photo);
    const photoButton = photoBubble.getByRole('button', {name: 'Open image preview'});
    await photoButton.waitFor({timeout: 60_000});
    await photoBubble.getByAltText(photo).evaluate(image => image.decode());
    assert.equal(await photoBubble.locator('.security-scan, [data-audit-url], [download]').count(), 0);
    assert.equal(await row(bob, photo).locator('.security-action:visible').count(), 0);
    if (docsDirectory) await bob.page.screenshot({path: path.join(docsDirectory, 'chat-photo.png')});
    await photoButton.click();
    const preview = bob.page.getByRole('dialog', {name: 'Image preview'});
    await preview.getByAltText(photo).waitFor();
    await preview.getByRole('button', {name: 'Close'}).click();

    const uploaded = alice.page.waitForResponse(isSend);
    await choose(alice, apk);
    const source = await (await uploaded).json();
    const apkRow = row(bob, 'Demo.apk');
    const allowed = apkRow.getByRole('button', {name: 'Allowed by policy'});
    await allowed.waitFor();
    assert.equal(await allowed.evaluate(element => element.previousElementSibling.getAttribute('aria-label')), 'Forward');
    await allowed.focus();
    await apkRow.locator('.status-hint').waitFor();
    await allowed.press('Enter');
    const details = bob.page.getByRole('dialog', {name: 'Security details'});
    await details.getByText(/threshold.*60\.00%/).first().waitFor();
    await details.getByRole('button', {name: 'View decision log'}).waitFor();
    if (docsDirectory) await bob.page.screenshot({path: path.join(docsDirectory, 'chat-inspection.png')});
    await bob.page.keyboard.press('Escape');
    assert.equal(await allowed.evaluate(element => document.activeElement === element), true);
    assert.equal((await alice.context.request.get(base + '/api/download/' + source.id)).status(), 404);
    assert.equal((await bob.context.request.get(base + '/api/download/' + source.id)).status(), 200);
    const blockedUpload = alice.page.waitForResponse(isSend);
    await choose(alice, path.join(directory, 'policy-denied.zip'));
    const blocked = await (await blockedUpload).json();
    const blockedRow = row(bob, 'policy-denied.zip');
    await blockedRow.getByRole('button', {name: 'Blocked by policy'}).click();
    await details.getByText(/unsupported executable/i).waitFor();
    assert.ok(await blockedRow.getByRole('button', {name: 'Forward'}).isDisabled());
    assert.equal(await blockedRow.getByRole('link', {name: 'Download'}).count(), 0);
    assert.equal((await bob.context.request.get(base + '/api/download/' + blocked.id)).status(), 403);
    await bob.page.keyboard.press('Escape');

    await apkRow.getByRole('button', {name: 'Forward'}).click();
    const result = bob.page.waitForResponse(response => response.url().includes('/api/message-actions/') && response.status() === 201);
    await bob.page.getByRole('dialog', {name: 'Forward message'}).getByRole('button', {name: 'Send forward'}).click();
    const forwarded = await (await result).json();
    assert.notEqual(forwarded.id, source.id);
    const newRow = alice.page.locator(`.message-row[data-message-id="${forwarded.id}"]`);
    await newRow.getByRole('button', {name: 'Allowed by policy'}).waitFor();
    const forwardedDownload = await alice.context.request.get(base + '/api/download/' + forwarded.id);
    assert.equal(forwardedDownload.status(), 200);
    assert.deepEqual(await forwardedDownload.body(), fs.readFileSync(apk));
    assert.equal((await bob.context.request.get(base + '/api/download/' + forwarded.id)).status(), 404);

    await sendText(alice, bob, 'Meet by the river');
    await row(bob, 'Meet by the river').getByRole('button', {name: 'React'}).click();
    await bob.page.getByRole('button', {name: 'Thumbs up'}).click();
    await row(alice, 'Meet by the river').locator('.reaction-badges').getByText('👍').waitFor();
    await chooseMenu(bob, 'Meet by the river', 'Message info');
    const info = bob.page.getByRole('dialog', {name: 'Message info'});
    await info.getByText(/Received message/).waitFor();
    await info.getByRole('button', {name: 'Close'}).click();
    await chooseMenu(bob, 'Meet by the river', 'Copy');
    const copyPrompt = bob.page.getByRole('dialog', {name: 'Copy message'});
    await bob.page.getByText('Message copied.').or(copyPrompt).waitFor();
    if (await copyPrompt.isVisible()) {
      assert.equal(await copyPrompt.getByLabel('Message text').inputValue(), 'Meet by the river');
      await copyPrompt.getByRole('button', {name: 'Close'}).click();
    }
    await chooseMenu(bob, 'Meet by the river', 'Reply', true);
    await bob.page.getByText('Replying to Meet by the river').waitFor();
    await sendText(bob, alice, 'I will bring a map');
    await row(alice, 'I will bring a map').getByRole('button', {name: /Meet by the river/}).waitFor();
    await chooseMenu(bob, 'Meet by the river', 'Save for later');
    await bob.page.getByText('Saved privately.').waitFor();
    await bob.page.reload();
    await bob.page.getByRole('button', {name: 'Saved messages'}).click();
    let saved = bob.page.getByRole('dialog', {name: 'Saved messages'});
    await saved.getByLabel('Search saved messages').fill('river');
    await saved.getByRole('button', {name: 'Search', exact: true}).click();
    await saved.getByRole('button', {name: /Meet by the river/}).click();
    const found = row(bob, 'Meet by the river');
    await found.waitFor();
    await bob.page.waitForFunction(() => document.activeElement.classList.contains('message-highlight'));
    assert.deepEqual(await (await alice.context.request.get(base + '/api/saved')).json(), []);

    await bob.page.setViewportSize({width: 390, height: 640});
    await input(bob).fill('Keep this draft while messages refresh');
    await input(bob).focus();
    assert.equal(await input(bob).evaluate(element => document.activeElement === element), true);
    const watchPoll = () => bob.page.waitForResponse(response => decodeURIComponent(new URL(response.url()).pathname) === bob.messagesPath);
    await watchPoll();
    assert.equal(await input(bob).evaluate(element => document.activeElement === element), true);
    await found.getByRole('button', {name: 'More message actions'}).tap();
    const openMenu = bob.page.getByRole('menu', {name: 'Message menu'});
    await openMenu.waitFor();
    const stream = bob.page.locator('#messageStream');
    const before = await stream.evaluate(element => element.scrollTop);
    await watchPoll();
    await openMenu.waitFor();
    assert.equal(await stream.evaluate(element => element.scrollTop), before);
    assert.equal(await input(bob).inputValue(), 'Keep this draft while messages refresh');
    const menuBox = await openMenu.boundingBox();
    assert.ok(menuBox.x >= 0 && menuBox.x + menuBox.width <= 390);
    assert.equal(await stream.evaluate(element => element.scrollWidth === element.clientWidth), true);

    await openMenu.getByRole('menuitem', {name: 'Select'}).click();
    await bob.page.getByText('1 selected', {exact: true}).waitFor();
    await row(bob, 'I will bring a map').getByRole('checkbox', {name: 'Select message'}).check();
    await bob.page.getByText('2 selected', {exact: true}).waitFor();
    await bob.page.getByRole('button', {name: 'Cancel', exact: true}).click();
    await chooseMenu(bob, 'Meet by the river', 'Select');
    await row(bob, 'I will bring a map').getByRole('checkbox', {name: 'Select message'}).check();
    await bob.page.getByRole('button', {name: 'Delete for me', exact: true}).click();
    await bob.page.getByRole('dialog', {name: 'Delete for me'}).getByRole('button', {name: 'Delete for me'}).click();
    await bob.page.getByText('Removed from your chat.').waitFor();
    await bob.page.reload();
    await row(bob, 'Demo.apk').first().waitFor();
    assert.equal(await bubble(bob, 'Meet by the river').count(), 0);
    assert.equal(await bubble(bob, 'I will bring a map').count(), 0);
    await bubble(alice, 'Meet by the river').waitFor();
    await bubble(alice, 'I will bring a map').waitFor();
    await bob.page.getByRole('button', {name: 'Back to chats'}).click();
    await bob.page.getByRole('button', {name: 'Saved messages'}).click();
    saved = bob.page.getByRole('dialog', {name: 'Saved messages'});
    await saved.getByText('No saved messages found.').waitFor();
    assert.deepEqual([...alice.errors, ...bob.errors], []);
    console.log('Compact media, inspected side actions, authorized forwarding, reply, reaction, private Saved, multiselect, reload and narrow keyboard flow passed.');
  } finally {
    await browser?.close();
    const child = flask.child;
    if (child.pid && child.exitCode === null && child.signalCode === null) {
      const exited = once(child, 'exit');
      child.kill();
      await exited;
    }
    fs.rmSync(directory, {recursive: true, force: true});
  }
});

test('durable legacy media, centered actions, and searchable Emoji and GIF picker', {timeout: 180_000}, async () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'banksentry-retention-ui-'));
  const fixture = path.join(root, 'tests', 'fixtures', 'androguard-TestActivity.apk');
  const flask = launchServer(directory, fixture, true);
  let browser;
  try {
    const base = await flask.ready;
    browser = await chromium.launch({executablePath: process.env.BANKSENTRY_BROWSER_EXECUTABLE});
    const alice = await account(browser, base, 'alice', 'bob');
    const bob = await account(browser, base, 'bob', 'alice', {hasTouch: true});
    await row(bob, 'Older demo.apk').getByRole('button', {name: 'Allowed by policy'}).waitFor({timeout: 60_000});
    const oldApk = base + '/api/download/' + 'a'.repeat(32);
    const oldDownload = await bob.context.request.get(oldApk);
    assert.equal(oldDownload.status(), 200);
    assert.deepEqual(await oldDownload.body(), fs.readFileSync(fixture));
    assert.equal((await alice.context.request.get(oldApk)).status(), 404);
    const oldMissing = row(bob, 'Missing history.zip');
    await oldMissing.locator('.attachment-state').getByText('Attachment unavailable. Ask the sender to resend.', {exact: true}).waitFor();
    assert.equal(await oldMissing.getByRole('link', {name: 'Download'}).count(), 0);
    assert.equal((await bob.context.request.get(base + '/api/download/' + 'b'.repeat(32))).status(), 403);
    await row(bob, 'Still here.zip').getByRole('button', {name: 'Allowed by policy'}).waitFor();
    assert.equal((await bob.context.request.get(base + '/api/download/' + 'c'.repeat(32))).status(), 200);

    const notice = alice.page.waitForResponse(isSend);
    await choose(alice, path.join(directory, 'policy-denied.zip'));
    const denied = await (await notice).json();
    const blocked = row(bob, 'policy-denied.zip');
    await blocked.getByRole('button', {name: 'Blocked by policy'}).waitFor();
    assert.equal((await bob.context.request.get(base + '/api/download/' + denied.id)).status(), 403);

    const tallNotice = bob.page.waitForResponse(isSend);
    await choose(bob, path.join(directory, 'tall.png'), 'Gallery');
    assert.equal((await tallNotice).status(), 200);
    const tall = row(alice, 'tall.png');
    await tall.getByAltText('tall.png').evaluate(image => image.decode());
    await sendText(alice, bob, 'Short text');
    await sendText(bob, alice, 'Another short text');
    for (const target of [tall, row(alice, 'Short text'), row(bob, 'Short text'),
      row(alice, 'Another short text'), row(bob, 'Another short text'),
      row(bob, 'Older demo.apk'), row(alice, 'Older demo.apk'), blocked]) {
      const dims = await target.evaluate(element => {
        const rect = name => element.querySelector(name).getBoundingClientRect();
        const {top, height} = rect('.message-bubble');
        const actions = rect('.message-actions');
        return {offset: Math.abs(top + height / 2 - (actions.top + actions.height / 2)),
          button: rect('.side-action').width};
      });
      assert.ok(dims.offset < 2, JSON.stringify(dims));
      assert.ok(dims.button >= 35);
    }

    await input(alice).fill('A B');
    await input(alice).evaluate(element => element.setSelectionRange(2, 2));
    const toggle = alice.page.getByRole('button', {name: 'Emoji', exact: true});
    const panel = alice.page.getByRole('dialog', {name: 'Emoji and GIF picker'});
    await toggle.click();
    await panel.getByRole('searchbox', {name: 'Search emoji'}).fill('coffee');
    await panel.getByRole('button', {name: 'hot beverage'}).click();
    assert.equal(await input(alice).inputValue(), 'A ☕️B');
    await toggle.click();
    await panel.getByRole('tab', {name: 'GIF'}).click();
    await panel.getByRole('button', {name: 'Celebrate'}).waitFor();
    const search = panel.getByRole('searchbox', {name: 'Search GIFs'});
    await search.fill('greeting');
    await alice.page.waitForResponse(response => decodeURIComponent(new URL(response.url()).pathname) === alice.messagesPath);
    assert.equal(await search.inputValue(), 'greeting');
    await panel.getByRole('button', {name: 'Wave'}).click();
    await panel.getByText('Send Wave to this chat?').waitFor();
    const before = alice.requests.length;
    await panel.getByRole('button', {name: 'Cancel', exact: true}).click();
    assert.equal(alice.requests.length, before);
    await panel.getByRole('button', {name: 'Wave'}).click();
    const gifUpload = alice.page.waitForResponse(isSend);
    await panel.getByRole('button', {name: 'Send GIF'}).click();
    assert.equal((await gifUpload).status(), 200);
    await bubble(alice, 'wave.gif').getByText('Sent', {exact: true}).waitFor();
    assert.equal(alice.requests.length, before + 1);
    assert.equal(await input(alice).inputValue(), 'A ☕️B');
    const inline = bubble(bob, 'wave.gif').getByAltText('wave.gif');
    await inline.waitFor();
    await inline.evaluate(image => image.decode());
    const pictures = new Set();
    for (let index = 0; index < 10 && pictures.size < 2; index++) {
      pictures.add(digest(await inline.screenshot()));
      if (pictures.size < 2) await bob.page.waitForTimeout(110);
    }
    assert.ok(pictures.size > 1, 'The receiving browser painted distinct GIF frames');
    assert.equal(await row(bob, 'wave.gif').locator('.security-action:visible, .security-scan').count(), 0);

    await toggle.click();
    await panel.getByRole('tab', {name: 'Emoji'}).click();
    await panel.getByRole('searchbox', {name: 'Search emoji'}).fill('');
    await panel.getByRole('button', {name: 'Recent', exact: true}).click();
    await panel.getByRole('button', {name: 'hot beverage'}).waitFor();
    await alice.page.keyboard.press('Escape');
    assert.equal(await toggle.evaluate(element => document.activeElement === element), true);
    await alice.page.reload();
    await toggle.click();
    await panel.getByRole('button', {name: 'Recent', exact: true}).click();
    await panel.getByRole('button', {name: 'hot beverage'}).waitFor();
    await alice.page.keyboard.press('Escape');

    await bob.page.setViewportSize({width: 390, height: 640});
    await bob.page.getByRole('button', {name: 'Emoji', exact: true}).tap();
    await bob.page.getByRole('tab', {name: 'GIF'}).tap();
    const mobilePicker = bob.page.getByRole('dialog', {name: 'Emoji and GIF picker'});
    const box = await mobilePicker.boundingBox();
    assert.ok(box.x >= 0 && box.x + box.width <= 390);
    assert.ok(await row(bob, 'wave.gif').locator('.side-action').first().evaluate(element => element.offsetWidth >= 39));
    assert.deepEqual([...alice.errors, ...bob.errors], []);
    console.log('Recovered APK 200, missing 403, durable ZIP 200, blocked ZIP 403. Side actions centered in both directions; emoji draft, recents, picker polling and confirmed animated GIF delivery verified.');
  } finally {
    await browser?.close();
    const child = flask.child;
    if (child.pid && child.exitCode === null && child.signalCode === null) {
      const exited = once(child, 'exit');
      child.kill();
      await exited;
    }
    fs.rmSync(directory, {recursive: true, force: true});
  }
});

test('every incoming inspection row and configured composer catalog in both roles', {timeout: 200_000}, async () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'banksentry-inspection-coverage-'));
  const fixture = path.join(root, 'tests', 'fixtures', 'androguard-TestActivity.apk');
  const starter = path.join(root, 'static', 'gifs');
  const catalog = ['wave', 'celebrate', 'heart', 'laugh', 'wave', 'celebrate'].map((kind, index) => {
    const file = 'catalog-' + index + '.gif';
    fs.copyFileSync(path.join(starter, kind + '.gif'), path.join(directory, file));
    return {file, name: 'Demo ' + kind + ' ' + (index + 1), keywords: 'demo greeting ' + kind, attribution: 'BankSentry · CC0'};
  });
  fs.writeFileSync(path.join(directory, 'catalog.json'), JSON.stringify(catalog));
  const flask = launchServer(directory, fixture, false, true);
  let browser;
  try {
    const base = await flask.ready;
    browser = await chromium.launch({executablePath: process.env.BANKSENTRY_BROWSER_EXECUTABLE});
    const alice = await account(browser, base, 'alice', 'bob', {viewport: {width: 1220, height: 1050}});
    const bob = await account(browser, base, 'bob', 'alice', {viewport: {width: 1220, height: 1050}, hasTouch: true});
    const screenshots = process.env.BANKSENTRY_PICKER_SCREENSHOTS;
    const details = account => account.page.getByRole('dialog', {name: 'Security details'});
    const byId = (account, id) => account.page.locator(`.message-row[data-message-id="${id}"]`);
    async function file(sender, input) {
      const [reply] = await Promise.all([sender.page.waitForResponse(isSend), choose(sender, input)]);
      assert.equal(reply.status(), 200);
      return (await reply.json()).id;
    }
    async function link(sender, body) {
      await input(sender).fill(body);
      const [reply] = await Promise.all([sender.page.waitForResponse(isSend), input(sender).press('Enter')]);
      assert.equal(reply.status(), 200);
      return (await reply.json()).id;
    }
    async function iconAt(target, state) {
      const icon = target.getByRole('button', {name: state, exact: true});
      await icon.waitFor({timeout: 60_000});
      assert.equal(await icon.locator('.inspection-mark').textContent(), '!');
      const border = await icon.locator('.inspection-mark').evaluate(mark => {
        const style = getComputedStyle(mark);
        return [style.borderTopStyle, style.borderTopLeftRadius, mark.parentElement.previousElementSibling.getAttribute('aria-label')];
      });
      assert.deepEqual(border, ['solid', '50%', 'Forward']);
      return icon;
    }
    async function inspect(target, receiver, state, reason) {
      const icon = await iconAt(target, state);
      await icon.scrollIntoViewIfNeeded();
      await icon.click();
      await details(receiver).getByText(reason).first().waitFor();
      await receiver.page.keyboard.press('Escape');
    }

    const sentTo = new Map();
    for (const [sender, receiver, owner] of [[alice, bob, 'alice'], [bob, alice, 'bob']]) {
      const older = row(receiver, 'History-' + owner + '.apk');
      await iconAt(older, 'Allowed by policy');
      const fresh = await file(sender, {name: 'Fresh-' + owner + '.apk', mimeType: 'application/vnd.android.package-archive', buffer: fs.readFileSync(fixture)});
      await iconAt(byId(receiver, fresh), 'Checking');
      await iconAt(byId(receiver, fresh), 'Allowed by policy');
      const goodZip = await file(sender, path.join(directory, 'alice.zip'));
      const badZip = await file(sender, path.join(directory, 'policy-denied.zip'));
      const allowed = await link(sender, 'Read https://example.org/handbook');
      const flagged = await link(sender, 'Avoid https://bit.ly/bank/login/password/otp');
      const mixed = await link(sender, 'Both https://example.org/help and https://bit.ly/bank/login/password/otp');
      sentTo.set(sender, {older, receiver, fresh, goodZip, badZip, allowed, flagged, mixed});
      await receiver.page.bringToFront();
      await iconAt(byId(receiver, mixed), 'Blocked by policy');
      await inspect(older, receiver, 'Allowed by policy', /classifier score/);
      await inspect(byId(receiver, fresh), receiver, 'Allowed by policy', /classifier score/);
      await inspect(byId(receiver, goodZip), receiver, 'Allowed by policy', /inspected.*files/i);
      await inspect(byId(receiver, badZip), receiver, 'Blocked by policy', /unsupported executable/i);
      await inspect(byId(receiver, allowed), receiver, 'Allowed by policy', /below the heuristic/);
      await inspect(byId(receiver, flagged), receiver, 'Blocked by policy', /reached the heuristic/);
      await inspect(row(receiver, 'Previously shared https://example.org/' + owner), receiver, 'Allowed by policy', /below the heuristic/);
      const mixedIcon = await iconAt(byId(receiver, mixed), 'Blocked by policy');
      await mixedIcon.focus();
      await mixedIcon.locator('.status-hint').waitFor();
      await mixedIcon.press('Enter');
      await details(receiver).locator('.security-detail').filter({hasText: 'https://example.org/help'}).getByText(/below the heuristic/).waitFor();
      await details(receiver).locator('.security-detail').filter({hasText: 'https://bit.ly/'}).getByText(/reached the heuristic/).waitFor();
      await receiver.page.keyboard.press('Escape');
      assert.equal(await byId(receiver, allowed).getByRole('link', {name: 'https://example.org/handbook'}).count(), 1);
      assert.equal(await byId(receiver, flagged).getByRole('link').count(), 0);
      assert.equal((await receiver.context.request.get(base + '/api/download/' + badZip)).status(), 403);
      assert.equal((await receiver.context.request.get(base + '/api/download/' + goodZip)).status(), 200);
      assert.equal((await sender.context.request.get(base + '/api/download/' + fresh)).status(), 404);
      await receiver.page.reload();
      for (const [id, state] of [[fresh, 'Allowed by policy'], [goodZip, 'Allowed by policy'], [badZip, 'Blocked by policy'],
        [allowed, 'Allowed by policy'], [flagged, 'Blocked by policy'], [mixed, 'Blocked by policy']]) {
        await iconAt(byId(receiver, id), state);
        assert.equal(await byId(sender, id).locator('.security-action:visible').count(), 0);
        const sent = (await messages(base, sender)).find(item => item.id === id);
        assert.equal(sent.attachment.status, 'sent');
        for (const field of ['scan', 'download_url', 'audit_url', 'parts']) assert.ok(!(field in sent.attachment));
      }
      await iconAt(older, 'Allowed by policy');
      assert.equal(await receiver.page.locator('.row-incoming .security-action:visible').count(), 8);
      if (screenshots && receiver === bob) {
        await receiver.page.locator('#messageStream').evaluate(element => {element.scrollTop = 0;});
        await receiver.page.screenshot({path: path.join(screenshots, 'inspection-coverage.png')});
      }
    }
    for (const receiver of [alice, bob]) {
      const original = sentTo.get(receiver === alice ? bob : alice);
      await byId(receiver, original.fresh).getByRole('button', {name: 'Forward'}).click();
      const [response] = await Promise.all([
        receiver.page.waitForResponse(reply => reply.url().includes('/api/message-actions/') && reply.status() === 201),
        receiver.page.getByRole('button', {name: 'Send forward'}).click(),
      ]);
      const forwarded = (await response.json()).id;
      assert.notEqual(forwarded, original.fresh);
      const destination = receiver === alice ? bob : alice;
      await inspect(byId(destination, forwarded), destination, 'Allowed by policy', /classifier score/);
    }

    const picker = alice.page.getByRole('dialog', {name: 'Emoji and GIF picker'});
    await input(alice).fill('A B');
    await input(alice).evaluate(element => element.setSelectionRange(2, 2));
    await alice.page.getByRole('button', {name: 'Emoji', exact: true}).click();
    await picker.getByRole('button', {name: 'smiling face with smiling eyes', exact: true}).waitFor();
    assert.ok(await picker.evaluate(panel => {
      const right = panel.getBoundingClientRect().right;
      return ['#pickerSearch', '#pickerResults', '#emojiCategories'].every(
        selector => panel.querySelector(selector).getBoundingClientRect().right <= right);
    }));
    if (screenshots) await alice.page.screenshot({path: path.join(screenshots, 'emoji-grid.png')});
    await picker.getByRole('searchbox', {name: 'Search emoji'}).fill('greetings');
    await picker.getByLabel('Skin tone').selectOption('5');
    await picker.getByRole('button', {name: 'waving hand: dark skin tone', exact: true}).click();
    assert.equal(await input(alice).inputValue(), 'A 👋🏿B');
    await alice.page.getByRole('button', {name: 'Emoji', exact: true}).click();
    await picker.getByRole('tab', {name: 'GIF'}).click();
    await picker.getByRole('searchbox', {name: 'Search GIFs'}).fill('greeting');
    await picker.getByRole('button', {name: 'Load more'}).click();
    await picker.getByRole('button', {name: 'Demo celebrate 6'}).waitFor();
    assert.equal(await picker.locator('[data-gif]').count(), 6);
    assert.equal((await picker.getByText('BankSentry · CC0').count()), 6);
    if (screenshots) {
      await picker.locator('#pickerResults').evaluate(element => {element.scrollTop = 0;});
      await alice.page.screenshot({path: path.join(screenshots, 'gif-results.png')});
    }
    await picker.getByRole('button', {name: 'Demo wave 1'}).click();
    await picker.getByAltText('Demo wave 1 preview').evaluate(image => image.decode());
    const [uploaded] = await Promise.all([
      alice.page.waitForResponse(isSend), picker.getByRole('button', {name: 'Send GIF'}).click(),
    ]);
    assert.equal(uploaded.status(), 200);
    const inline = byId(bob, (await uploaded.json()).id).getByAltText('catalog-0.gif');
    await inline.evaluate(image => image.decode());
    const frames = new Set();
    for (let index = 0; index < 8 && frames.size < 2; index++) {
      frames.add(digest(await inline.screenshot()));
      if (frames.size < 2) await bob.page.waitForTimeout(110);
    }
    assert.ok(frames.size > 1);
    assert.equal(await inline.locator('xpath=ancestor::div[contains(@class,"message-row")]').locator('.security-action:visible').count(), 0);
    assert.equal(await input(alice).inputValue(), 'A 👋🏿B');
    assert.deepEqual([...alice.errors, ...bob.errors], []);
    console.log('Eight independent inspection rows per role, both forwarded APKs, pending transitions, Emoji skin tone, and configured GIF search, pagination and animation verified.');
  } finally {
    await browser?.close();
    const child = flask.child;
    if (child.pid && child.exitCode === null && child.signalCode === null) {
      const exited = once(child, 'exit');
      child.kill();
      await exited;
    }
    fs.rmSync(directory, {recursive: true, force: true});
  }
});

async function stopTestServer(server) {
  const child = server.child;
  if (child.pid && child.exitCode === null && child.signalCode === null) {
    const exited = once(child, 'exit');
    child.kill();
    await exited;
  }
}

test('visible sign-in and account creation recover across rotation, sign-out, and restart', {timeout: 220_000}, async () => {
  const main = fs.mkdtempSync(path.join(os.tmpdir(), 'banksentry-forms-main-'));
  const other = fs.mkdtempSync(path.join(os.tmpdir(), 'banksentry-forms-second-'));
  const fixture = path.join(root, 'tests', 'fixtures', 'androguard-TestActivity.apk');
  let first = launchServer(main, fixture);
  const second = launchServer(other, fixture);
  let browser;
  try {
    const base = await first.ready;
    const peer = await second.ready;
    const evidence = process.env.BANKSENTRY_FORM_SCREENSHOTS;
    browser = await chromium.launch({executablePath: process.env.BANKSENTRY_BROWSER_EXECUTABLE});
    async function context() {
      const ctx = await browser.newContext();
      await ctx.route('**/*', route => [base, peer].some(origin => route.request().url().startsWith(origin + '/')) ? route.continue() : route.abort());
      return ctx;
    }
    async function open(ctx, origin = base) {
      const tab = await ctx.newPage();
      const ready = tab.waitForResponse(r => r.url() === origin + '/api/auth/form-token' && r.ok());
      await tab.goto(origin);
      await ready;
      await tab.getByRole('button', {name: 'Sign in', exact: true}).waitFor();
      return tab;
    }
    async function verifyLinks(tab) {
      const create = tab.getByRole('link', {name: 'Create account'});
      const pair = tab.getByRole('link', {name: 'Link a device with QR'});
      for (const width of [1100, 375]) {
        await tab.setViewportSize({width, height: 720});
        const one = await create.boundingBox();
        const two = await pair.boundingBox();
        assert.ok(two.y > one.y + one.height + 4);
        await create.focus();
        await tab.keyboard.press('Tab');
        assert.ok(await pair.evaluate(link => link === document.activeElement));
      }
      if (evidence) await tab.locator('.auth-links').screenshot({path: path.join(evidence, 'sign-in-links.png')});
      await tab.setViewportSize({width: 1100, height: 720});
    }
    async function postFrom(tab, endpoint, button, expected) {
      const seen = [];
      const matches = r => new URL(r.url()).pathname === '/api/auth/' + endpoint && r.request().method() === 'POST';
      const record = r => { if (matches(r)) seen.push(r.status()); };
      tab.on('response', record);
      try {
        const awaited = tab.waitForResponse(r => matches(r) && r.status() === expected.at(-1), {timeout: 40_000});
        await button.click();
        await awaited;
        assert.deepEqual(seen, expected);
      } finally {
        tab.off('response', record);
      }
    }
    async function signIn(tab, expected, user = 'Bob', wrong = false) {
      if (user === 'Bob') await tab.getByRole('button', {name: 'Use Bob'}).click();
      if (wrong) await tab.locator('#loginPassword').fill('fictional incorrect password');
      else if (user !== 'Bob') await tab.locator('#loginPassword').fill('fictional account test passphrase');
      await postFrom(tab, 'login', tab.getByRole('button', {name: 'Sign in', exact: true}), expected);
      if (expected.at(-1) === 200) await tab.locator('#accountName').getByText(user, {exact: true}).waitFor();
    }
    async function signOut(tab) {
      await tab.locator('#accountButton').click();
      await tab.getByRole('button', {name: 'Sign out', exact: true}).click();
      await tab.getByRole('button', {name: 'Use Bob'}).waitFor();
    }
    async function prepareRegister(tab, username, name) {
      await tab.getByRole('link', {name: 'Create account'}).click();
      const form = tab.getByRole('dialog', {name: 'Create account'});
      await form.getByLabel('Display name').fill(name);
      await form.getByLabel('Username').fill(username);
      await form.getByLabel('Password', {exact: true}).fill('fictional account test passphrase');
      return form.getByRole('button', {name: 'Create account', exact: true});
    }
    async function finishRegister(tab, submit, expected) {
      await postFrom(tab, 'register', submit, expected);
      await tab.getByText('Account created. Sign in with your new username.', {exact: true}).waitFor();
    }

    const shared = await context();
    const live = await open(shared);
    const stale = await open(shared);
    const registerTab = await open(shared);
    const registerButton = await prepareRegister(registerTab, 'shared-form-account', 'Shared Form Demo');
    await verifyLinks(live);
    await open(shared, peer);
    if (process.env.BANKSENTRY_CHECK_LEGACY_PORTS === '1') {
      for (const port of [5000, 5001]) {
        const response = await shared.request.get('http://127.0.0.1:' + port + '/api/session');
        assert.equal(response.status(), 200);
      }
    }
    await signIn(live, [200]);
    await live.locator('#conversationHeader').getByText('Alice', {exact: true}).waitFor();
    if (evidence) await live.screenshot({path: path.join(evidence, 'bob-chat.png')});

    await signIn(stale, [200]);
    await signOut(stale);
    await signIn(stale, [200]);
    await signOut(stale);
    await finishRegister(registerTab, registerButton, [201]);
    await signIn(registerTab, [200], 'Shared Form Demo');

    const clean = await open(await context());
    const cleanRegister = await prepareRegister(clean, 'fresh-form-account', 'New Account Demo');
    await finishRegister(clean, cleanRegister, [201]);
    await signIn(clean, [200], 'New Account Demo');
    await clean.getByRole('button', {name: 'Start conversation', exact: true}).click();
    await clean.getByLabel('Contact username').fill('bob');
    await clean.getByRole('button', {name: 'Open chat'}).click();
    await clean.locator('#conversationHeader').getByText('Bob', {exact: true}).waitFor();
    if (evidence) await clean.screenshot({path: path.join(evidence, 'new-account-chat.png')});

    const oldLogin = await open(await context());
    const oldRegister = await open(await context());
    const oldRegisterButton = await prepareRegister(oldRegister, 'restart-form-account', 'Restart Form Demo');
    await stopTestServer(first);
    first = launchServer(main, fixture, false, false, {port: new URL(base).port});
    assert.equal(await first.ready, base);
    await signIn(oldLogin, [403, 200]);
    await finishRegister(oldRegister, oldRegisterButton, [403, 201]);
    await signIn(oldRegister, [200], 'Restart Form Demo');
    await signOut(oldRegister);
    const duplicate = await prepareRegister(oldRegister, 'restart-form-account', 'Duplicate Check');
    await postFrom(oldRegister, 'register', duplicate, [409]);
    await oldRegister.getByText('That username is already taken.', {exact: true}).waitFor();

    const denied = await open(await context());
    await signIn(denied, [401], 'Bob', true);
    await denied.getByText('Invalid account credentials.', {exact: true}).waitFor();
    let forced = 0;
    await denied.route('**/api/auth/login', route => {
      forced++;
      return route.fulfill({status: 403, json: {code: 'stale_csrf', error: 'The form session changed.'}});
    });
    await denied.getByRole('button', {name: 'Use Bob'}).click();
    await denied.getByRole('button', {name: 'Sign in', exact: true}).click();
    await denied.getByText('Your form session changed. Reload this page and try again.', {exact: true}).waitFor();
    assert.equal(forced, 2);
    console.log('Visible Bob and three test-account flows passed, including rotation, sign-out, restart, bad password, duplicate username and a bounded retry. Links stayed separate on desktop and narrow layouts.');
  } finally {
    await browser?.close();
    await stopTestServer(first);
    await stopTestServer(second);
    for (const dir of [main, other]) fs.rmSync(dir, {recursive: true, force: true});
  }
});

test('controlled KLIPY feed searches, paginates, previews and sends with a labeled local fallback', {timeout: 155_000}, async () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'banksentry-provider-'));
  const fixture = path.join(root, 'tests', 'fixtures', 'androguard-TestActivity.apk');
  const flask = launchServer(directory, fixture, false, false, {provider: true});
  const media = fs.readFileSync(path.join(root, 'static', 'gifs', 'wave.gif'));
  let browser;
  try {
    const base = await flask.ready;
    browser = await chromium.launch({executablePath: process.env.BANKSENTRY_BROWSER_EXECUTABLE});
    const alice = await account(browser, base, 'alice', 'bob');
    const bob = await account(browser, base, 'bob', 'alice');
    const requested = [];
    const renditions = [];
    await alice.context.route('https://static.klipy.com/ii/banksentry-controlled/**', route => {
      renditions.push(new URL(route.request().url()).pathname);
      return route.fulfill({status: 200, contentType: 'image/gif', headers: {'Access-Control-Allow-Origin': '*'}, body: media});
    });
    alice.page.on('request', request => {
      const url = new URL(request.url());
      if (url.pathname === '/api/gifs') requested.push(url.searchParams.get('q'));
    });
    await alice.page.route('**/api/gifs?**', async route => {
      const response = await route.fetch();
      assert.ok(!(await response.text()).includes('private-test-provider-key'));
      await route.fulfill({response});
    });
    await input(alice).fill('Keep this draft');
    await alice.page.getByRole('button', {name: 'Emoji', exact: true}).click();
    const panel = alice.page.getByRole('dialog', {name: 'Emoji and GIF picker'});
    await panel.getByRole('button', {name: 'smiling face with smiling eyes', exact: true}).waitFor();
    assert.equal(requested.length, 0);
    await panel.getByRole('tab', {name: 'GIF'}).click();
    await panel.getByRole('button', {name: 'Trending wave', exact: true}).waitFor();
    assert.equal(await panel.locator('#gifSource').textContent(), 'Powered by KLIPY');
    assert.deepEqual(requested, ['']);
    const search = panel.getByRole('searchbox', {name: 'Search GIFs'});
    await search.fill('nothing here');
    await panel.getByText('No GIFs matched this search.', {exact: true}).waitFor();
    assert.equal(await panel.getByRole('button', {name: 'Load more'}).isVisible(), false);
    await search.fill('wave');
    await panel.getByRole('button', {name: 'Search wave page 1', exact: true}).waitFor();
    await panel.getByRole('button', {name: 'Load more'}).click();
    await panel.getByRole('button', {name: 'Search wave page 2', exact: true}).click();
    await panel.getByAltText('Search wave page 2 preview').evaluate(image => image.decode());
    const uploaded = alice.page.waitForResponse(isSend);
    await panel.getByRole('button', {name: 'Send GIF'}).click();
    const response = await uploaded;
    assert.equal(response.status(), 200);
    assert.equal(await input(alice).inputValue(), 'Keep this draft');
    const inline = bubble(bob, 'controlled-2-0.gif').getByAltText('controlled-2-0.gif');
    await inline.evaluate(image => image.decode());
    const checks = new Set();
    for (let i = 0; i < 8 && checks.size < 2; i++) {
      checks.add(digest(await inline.screenshot()));
      if (checks.size < 2) await bob.page.waitForTimeout(110);
    }
    assert.ok(checks.size > 1);
    assert.ok(renditions.some(name => name.endsWith('-preview.gif')) && renditions.some(name => name.endsWith('/controlled-2-0.gif')));
    const id = (await response.json()).id;
    const download = await bob.context.request.get(base + '/api/download/' + id);
    assert.equal(download.status(), 200);
    assert.deepEqual(await download.body(), media);

    await alice.page.getByRole('button', {name: 'Emoji', exact: true}).click();
    await search.fill('unavailable');
    await panel.getByText('KLIPY is unavailable. Showing the local collection.', {exact: true}).waitFor();
    assert.equal(await panel.locator('#gifSource').textContent(), 'Local collection');
    await search.fill('greeting');
    await panel.getByRole('button', {name: 'Wave', exact: true}).waitFor();
    assert.equal(await panel.getByRole('button', {name: 'KLIPY feed', exact: true}).isVisible(), true);
    assert.deepEqual([...alice.errors, ...bob.errors], []);
    console.log('Controlled trending, empty results, search, paging, provider media, animated receipt, and labeled local recovery verified.');
  } finally {
    await browser?.close();
    await stopTestServer(flask);
    fs.rmSync(directory, {recursive: true, force: true});
  }
});

test('bundled happy GIF search and clear-search work without a provider key', {timeout: 120_000}, async () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'banksentry-happy-'));
  const fixture = path.join(root, 'tests', 'fixtures', 'androguard-TestActivity.apk');
  const flask = launchServer(directory, fixture);
  let browser;
  try {
    const base = await flask.ready;
    browser = await chromium.launch({executablePath: process.env.BANKSENTRY_BROWSER_EXECUTABLE});
    const alice = await account(browser, base, 'alice', 'bob');
    const bob = await account(browser, base, 'bob', 'alice');
    await input(alice).fill('Keep this draft');
    await alice.page.getByRole('button', {name: 'Emoji', exact: true}).click();
    const panel = alice.page.getByRole('dialog', {name: 'Emoji and GIF picker'});
    await panel.getByRole('tab', {name: 'GIF'}).click();
    await panel.getByRole('button', {name: 'Sad tear'}).waitFor();
    const search = panel.getByRole('searchbox', {name: 'Search GIFs'});
    await search.fill('no results example');
    await panel.getByRole('button', {name: 'Clear search'}).click();
    await panel.getByRole('button', {name: 'Thank you'}).waitFor();
    assert.equal(await search.inputValue(), '');
    await search.fill('happy');
    await panel.getByRole('button', {name: 'Thank you'}).waitFor({state: 'hidden'});
    const happy = panel.getByRole('button', {name: 'Happy bounce'});
    await happy.locator('img').evaluate(img => img.decode());
    assert.ok(await panel.locator('[data-gif]').count() >= 2);
    assert.equal(await panel.locator('#gifSource').textContent(), 'Local collection');
    const evidence = process.env.BANKSENTRY_FORM_SCREENSHOTS;
    if (evidence) await alice.page.screenshot({path: path.join(evidence, 'happy-local-results.png')});
    await happy.click();
    const reply = alice.page.waitForResponse(isSend);
    await panel.getByRole('button', {name: 'Send GIF'}).click();
    assert.equal((await reply).status(), 200);
    assert.equal(await input(alice).inputValue(), 'Keep this draft');
    const received = bubble(bob, 'happy.gif').getByAltText('happy.gif');
    await received.evaluate(img => img.decode());
    const frames = new Set();
    for (let i = 0; i < 8 && frames.size < 2; i++) {
      frames.add(digest(await received.screenshot()));
      if (frames.size < 2) await bob.page.waitForTimeout(110);
    }
    assert.ok(frames.size > 1);
    console.log('Keyless happy search, clear-search, confirmation, preserved draft, and animated recipient frames passed.');
  } finally {
    await browser?.close();
    await stopTestServer(flask);
    fs.rmSync(directory, {recursive: true, force: true});
  }
});
