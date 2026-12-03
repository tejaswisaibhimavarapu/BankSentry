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

function launchServer(directory, slowFile) {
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

async function account(browser, base, username, peer) {
  const context = await browser.newContext();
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
  has: account.page.getByText(text, {exact: true}),
});
const input = account => account.page.getByRole('textbox', {name: 'Write a message'});

async function choose(account, file) {
  await account.page.getByRole('button', {name: 'Attach', exact: true}).click();
  const chooser = account.page.waitForEvent('filechooser');
  await account.page.getByRole('button', {name: 'File', exact: true}).click();
  await (await chooser).setFiles(file);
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
  await bubble(receiver, name).locator('.security-scan:not(.scan-pending)').waitFor({timeout: 40_000});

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
      await card.getByRole('button', {name: 'View decision log'}).click();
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
    await incoming.getByText('Allowed by policy', {exact: true}).waitFor();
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
