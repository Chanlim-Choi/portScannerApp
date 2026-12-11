'use strict';

// Everything shown here that comes from the network (device names, service
// names, models) is set with textContent, never as HTML.

const $ = (id) => document.getElementById(id);

const KIND_ICONS = {
  thisDevice: '🖥️',
  appleTV: '📺',
  homePod: '🔊',
  phone: '📱',
  tablet: '📱',
  laptop: '💻',
  macMini: '🖥️',
  desktop: '🖥️',
  printer: '🖨️',
  tv: '📺',
  speaker: '🔊',
  smartHome: '🏠',
  appleDevice: '💻',
  computer: '🖥️',
  unknown: '🌐',
};

const state = {
  network: null,
  devices: new Map(),
  discover: null,
  scan: null,
  hosts: new Map(),
  openDevice: null,
  renderQueued: false,
};

function el(tag, options = {}, children = []) {
  const node = document.createElement(tag);
  if (options.className) node.className = options.className;
  if (options.text !== undefined) node.textContent = options.text;
  if (options.type) node.type = options.type;
  if (options.onClick) node.addEventListener('click', options.onClick);
  for (const child of children) {
    if (child !== null && child !== undefined) node.append(child);
  }
  return node;
}

function note(container, text, warning = false) {
  container.append(el('p', { text, className: warning ? 'warning' : '' }));
}

function seconds(since) {
  return ((performance.now() - since) / 1000).toFixed(1);
}

function saveSetting(key, value) {
  try {
    localStorage.setItem(key, value);
  } catch (error) {
    // Private browsing or storage turned off: settings just are not remembered.
  }
}

function loadSetting(key) {
  try {
    return localStorage.getItem(key);
  } catch (error) {
    return null;
  }
}

// --- Sign in ---------------------------------------------------------------

async function boot() {
  let loggedIn = false;
  try {
    const response = await fetch('/api/session', { cache: 'no-store' });
    loggedIn = (await response.json()).loggedIn === true;
  } catch (error) {
    $('login-error').textContent = 'Cannot reach the Mac. Is the server running?';
  }
  if (loggedIn) {
    showApp();
  } else {
    showLogin();
  }
}

function showLogin(message = '') {
  stopDiscover();
  stopScan();
  if ($('detail').open) closeDetail();
  $('app').hidden = true;
  $('login').hidden = false;
  $('login-error').textContent = message;
  $('password').focus();
}

// After a stream drops: if the sign-in expired or the password was changed,
// go back to the sign-in screen instead of just reporting a lost connection.
async function checkStillSignedIn() {
  try {
    const response = await fetch('/api/session', { cache: 'no-store' });
    const body = await response.json();
    if (body.loggedIn !== true) {
      showLogin('You were signed out. Sign in again.');
    }
  } catch (error) {
    // The Mac is unreachable; the lost-connection note already says so.
  }
}

function lostMessage(what, wasHidden) {
  return wasHidden
    ? `The ${what} stopped because the phone locked or you left the page. Keep the page open until it finishes.`
    : `The connection to the Mac was lost, so the ${what} stopped.`;
}

async function signIn(event) {
  event.preventDefault();
  const button = $('login-button');
  button.disabled = true;
  $('login-error').textContent = '';
  try {
    const response = await fetch('/api/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: $('password').value }),
    });
    if (response.ok) {
      $('password').value = '';
      showApp();
    } else {
      const body = await response.json().catch(() => ({}));
      $('login-error').textContent = body.error || 'Could not sign in.';
    }
  } catch (error) {
    $('login-error').textContent = 'Cannot reach the Mac.';
  } finally {
    button.disabled = false;
  }
}

async function signOut() {
  stopDiscover();
  stopScan();
  await fetch('/api/logout', { method: 'POST' }).catch(() => {});
  showLogin();
}

async function showApp() {
  $('login').hidden = true;
  $('app').hidden = false;
  selectTab(loadSetting('tab') === 'scan' ? 'scan' : 'devices');
  await loadNetwork();
}

async function loadNetwork() {
  try {
    const response = await fetch('/api/info', { cache: 'no-store' });
    if (response.status === 401) {
      showLogin();
      return;
    }
    const info = await response.json();
    if (!response.ok) {
      $('network-label').textContent = info.error || 'Unavailable';
      return;
    }
    state.network = info;
    $('network-label').textContent = info.cidr || 'No network';
    $('use-network').hidden = !info.cidr;
  } catch (error) {
    $('network-label').textContent = 'Cannot reach the Mac';
  }
}

// --- Tabs ------------------------------------------------------------------

function selectTab(name) {
  for (const tab of document.querySelectorAll('.tab')) {
    if (tab.dataset.tab === name) {
      tab.setAttribute('aria-current', 'page');
    } else {
      tab.removeAttribute('aria-current');
    }
  }
  $('devices-view').hidden = name !== 'devices';
  $('scan-view').hidden = name !== 'scan';
  saveSetting('tab', name);
  window.scrollTo(0, 0);
}

// --- Streams ---------------------------------------------------------------

// Opens a stream from the server. A dropped connection is reported once and
// never retried automatically, because a retry would start the scan again.
function openStream(url, onEvent, onEnd) {
  const source = new EventSource(url);
  let ended = false;
  // Locking the phone or switching apps usually drops the stream; remember
  // it so the message can say why the scan stopped.
  let wasHidden = document.hidden;
  const onVisibility = () => {
    if (document.hidden) wasHidden = true;
  };
  document.addEventListener('visibilitychange', onVisibility);
  const finish = (lost) => {
    if (ended) return;
    ended = true;
    source.close();
    document.removeEventListener('visibilitychange', onVisibility);
    onEnd(lost, wasHidden);
  };
  source.onmessage = (message) => {
    let event;
    try {
      event = JSON.parse(message.data);
    } catch (error) {
      return;
    }
    if (event.event === 'end') {
      finish(false);
    } else {
      onEvent(event);
    }
  };
  source.onerror = () => finish(true);
  return { stop: () => finish(false), isRunning: () => !ended };
}

// --- Devices ---------------------------------------------------------------

function startDiscover() {
  if (state.discover) {
    stopDiscover();
    return;
  }
  state.devices.clear();
  renderDevices();
  const notes = $('discover-notes');
  notes.replaceChildren();
  const started = performance.now();
  let pingUnavailable = false;
  let denied = false;
  let failed = null;

  $('discover-progress').hidden = false;
  $('discover-bar').value = 0;
  $('discover-status').textContent = 'Starting…';
  setDiscoverButton(true);

  state.discover = openStream('/api/discover', (event) => {
    switch (event.event) {
      case 'network':
        $('network-label').textContent = event.cidr;
        if (event.wide) {
          note(notes, "The Mac's network has more than 4,096 addresses, so only the 256 around the Mac are searched.");
        }
        break;
      case 'status':
        $('discover-status').textContent = event.text;
        break;
      case 'progress':
        $('discover-bar').value = event.value;
        break;
      case 'device':
        state.devices.set(event.device.address, event.device);
        queueRender();
        break;
      case 'pingUnavailable':
        pingUnavailable = true;
        break;
      case 'permissionDenied':
        denied = true;
        break;
      case 'error':
        failed = event.message;
        break;
      default:
        break;
    }
  }, (lost, wasHidden) => {
    const stopped = lost || state.discover === null;
    state.discover = null;
    $('discover-progress').hidden = true;
    setDiscoverButton(false);
    renderDevices();
    const count = state.devices.size;
    if (failed) {
      note(notes, failed, true);
    } else {
      const verb = stopped ? 'Stopped after' : 'Finished in';
      note(notes, `${verb} ${seconds(started)} s: ${count} ${count === 1 ? 'device' : 'devices'} found.`);
    }
    if (lost) {
      note(notes, lostMessage('search', wasHidden), true);
      checkStillSignedIn();
    }
    if (pingUnavailable) note(notes, 'Ping was not available, so devices were found with TCP and Bonjour only.');
    if (denied) note(notes, 'The Mac blocked access to the local network for the scanner.', true);
  });
}

function stopDiscover() {
  if (state.discover) {
    const stream = state.discover;
    state.discover = null;
    stream.stop();
  }
}

function setDiscoverButton(running) {
  const button = $('discover-button');
  button.textContent = running ? 'Stop' : 'Find devices';
  button.classList.toggle('destructive', running);
}

function queueRender() {
  if (state.renderQueued) return;
  state.renderQueued = true;
  requestAnimationFrame(() => {
    state.renderQueued = false;
    renderDevices();
    if (state.openDevice) renderDetail(state.openDevice);
  });
}

function sortedDevices() {
  return [...state.devices.values()].sort((a, b) => a.sortKey - b.sortKey);
}

function renderDevices() {
  const list = $('device-list');
  const devices = sortedDevices();
  list.hidden = devices.length === 0;
  $('device-count').hidden = devices.length === 0;
  $('device-count').textContent = devices.length === 1 ? '1 device' : `${devices.length} devices`;
  list.replaceChildren(...devices.map((device) => {
    const row = el('button', { className: 'device', type: 'button', onClick: () => openDetail(device.address) }, [
      el('span', { className: 'device-icon', text: KIND_ICONS[device.kind] || KIND_ICONS.unknown }),
      el('span', { className: 'device-text' }, [
        el('span', { className: 'device-title', text: device.title }),
        el('span', { className: 'device-subtitle', text: device.subtitle }),
      ]),
      el('span', { className: 'chevron', text: '›' }),
    ]);
    return el('li', {}, [row]);
  }));
}

// --- Device sheet ----------------------------------------------------------

function openDetail(address) {
  state.openDevice = address;
  renderDetail(address);
  const dialog = $('detail');
  if (!dialog.open) dialog.showModal();
}

function closeDetail() {
  state.openDevice = null;
  $('detail').close();
}

function infoRow(label, value) {
  return el('div', { className: 'row' }, [el('span', { text: label }), el('span', { className: 'value', text: value })]);
}

function renderDetail(address) {
  const device = state.devices.get(address);
  if (!device) return;
  $('detail-title').textContent = device.title;
  const body = $('detail-body');

  const info = el('div', { className: 'group' }, [infoRow('Address', device.address)]);
  if (device.hostName) info.append(infoRow('Host name', device.hostName));
  if (device.model) {
    const model = device.modelDescription && device.modelDescription !== device.model
      ? `${device.modelDescription} (${device.model})`
      : device.model;
    info.append(infoRow('Model', model));
  }
  if (device.latencyMs !== null && device.latencyMs !== undefined) {
    info.append(infoRow('Response time', device.latencyMs < 1 ? '<1 ms' : `${Math.round(device.latencyMs)} ms`));
  }
  info.append(infoRow('Found by', device.methods.join(', ')));

  const scanButton = (label, preset) => el('button', {
    className: 'row action',
    type: 'button',
    text: label,
    onClick: () => {
      closeDetail();
      selectTab('scan');
      stopScan();
      $('targets').value = device.address;
      $('preset').value = preset;
      $('custom-row').hidden = true;
      startScan();
    },
  });
  const scans = el('div', { className: 'group' }, [
    scanButton('Quick scan (top 100 ports)', 'quick'),
    scanButton('Standard scan (top 1000 ports)', 'standard'),
    scanButton('All ports (1-65535)', 'all'),
  ]);

  const parts = [info, el('h2', { className: 'group-title', text: 'Scan this device' }), scans];
  if (device.services.length > 0) {
    parts.push(el('h2', { className: 'group-title', text: 'Bonjour services' }));
    parts.push(el('div', { className: 'group' }, device.services.map((service) => el('div', { className: 'row stack' }, [
      el('span', { className: 'service-name', text: service.title }),
      el('span', { className: 'service-detail', text: service.detail }),
    ]))));
  }
  body.replaceChildren(...parts);
}

// --- Port scan -------------------------------------------------------------

// The button toggles between Start and Stop.
function toggleScan() {
  if (state.scan) {
    stopScan();
  } else {
    startScan();
  }
}

// Return / Go in a field starts the scan, replacing one that is running.
function startScan(event) {
  if (event) event.preventDefault();
  stopScan();
  const notes = $('scan-notes');
  const targets = $('targets').value.trim();
  if (!targets) {
    notes.replaceChildren();
    note(notes, 'Enter an IP address, host name, range or network block.', true);
    return;
  }
  $('targets').blur();
  const preset = $('preset').value;
  const params = new URLSearchParams({
    targets,
    ports: preset === 'custom' ? $('custom-ports').value.trim() : preset,
    timing: $('timing').value,
    skip: $('skip').checked ? '1' : '0',
  });

  notes.replaceChildren();
  state.hosts.clear();
  $('scan-results').replaceChildren();
  $('scan-progress').hidden = false;
  $('scan-bar').value = 0;
  $('scan-status').textContent = 'Starting…';
  setScanButton(true);

  const started = performance.now();
  let failed = null;
  let denied = false;
  let discovered = null;
  const unresolved = [];

  state.scan = openStream(`/api/scan?${params}`, (event) => {
    switch (event.event) {
      case 'status':
        $('scan-status').textContent = event.text;
        break;
      case 'progress':
        $('scan-bar').value = event.value;
        break;
      case 'unresolved':
        unresolved.push(event.name);
        break;
      case 'discovered':
        discovered = event;
        break;
      case 'hostStarted':
        addHost(event);
        break;
      case 'port':
        addPort(event);
        break;
      case 'hostFinished':
        finishHost(event);
        break;
      case 'permissionDenied':
        denied = true;
        break;
      case 'error':
        failed = event.message;
        break;
      default:
        break;
    }
  }, (lost, wasHidden) => {
    const stopped = lost || state.scan === null;
    state.scan = null;
    $('scan-progress').hidden = true;
    setScanButton(false);
    for (const host of state.hosts.values()) {
      if (!host.finished) markStopped(host);
    }
    if (failed) {
      note(notes, failed, true);
      return;
    }
    let open = 0;
    let answered = false;
    for (const host of state.hosts.values()) {
      open += host.open;
      answered = answered || host.open > 0 || host.closed > 0;
    }
    const hostCount = state.hosts.size;
    const verb = stopped ? 'Stopped after' : 'Finished in';
    note(notes, `${verb} ${seconds(started)} s: ${hostCount} ${hostCount === 1 ? 'host' : 'hosts'}, ${open} open ${open === 1 ? 'port' : 'ports'}.`);
    if (lost) {
      note(notes, lostMessage('scan', wasHidden), true);
      checkStillSignedIn();
    }
    for (const name of unresolved) note(notes, `Could not resolve ${name}.`);
    if (discovered) {
      note(notes, discovered.up === discovered.total
        ? `All ${discovered.total} addresses answered.`
        : `${discovered.up} of ${discovered.total} addresses answered; the rest were skipped. Turn on Skip host discovery to scan them anyway.`);
    }
    if (denied) note(notes, 'The Mac blocked access to the local network for the scanner.', true);
    if (!stopped && !answered && !denied && hostCount > 0) {
      note(notes, discovered && discovered.up > 0
        ? 'The hosts are up, but none of the chosen ports answered.'
        : 'Nothing answered. The devices may be offline or firewalled.');
    }
  });
}

function stopScan() {
  if (state.scan) {
    const stream = state.scan;
    state.scan = null;
    stream.stop();
  }
}

function setScanButton(running) {
  const button = $('scan-button');
  button.textContent = running ? 'Stop' : 'Start scan';
  button.classList.toggle('destructive', running);
}

function addHost(event) {
  const title = event.label === event.address ? event.address : `${event.label} (${event.address})`;
  const list = el('div', { className: 'group' }, [el('div', { className: 'row muted', text: 'Scanning…' })]);
  const footer = el('p', { className: 'group-footer' });
  const section = el('section', {}, [el('h2', { className: 'group-title host-title', text: title }), list, footer]);
  $('scan-results').append(section);
  state.hosts.set(event.id, { list, footer, ports: [], open: 0, closed: 0, finished: false });
}

function addPort(event) {
  const host = state.hosts.get(event.hostID);
  if (!host) return;
  if (host.ports.length === 0) host.list.replaceChildren();
  if (event.state === 'open') host.open += 1;
  const row = el('div', { className: 'row port-row' }, [
    el('span', { className: 'port-number', text: `${event.port}/tcp` }),
    el('span', { className: 'port-service', text: event.service }),
    el('span', { className: `state state-${event.state}`, text: event.state }),
  ]);
  // Results arrive out of order; keep them sorted by port.
  let index = host.ports.findIndex((port) => port > event.port);
  if (index === -1) index = host.ports.length;
  host.ports.splice(index, 0, event.port);
  host.list.insertBefore(row, host.list.children[index] || null);
}

function finishHost(event) {
  const host = state.hosts.get(event.id);
  if (!host) return;
  host.finished = true;
  host.closed = event.closed;
  if (host.ports.length === 0) {
    host.list.replaceChildren(el('div', { className: 'row muted', text: 'No open ports' }));
  }
  host.footer.textContent = `${event.closed} closed, ${event.filtered} filtered`;
}

function markStopped(host) {
  if (host.ports.length === 0) {
    host.list.replaceChildren(el('div', { className: 'row muted', text: 'No open ports found before the scan stopped' }));
  }
  host.footer.textContent = 'Stopped before this host was finished.';
}

// --- Wiring ----------------------------------------------------------------

function restoreScanOptions() {
  for (const id of ['preset', 'timing']) {
    const value = loadSetting(id);
    if (value && [...$(id).options].some((option) => option.value === value)) {
      $(id).value = value;
    }
  }
  const ports = loadSetting('custom-ports');
  if (ports) $('custom-ports').value = ports;
  $('custom-row').hidden = $('preset').value !== 'custom';
}

document.addEventListener('DOMContentLoaded', () => {
  $('login-form').addEventListener('submit', signIn);
  $('logout').addEventListener('click', signOut);
  $('discover-button').addEventListener('click', startDiscover);
  $('scan-form').addEventListener('submit', startScan);
  $('scan-button').addEventListener('click', toggleScan);
  for (const id of ['targets', 'custom-ports']) {
    $(id).addEventListener('keydown', (event) => {
      if (event.key === 'Enter') startScan(event);
    });
  }
  $('detail-close').addEventListener('click', closeDetail);
  $('detail').addEventListener('close', () => { state.openDevice = null; });
  // Tapping outside the sheet closes it.
  $('detail').addEventListener('click', (event) => {
    const box = $('detail').getBoundingClientRect();
    const inside = event.clientX >= box.left && event.clientX <= box.right
      && event.clientY >= box.top && event.clientY <= box.bottom;
    if (!inside) closeDetail();
  });
  $('use-network').addEventListener('click', () => {
    if (state.network && state.network.cidr) $('targets').value = state.network.cidr;
  });
  $('preset').addEventListener('change', () => {
    $('custom-row').hidden = $('preset').value !== 'custom';
    saveSetting('preset', $('preset').value);
  });
  $('timing').addEventListener('change', () => saveSetting('timing', $('timing').value));
  $('custom-ports').addEventListener('change', () => saveSetting('custom-ports', $('custom-ports').value));
  for (const tab of document.querySelectorAll('.tab')) {
    tab.addEventListener('click', () => selectTab(tab.dataset.tab));
  }
  restoreScanOptions();
  boot();
});
