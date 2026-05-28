const express = require('express');
const { execSync } = require('child_process');
const path = require('path');
const fs = require('fs');

const app = express();
const PORT = 9876;

app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

const FAVORITES_FILE = path.join(__dirname, 'favorites.json');

function readFavorites() {
  try {
    if (fs.existsSync(FAVORITES_FILE)) {
      return JSON.parse(fs.readFileSync(FAVORITES_FILE, 'utf8'));
    }
  } catch (e) {}
  return [];
}

function writeFavorites(favs) {
  fs.writeFileSync(FAVORITES_FILE, JSON.stringify(favs, null, 2));
}

function safeExec(cmd) {
  try {
    return execSync(cmd, { timeout: 5000, encoding: 'utf8' }).trim();
  } catch (e) {
    return '';
  }
}

function getListeningPorts() {
  const output = safeExec("lsof -i -P -n | grep LISTEN");
  if (!output) return [];

  const lines = output.split('\n').filter(l => l.trim());
  const seen = new Set();
  const results = [];

  for (const line of lines) {
    const parts = line.split(/\s+/);
    if (parts.length < 9) continue;

    const command = parts[0];
    const pid = parts[1];
    const user = parts[2];
    const fd = parts[3];
    const ipProto = parts[4];
    const device = parts[5];
    const sizeOff = parts[6];
    const node = parts[7];
    const name = parts[8];

    const match = name.match(/^(.+):(\d+)$/);
    if (!match) continue;

    const addr = match[1];
    const port = parseInt(match[2], 10);
    const key = `${port}-${pid}`;

    if (seen.has(key)) continue;
    seen.add(key);

    const proto = ipProto.includes('IPv6') ? 'IPv6' : 'IPv4';

    results.push({
      command,
      pid: parseInt(pid, 10),
      user,
      port,
      addr,
      proto,
      fd
    });
  }

  results.sort((a, b) => a.port - b.port);
  return results;
}

function getProcessInfo(pid) {
  const comm = safeExec(`ps -p ${pid} -o comm=`);
  const args = safeExec(`ps -p ${pid} -o args=`);
  const ppid = safeExec(`ps -p ${pid} -o ppid=`);
  const cpu = safeExec(`ps -p ${pid} -o %cpu=`);
  const mem = safeExec(`ps -p ${pid} -o %mem=`);
  const etime = safeExec(`ps -p ${pid} -o etime=`);

  return {
    command: comm,
    fullCommand: args,
    ppid: ppid ? parseInt(ppid.trim(), 10) : null,
    cpu: cpu ? cpu.trim() : '0',
    mem: mem ? mem.trim() : '0',
    elapsed: etime ? etime.trim() : ''
  };
}

function getSigningInfo(pid) {
  const comm = safeExec(`ps -p ${pid} -o comm=`);
  if (!comm) return { signed: false, error: 'Process not found' };

  const signingOutput = safeExec(`codesign -dvvv "${comm}" 2>&1`);
  if (!signingOutput) return { signed: false, path: comm, error: 'No signing info' };

  const info = { path: comm, signed: false };

  const authorityMatch = signingOutput.match(/Authority=(.+)/);
  const identifierMatch = signingOutput.match(/Identifier=(.+)/);
  const teamMatch = signingOutput.match(/TeamIdentifier=(.+)/);
  const flagsMatch = signingOutput.match(/Flags=(.+)/);

  if (authorityMatch) info.authority = authorityMatch[1].trim();
  if (identifierMatch) info.identifier = identifierMatch[1].trim();
  if (teamMatch) info.teamIdentifier = teamMatch[1].trim();
  if (flagsMatch) info.flags = flagsMatch[1].trim();

  if (signingOutput.includes('valid on disk') || signingOutput.includes('satisfies its Designated Requirement')) {
    info.signed = true;
  }

  if (signingOutput.includes('code object is not signed at all')) {
    info.signed = false;
    info.error = 'Not signed';
  }

  const runtimeMatch = signingOutput.match(/Runtime=(.+)/);
  if (runtimeMatch) info.runtime = runtimeMatch[1].trim();

  return info;
}

app.get('/api/ports', (req, res) => {
  const ports = getListeningPorts();
  const enriched = ports.map(p => {
    const procInfo = getProcessInfo(p.pid);
    return { ...p, ...procInfo };
  });
  res.json({ ports: enriched, timestamp: Date.now() });
});

app.get('/api/ports/:pid/signing', (req, res) => {
  const pid = parseInt(req.params.pid, 10);
  const signing = getSigningInfo(pid);
  res.json(signing);
});

app.post('/api/kill/:pid', (req, res) => {
  const pid = parseInt(req.params.pid, 10);
  const signal = req.body.signal || 'TERM';

  const result = safeExec(`kill -${signal} ${pid} 2>&1`);
  const checkOutput = safeExec(`ps -p ${pid} -o pid=`);

  if (!checkOutput) {
    res.json({ success: true, pid, message: `Process ${pid} terminated` });
  } else {
    res.json({ success: false, pid, message: `Failed to terminate process ${pid}. Try SIGKILL.`, output: result });
  }
});

app.get('/api/favorites', (req, res) => {
  res.json(readFavorites());
});

app.post('/api/favorites', (req, res) => {
  const { port, name } = req.body;
  if (!port) return res.status(400).json({ error: 'Port is required' });

  const favs = readFavorites();
  const existing = favs.findIndex(f => f.port === port);
  if (existing >= 0) {
    favs[existing].name = name || favs[existing].name;
  } else {
    favs.push({ port, name: name || `Port ${port}`, addedAt: Date.now() });
  }
  writeFavorites(favs);
  res.json(favs);
});

app.delete('/api/favorites/:port', (req, res) => {
  const port = parseInt(req.params.port, 10);
  let favs = readFavorites();
  favs = favs.filter(f => f.port !== port);
  writeFavorites(favs);
  res.json(favs);
});

app.listen(PORT, () => {
  console.log(`Port Watcher running at http://localhost:${PORT}`);
});
