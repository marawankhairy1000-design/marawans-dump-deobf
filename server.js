'use strict';

const express = require('express');
const multer = require('multer');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const app = express();
const PORT = Number(process.env.PORT || 3000);
const MAX_FILE_SIZE = 70 * 1024 * 1024;

// On Render, attach a Persistent Disk mounted at /var/data.
// For local testing, files are stored in ./data.
const DATA_DIR = process.env.DATA_DIR || (
  process.env.RENDER ? '/var/data' : path.join(__dirname, 'data')
);
const FILE_DIR = path.join(DATA_DIR, 'scripts');
fs.mkdirSync(FILE_DIR, { recursive: true });

app.disable('x-powered-by');
app.use(express.static(path.join(__dirname, 'public')));

const storage = multer.diskStorage({
  destination: (_req, _file, cb) => cb(null, FILE_DIR),
  filename: (_req, _file, cb) => cb(null, `${crypto.randomBytes(18).toString('hex')}.lua`)
});
const upload = multer({
  storage,
  limits: { fileSize: MAX_FILE_SIZE, files: 1 },
  fileFilter: (_req, file, cb) => {
    const ext = path.extname(file.originalname || '').toLowerCase();
    if (!['.lua', '.luau', '.txt'].includes(ext)) {
      return cb(new Error('Only .lua, .luau and .txt files are accepted.'));
    }
    cb(null, true);
  }
});

function publicBase(req) {
  const configured = String(process.env.PUBLIC_URL || '').trim().replace(/\/+$/, '');
  if (configured) return configured;
  return `${req.protocol}://${req.get('host')}`;
}

app.get('/api/health', (_req, res) => {
  res.json({ ok: true, maxUploadMB: 70, storage: DATA_DIR });
});

app.post('/api/convert', (req, res) => {
  upload.single('script')(req, res, (err) => {
    if (err) {
      const tooLarge = err instanceof multer.MulterError && err.code === 'LIMIT_FILE_SIZE';
      return res.status(tooLarge ? 413 : 400).json({
        error: tooLarge ? 'File exceeds the 70MB limit.' : err.message
      });
    }
    if (!req.file) return res.status(400).json({ error: 'Choose a Lua file first.' });

    const id = path.basename(req.file.filename, '.lua');
    const rawUrl = `${publicBase(req)}/raw/${id}`;
    // Executor-style loader. This is not supported in ordinary Roblox LocalScripts.
    const loadstring = `loadstring(game:HttpGet("${rawUrl}"))()`;

    res.status(201).json({
      ok: true,
      id,
      sizeBytes: req.file.size,
      loadstring,
      note: 'Source is hosted unchanged. No obfuscation is applied.'
    });
  });
});

app.get('/raw/:id', (req, res) => {
  const id = String(req.params.id || '');
  if (!/^[a-f0-9]{36}$/.test(id)) {
    return res.status(400).type('text/plain').send('-- Invalid script id');
  }
  const filePath = path.join(FILE_DIR, `${id}.lua`);
  if (!fs.existsSync(filePath)) {
    return res.status(404).type('text/plain').send('-- Script not found');
  }
  res.set({
    'Content-Type': 'text/plain; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'Access-Control-Allow-Origin': '*'
  });
  fs.createReadStream(filePath).pipe(res);
});

app.use((err, _req, res, _next) => {
  console.error(err);
  res.status(500).json({ error: 'Internal server error.' });
});

app.listen(PORT, '0.0.0.0', () => {
  console.log(`MARAWAN Render loader listening on ${PORT}`);
  console.log(`Upload limit: ${MAX_FILE_SIZE / 1024 / 1024}MB`);
  console.log(`Storage directory: ${FILE_DIR}`);
});
