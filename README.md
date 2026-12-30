# MARAWAN LOADER — Render / 70MB

## Files
- `server.js` — Node/Express server, streamed-to-disk uploads and raw loader endpoint.
- `public/index.html` — upload page.
- `package.json` — dependencies and start command.
- `render.yaml` — Render Blueprint with a persistent disk.
- `data/` — local storage folder for development only.

## Deploy to Render
1. Upload this folder to a GitHub repository.
2. In Render, create a Blueprint from that repository (or create a Node Web Service).
3. The included `render.yaml` requests a Starter web service and a 1GB persistent disk mounted at `/var/data`.
4. Set `PUBLIC_URL` to the exact public HTTPS URL of your Render service, for example `https://your-service.onrender.com` (without a trailing slash).
5. Build command: `npm install`
6. Start command: `npm start`
7. Deploy, then open `/api/health`. It should return `ok: true` and `maxUploadMB: 70`.

## 70MB note
The application accepts a single file up to exactly 70 * 1024 * 1024 bytes and writes it to disk instead of holding the full file in RAM. A persistent Render disk is included in the Blueprint because files stored on an ephemeral filesystem can disappear after a restart or redeploy. The Starter plan and disk are paid; check Render's current pricing before deployment. Actual 70MB end-to-end success still depends on Render's current ingress limits, connection stability, and available disk space. Test with a non-sensitive 70MB file before relying on it.

## Roblox / loadstring compatibility
The generated form is:
`loadstring(game:HttpGet("https://YOUR-SERVICE/raw/FILE_ID"))()`

This is an executor-style pattern and requires an environment that provides both `game:HttpGet` and `loadstring`. It is **not** a normal Roblox Studio LocalScript feature. Roblox's standard client environment does not generally allow this pattern. No script can honestly guarantee compatibility with every executor or every script. The hosted source is returned unchanged; this project deliberately does not apply an obfuscator, because unsafe identifier rewriting or token rewriting can break Luau scripts.

## Security
Anyone who has the raw URL can fetch the hosted script. Do not upload passwords, API keys, private tokens, or code you do not have permission to publish. Add authentication/expiry if you need private hosting.
