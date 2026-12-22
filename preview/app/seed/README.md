# Starter workspace seed

This directory is the app's seeded state: a chat with an uploaded file and its
scan already loaded, so a fresh install is never bare.

- `chats/` — the starter chat (messages, findings, run history)
- `sources/` — the uploaded files that chat scanned
- `swarm/` — swarm artifacts for that chat
- `smartoai.db.snapshot` — the store (findings, autopilot, swarm tasks) as it
  was when the seed was taken

On startup, `store.ensure_seed()` copies this back into the data directory
only when the store starts empty (fresh checkout or wiped data dir). It then
writes a `.seeded` marker in the data directory. Once that marker exists,
nothing here is ever re-applied — deletions made inside the app stay deleted.

To re-take the snapshot after changing the seeded content, copy the data
directory over this one while the server is stopped, checkpoint the database
(`PRAGMA wal_checkpoint(TRUNCATE)`), and rename `smartoai.db` to
`smartoai.db.snapshot` (the repo ignores `*.db`).
