# Smartoai.code — rebrand of the Strix web front end

## What changed

- The user interface is called **Smartoai.code** ("AI white hat").
- New logo mark, new accent colour (indigo), new animations.
- Files changed: `static/index.html`, `static/app.js`, `static/styles.css`,
  and the name strings and server banner in `server.py`.

## Why this is allowed under Apache-2.0

The Apache License, Version 2.0 (section 4) lets you change the work and
distribute it, if you do these four things. This project does all four:

1. **Keep the licence.** `LICENSE` at the repo root is not changed or removed.
   Each file still runs under the same terms.
2. **Keep the notices.** The root `LICENSE` stays, and `NOTICE` in this folder
   states where the original work comes from. The copyright lines in the source
   files are not removed.
3. **Say what changed.** This file is that statement. It is the "prominent
   notices stating that You changed the files" that section 4(b) asks for.
4. **Do not use the upstream marks.** Section 6 does not give trademark rights.
   So the UI shows no Strix logo and does not look official. The sidebar says
   "Built on the Strix engine. Not endorsed by Strix AI." The engine command
   name (`strix`) stays as it is, because it names the real program this UI
   starts.

## What did not change

- The engine, its reports, and the run format.
- The licence and the copyright of the original authors.
- Names inside the code that point at the real engine, such as the `strix`
  command, `strix_runs/`, and `strix.report`.
