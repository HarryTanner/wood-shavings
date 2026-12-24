# Morning review and launch guide

Nothing here has been published. There is no git repo, no GitHub repo, and no DNS change yet. Everything is local files.

## 1. Review

Look at the screenshots, or preview locally:

```bash
python3 build.py && python3 -m http.server 8000 --directory dist
```

Then open http://localhost:8000. Pages: Blog (home, latest 10 posts) and Archive. Comments, Bio and RSS were removed on request.

Things to check, in order of importance:
- **Subtitle.** It is word for word what you gave me, including "por punctuation". Edit `site.json` if that was a typo.
- **Look.** 80s home-computer screen in Babylonian (Ishtar Gate) colours: lapis-blue glazed-tile border, gold frieze bands and headings, turquoise links, limestone-cream text, terracotta for visited links. Monospace font, blinking cursor and scanlines are unchanged. It is all drawn in CSS, with no images or fonts. The cursor stops blinking if the reader has "reduce motion" set. Colours are the variables at the top of `static/style.css` if you want to tweak them.

## 2. Before you create the repo: harden your GitHub account

Your GitHub account is the only lock on this site, so do these first:
1. Add a **passkey or hardware security key** (Settings, Password and authentication). Save the recovery codes offline.
2. Settings, Emails: tick **Keep my email addresses private** and **Block command line pushes that expose my email**.
3. Check your profile: the repo will be **public** (free Pages requires it), so your username and any profile details are visible next to it. Nothing on the site links to you, but the repo does exist under your account. If that matters, use a fresh GitHub account with its own passkey instead. Say so and I'll adapt anything needed.

## 3. Create the repo and first push

Create an empty **public** repo called `wood-shavings` (the app's "new repository" flow is fine). Then, from this folder:

```bash
sed -i 's/@OWNER/@YOUR-USERNAME/' .github/CODEOWNERS
git init -b main
git config user.name "YOUR-USERNAME"
git config user.email "your GitHub no-reply address (Settings, Emails shows it)"
git add . && git commit -m "Initial site"
git remote add origin https://github.com/YOUR-USERNAME/wood-shavings.git
git push -u origin main
```

Run those from this folder, not any other one, so no other git config leaks in. The first run of the deploy workflow will fail because Pages isn't on yet, which is expected.

**Order matters.** Push first, then run step 4. The branch rules require signed commits, and an ordinary command-line push is unsigned. Commits made in GitHub's web editor or app are signed automatically, so after step 4 you post that way only.

## 4. Lock down the repo and turn on Pages

```bash
gh auth login        # once, as yourself
scripts/setup-github.sh YOUR-USERNAME/wood-shavings
gh workflow run deploy.yml --repo YOUR-USERNAME/wood-shavings
```

(`DRY_RUN=1` in front shows what it will do without doing it.)

It sets: no issues/wiki/projects/discussions; secret scanning and push protection; a ruleset on `main` (no deletion, no force-push, signed commits only, nobody bypasses); Actions limited to GitHub-owned actions with a read-only token; Pages built by the workflow with your custom domain and HTTPS enforced; deploys allowed only from `main`.

The HTTPS step can fail the first time if DNS isn't live yet. Do step 5, wait for the certificate, then re-run the script. It's safe to re-run, and "already exists" errors are fine.

## 5. Domain (harryjamestanner.com)

At your registrar:
- Add these **A** records for the apex (`@`): `185.199.108.153`, `185.199.109.153`, `185.199.110.153`, `185.199.111.153`
- Add these **AAAA** records: `2606:50c0:8000::153`, `2606:50c0:8001::153`, `2606:50c0:8002::153`, `2606:50c0:8003::153`
- Do **not** create a `www` CNAME pointing at `YOUR-USERNAME.github.io`. DNS is public and that would reveal your username. If you want `www`, use the registrar's URL-forward to `https://harryjamestanner.com`.
- Turn on **WHOIS/domain privacy** and **DNSSEC** if offered, and registrar 2FA. A hijacked domain is the easiest way to take over the site.
- **Verify the domain with GitHub** (Settings, Pages, Add a domain on your account). It adds a TXT record that stops anyone else claiming your domain on GitHub Pages.

Use the custom-domain setup, not a redirect. A redirect would show `YOUR-USERNAME.github.io` in visitors' address bars.

## 6. How to post (GitHub app or website, signed in as you)

1. Open the repo, then `posts`, then **Add file, Create new file**.
2. Name it `posts/2026-12-22-my-title.md`. The date comes from the file name, and only lowercase letters, digits and hyphens are allowed after it.
3. Paste:
   ```
   ---
   title: My title
   ---

   Text in Markdown.
   ```
4. **Commit directly to main.** The site updates in about a minute.

- Add `draft: true` under the title to save a post without publishing it.
- Edit or delete a post the same way.
- If a file name or front matter is wrong, the build fails and **the live site stays unchanged**. The Actions tab shows what to fix.
- `posts/TEMPLATE.md.example` has a copy-paste starter.

Markdown supported: headings, bold, italic, `code`, code blocks, quotes, lists, links (http/https only), and pictures from your own repo (see below). Raw HTML is deliberately blocked.

## 6b. Pictures and diagrams

1. Make the picture in any tool (Excalidraw, draw.io, a screenshot) and export it as **PNG** (best), JPG, GIF, WebP or SVG.
2. Name it in lowercase with only letters, digits, `-` or `_`, for example `note-links.png`.
3. On github.com open the **`images`** folder, click **Add file**, then **Upload files**, drop the picture in, and commit directly to `main`.
4. In your post, on a line of its own, write: `![A short description of the picture](/images/note-links.png)`
   The description is required (it is the caption and what screen readers read).

Rules the build enforces, so a bad file can't reach the site: only files in `images/` can be used, up to 5 MB each, and the file's contents must match its type. SVGs are checked strictly (no scripts, links or external references). If an SVG is rejected, export it as PNG instead. Using a picture that isn't in `images/` makes the build fail, and the live site stays unchanged.

## 7. Security: what was done and what was tested

**Design**
- Static pages only. No JavaScript, cookies, forms, analytics, fonts or third-party requests.
- A strict Content Security Policy on every page (`default-src 'none'`, CSS from the same origin only), plus no-referrer.
- The builder uses the Python standard library only, so there is no dependency chain to compromise. All author text is HTML-escaped, with no raw HTML pass-through.
- Only the repo owner's pushes can build or deploy. Actions are pinned to exact commit SHAs, workflow permissions are minimal, and there are no secrets and no pull-request triggers.
- Tests run before every deploy, so a bad file can't ship.

**Penetration checks run (40 automated tests, all passing)**
1. **XSS fuzzing.** 38 hostile payloads (scripts, event handlers, `javascript:`/`data:` links, entity tricks, attribute breakouts, hostile titles) were pushed through every page. The output was parsed against a strict tag/attribute allowlist.
2. **Real-browser test.** Chromium loaded all pages at desktop and phone sizes with hostile posts. Nothing executed, there were no dialogs, no CSP violations, and no request left localhost.
3. **File-system attacks.** Path-traversal names, symlinks to `/etc/passwd`, directories posing as posts, oversize files, invalid UTF-8, hidden bidi/control characters, front-matter injection and duplicate slugs are all rejected. The output-directory wipe guard is tested.
4. **Denial of service.** This found a **real bug**: unmatched `[` caused quadratic regex time. It's fixed with bounded patterns, and 150 KB pathological inputs now finish in under 2 seconds. Deep blockquote nesting no longer risks a crash.
5. **Sitemap.** It stays well-formed XML under hostile titles, including `]]>` tricks.
6. **Workflow audit.** Pinned SHAs, empty default permissions, safe triggers, no expression injection, and an owner-only guard.
7. **Privacy scan.** There are no emails, tokens, usernames, local paths, social links or third-party hosts anywhere in the repo or built site.
8. **Test the tests.** Deliberately breaking escaping, the link-scheme check, the symlink check and action pinning each made the suite fail.
9. **Accessibility.** All colour pairs meet WCAG 4.5:1.

**Limits to know about**
- **I could not test anything on GitHub itself.** I had no repo or API access, so `setup-github.sh` and the workflow are untested live. The script's JSON payloads were validated in dry-run, and the action SHAs came from the official repos' tags. Expect to tweak if GitHub's API has changed.
- GitHub Pages can't send custom HTTP headers (X-Frame-Options, frame-ancestors, Permissions-Policy). The site could be framed by another page. On a read-only static site this is low risk.
- "Totally secure" isn't achievable. Security depends on your GitHub login and your registrar login. Use passkeys on both.
- The repo is public, so your GitHub username is discoverable by anyone who looks for the repo, and the full commit history is public. A determined person could probably connect the domain to the repo.
