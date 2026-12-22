#!/usr/bin/env python3
"""Wood Shavings: a tiny static site builder. Python standard library only.

Security model: every character of author text is HTML-escaped before it
reaches the page. The Markdown subset cannot produce raw HTML, images,
scripts, or non-http(s) links. Filenames, dates and front matter are strictly
validated, and anything odd stops the build instead of being guessed at.
"""
import argparse
import html
import json
import re
import shutil
import sys
import unicodedata
from datetime import date
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent

MAX_FILE_BYTES = 200_000
MAX_TITLE = 140
POST_NAME = re.compile(r"^(\d{4}-\d{2}-\d{2})-([a-z0-9]+(?:-[a-z0-9]+)*)\.md$")
HANDLE = re.compile(r"^[A-Za-z0-9 _.\-']{1,40}$")
FRONT_KEY = re.compile(r"^([a-z]+):[ \t]*(.*)$")
REL_URL = re.compile(r"^/[A-Za-z0-9\-._~/#?=&%]*$")
ABS_URL_CHARS = re.compile(r"^[A-Za-z0-9\-._~:/?#\[\]@!$&'*+,;=%()]+$")

# C0/C1 controls (except \n and \t), bidi overrides/isolates, line/para
# separators, BOM. These are used for "Trojan Source" style tricks.
FORBIDDEN_CHARS = re.compile(
    "[\x00-\x08\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069\u2028\u2029\ufeff]"
)

DAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]
MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]

CSP = (
    "default-src 'none'; style-src 'self'; img-src 'self'; "
    "base-uri 'none'; form-action 'none'; connect-src 'none'; "
    "manifest-src 'none'; object-src 'none'"
)


class BuildError(Exception):
    pass


def esc(text):
    return html.escape(text, quote=True)


# ---------------------------------------------------------------- reading
def read_text(path):
    if path.is_symlink():
        raise BuildError(f"{path.name}: symlinks are not allowed")
    if not path.is_file():
        raise BuildError(f"{path.name}: not a regular file")
    if path.stat().st_size > MAX_FILE_BYTES:
        raise BuildError(f"{path.name}: file is larger than {MAX_FILE_BYTES} bytes")
    try:
        text = path.read_bytes().decode("utf-8")
    except UnicodeDecodeError:
        raise BuildError(f"{path.name}: not valid UTF-8")
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    bad = FORBIDDEN_CHARS.search(text)
    if bad:
        raise BuildError(
            f"{path.name}: contains a forbidden hidden/control character U+{ord(bad.group()):04X}"
        )
    return unicodedata.normalize("NFC", text)


def split_front_matter(text, name, allowed):
    if not text.startswith("---\n"):
        raise BuildError(f"{name}: must start with a '---' front matter block")
    end = text.find("\n---\n", 4)
    if end == -1:
        if text.endswith("\n---"):
            end = len(text) - 4
        else:
            raise BuildError(f"{name}: front matter block is not closed with '---'")
    meta = {}
    for line in text[4:end].split("\n"):
        if not line.strip():
            continue
        m = FRONT_KEY.match(line)
        if not m or m.group(1) not in allowed:
            raise BuildError(f"{name}: bad front matter line {line[:40]!r}")
        key, value = m.group(1), m.group(2).strip()
        if key in meta:
            raise BuildError(f"{name}: duplicate front matter key {key!r}")
        if len(value) > MAX_TITLE:
            raise BuildError(f"{name}: value for {key!r} is too long")
        meta[key] = value
    body = text[end + 5:] if end + 5 <= len(text) else ""
    return meta, body


def parse_dated(path, kind, allowed, required):
    m = POST_NAME.match(path.name)
    if not m:
        raise BuildError(
            f"{kind}/{path.name}: file name must look like 2026-12-22-some-words.md "
            "(lowercase letters, digits and hyphens only)"
        )
    try:
        d = date.fromisoformat(m.group(1))
    except ValueError:
        raise BuildError(f"{kind}/{path.name}: not a real calendar date")
    meta, body = split_front_matter(read_text(path), f"{kind}/{path.name}", allowed)
    for key in required:
        if not meta.get(key):
            raise BuildError(f"{kind}/{path.name}: missing '{key}:' in front matter")
    draft = meta.get("draft", "false").lower()
    if draft not in ("true", "false"):
        raise BuildError(f"{kind}/{path.name}: draft must be true or false")
    return {"date": d, "slug": m.group(2), "meta": meta, "body": body, "draft": draft == "true"}


# --------------------------------------------------------------- markdown
def safe_url(url):
    """Return a safe URL string or None."""
    if REL_URL.match(url) and not url.startswith("//"):
        return url
    if not ABS_URL_CHARS.match(url):
        return None
    try:
        parts = urlsplit(url)
        host = parts.hostname
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not host:
        return None
    if "@" in parts.netloc:
        return None
    return url


INLINE = re.compile(
    # Every quantifier is bounded so hostile input cannot cause quadratic
    # (ReDoS) behaviour while scanning for a closing delimiter.
    r"`(?P<code>[^`\n]{1,1000})`"
    r"|\[(?P<ltext>[^\]\n]{1,300})\]\((?P<lurl>[^)\s]{1,2000})\)"
    r"|\*\*(?P<bold>[^*\n]{1,1000})\*\*"
    r"|\*(?P<ital>[^*\n]{1,1000})\*"
)


def inline(text, depth=0, in_link=False):
    out, pos = [], 0
    for m in INLINE.finditer(text):
        out.append(esc(text[pos:m.start()]))
        pos = m.end()
        if m.group("code") is not None:
            out.append(f"<code>{esc(m.group('code'))}</code>")
        elif m.group("ltext") is not None:
            url = safe_url(m.group("lurl"))
            if url is None or in_link or depth > 3:
                out.append(esc(m.group(0)))
            else:
                inner = inline(m.group("ltext"), depth + 1, True)
                rel = "" if url.startswith("/") else ' rel="noopener noreferrer"'
                out.append(f'<a href="{esc(url)}"{rel}>{inner}</a>')
        elif m.group("bold") is not None:
            out.append("<strong>" + (inline(m.group("bold"), depth + 1, in_link) if depth <= 3 else esc(m.group("bold"))) + "</strong>")
        else:
            out.append("<em>" + (inline(m.group("ital"), depth + 1, in_link) if depth <= 3 else esc(m.group("ital"))) + "</em>")
    out.append(esc(text[pos:]))
    return "".join(out)


MAX_QUOTE_DEPTH = 6


def markdown(text, qdepth=0):
    lines = text.split("\n")
    out, i, n = [], 0, len(lines)
    para = []

    def flush():
        if para:
            out.append("<p>" + inline(" ".join(s.strip() for s in para)) + "</p>")
            para.clear()

    while i < n:
        line = lines[i]
        stripped = line.strip()
        if stripped.startswith("```"):
            flush()
            i += 1
            code = []
            while i < n and not lines[i].strip().startswith("```"):
                code.append(lines[i])
                i += 1
            i += 1
            out.append("<pre><code>" + esc("\n".join(code)) + "</code></pre>")
            continue
        if not stripped:
            flush()
            i += 1
            continue
        if line.startswith("    ") and not para:
            code = []
            while i < n and (lines[i].startswith("    ") or not lines[i].strip()):
                code.append(lines[i][4:])
                i += 1
            while code and not code[-1].strip():
                code.pop()
            out.append("<pre><code>" + esc("\n".join(code)) + "</code></pre>")
            continue
        hm = re.match(r"^(#{1,4})\s+(.+?)\s*#*\s*$", line)
        if hm:
            flush()
            level = len(hm.group(1)) + 2
            out.append(f"<h{level}>{inline(hm.group(2))}</h{level}>")
            i += 1
            continue
        if re.match(r"^(-{3,}|\*{3,}|_{3,})\s*$", stripped):
            flush()
            out.append("<hr>")
            i += 1
            continue
        if stripped.startswith(">"):
            flush()
            quote = []
            while i < n and lines[i].strip().startswith(">"):
                quote.append(re.sub(r"^\s*>\s?", "", lines[i]))
                i += 1
            if qdepth >= MAX_QUOTE_DEPTH:
                out.append("<p>" + esc(" ".join(quote)) + "</p>")
            else:
                out.append("<blockquote>" + markdown("\n".join(quote), qdepth + 1) + "</blockquote>")
            continue
        um = re.match(r"^\s*[-*+]\s+(.*)$", line)
        om = re.match(r"^\s*\d{1,9}[.)]\s+(.*)$", line)
        if um or om:
            flush()
            tag = "ul" if um else "ol"
            pat = r"^\s*[-*+]\s+(.*)$" if um else r"^\s*\d{1,9}[.)]\s+(.*)$"
            items = []
            while i < n:
                mm = re.match(pat, lines[i])
                if not mm:
                    break
                items.append("<li>" + inline(mm.group(1).strip()) + "</li>")
                i += 1
            out.append(f"<{tag}>" + "".join(items) + f"</{tag}>")
            continue
        para.append(line)
        i += 1
    flush()
    return "\n".join(out)


# ------------------------------------------------------------- templating
def fmt_date(d):
    return d.isoformat()


def rfc822(d):
    return f"{DAYS[d.weekday()]}, {d.day:02d} {MONTHS[d.month - 1]} {d.year} 12:00:00 GMT"


NAV = [("/", "Blog", "blog"), ("/archive/", "Archive", "archive"),
       ("/comments/", "Comments", "comments"), ("/bio/", "Bio", "bio")]


def page(cfg, title, body, current, path, description=None, noindex=False):
    site = cfg["title"]
    full_title = site if title is None else f"{title} | {site}"
    desc = description or cfg["short_description"]
    nav = []
    for href, label, key in NAV:
        cur = ' aria-current="page"' if key == current else ""
        nav.append(f'<li><a href="{href}"{cur}>{esc(label)}</a></li>')
    nav.append('<li><a href="/feed.xml">RSS</a></li>')
    robots = '<meta name="robots" content="noindex">\n' if noindex else ""
    canonical = f'<link rel="canonical" href="https://{esc(cfg["domain"])}{esc(path)}">\n' if not noindex else ""
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="{esc(CSP)}">
<meta name="referrer" content="no-referrer">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark">
<meta name="description" content="{esc(desc)}">
{robots}<title>{esc(full_title)}</title>
{canonical}<link rel="stylesheet" href="/style.css">
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<link rel="alternate" type="application/rss+xml" title="{esc(site)}" href="/feed.xml">
</head>
<body>
<a class="skip" href="#main">Skip to content</a>
<div class="screen">
<header>
<p class="boot" aria-hidden="true">**** {esc(site.upper())} BASIC V1 ****<br>64K RAM SYSTEM &nbsp;38911 BASIC BYTES FREE<br>READY.<span class="cursor"></span></p>
<p class="sitename"><a href="/">{esc(site)}</a></p>
<nav aria-label="Main"><ul>{"".join(nav)}</ul></nav>
</header>
<main id="main">
{body}
</main>
<footer>
<hr>
<p>&copy; {esc(cfg["author"])}. No cookies. No trackers. No scripts.</p>
</footer>
</div>
</body>
</html>
"""


def post_article(p, full_link=True, heading="h2"):
    title = esc(p["meta"]["title"])
    url = f"/posts/{p['slug']}/"
    head = f'<{heading}><a href="{url}">{title}</a></{heading}>' if full_link else f"<{heading}>{title}</{heading}>"
    return (f'<article>\n{head}\n<p class="meta"><time datetime="{fmt_date(p["date"])}">{fmt_date(p["date"])}</time></p>\n'
            f'<div class="body">\n{markdown(p["body"])}\n</div>\n</article>')


# ------------------------------------------------------------------ build
def load_all(root):
    cfg = json.loads((root / "site.json").read_text("utf-8"))
    for key in ("title", "author", "domain", "tagline", "short_description", "posts_on_home"):
        if key not in cfg:
            raise BuildError(f"site.json: missing {key!r}")
    if not re.match(r"^[a-z0-9.-]+\.[a-z]{2,}$", cfg["domain"]):
        raise BuildError("site.json: domain looks wrong")

    posts, seen = [], set()
    pdir = root / "posts"
    for path in sorted(pdir.iterdir()) if pdir.is_dir() else []:
        if path.name.startswith("TEMPLATE") or path.name == ".gitkeep":
            continue
        if not path.name.endswith(".md"):
            raise BuildError(f"posts/{path.name}: unexpected file (posts must be .md files)")
        p = parse_dated(path, "posts", {"title", "draft"}, ["title"])
        if p["slug"] in seen:
            raise BuildError(f"posts/{path.name}: duplicate slug {p['slug']!r}")
        seen.add(p["slug"])
        if not p["draft"]:
            posts.append(p)
    posts.sort(key=lambda p: (p["date"], p["slug"]), reverse=True)

    comments = []
    cdir = root / "comments"
    for path in sorted(cdir.iterdir()) if cdir.is_dir() else []:
        if path.name.startswith("TEMPLATE") or path.name == ".gitkeep":
            continue
        if not path.name.endswith(".md"):
            raise BuildError(f"comments/{path.name}: unexpected file (comments must be .md files)")
        c = parse_dated(path, "comments", {"from", "on", "draft"}, ["from"])
        if not HANDLE.match(c["meta"]["from"]):
            raise BuildError(f"comments/{path.name}: 'from' may only use letters, digits, space and _ . - '")
        if not c["draft"]:
            comments.append(c)
    comments.sort(key=lambda c: (c["date"], c["slug"]), reverse=True)

    bio = markdown(read_text(root / "content" / "bio.md"))
    cintro = markdown(read_text(root / "content" / "comments-intro.md"))
    return cfg, posts, comments, bio, cintro


def build(root, out):
    root, out = Path(root).resolve(), Path(out).resolve()
    if out in (root, root.parent, Path("/"), Path.home()) or root.is_relative_to(out):
        raise BuildError(f"refusing to wipe {out}")
    cfg, posts, comments, bio, cintro = load_all(root)
    files = {}

    # Blog / home
    home = [f'<section class="intro"><p>{esc(cfg["tagline"])}</p></section>']
    latest = posts[: int(cfg["posts_on_home"])]
    if latest:
        home.append("<h2 class=\"section\">Latest shavings</h2>")
        home.extend(post_article(p) for p in latest)
        if len(posts) > len(latest):
            home.append('<p class="more"><a href="/archive/">More in the archive &rarr;</a></p>')
    else:
        home.append('<p class="empty">NO SHAVINGS ON THE FLOOR YET.</p>')
    files["index.html"] = page(cfg, None, "\n".join(home), "blog", "/")

    # Individual posts
    for idx, p in enumerate(posts):
        nav = ['<p class="pager">']
        if idx + 1 < len(posts):
            o = posts[idx + 1]
            nav.append(f'<a href="/posts/{o["slug"]}/">&larr; {esc(o["meta"]["title"])}</a> ')
        if idx > 0:
            n = posts[idx - 1]
            nav.append(f'<a href="/posts/{n["slug"]}/">{esc(n["meta"]["title"])} &rarr;</a>')
        nav.append("</p>")
        body = post_article(p, full_link=False, heading="h1") + "\n" + "".join(nav)
        files[f"posts/{p['slug']}/index.html"] = page(
            cfg, p["meta"]["title"], body, "blog", f"/posts/{p['slug']}/")

    # Archive
    arch = ["<h1>Archive</h1>"]
    if posts:
        year = None
        for p in posts:
            if p["date"].year != year:
                if year is not None:
                    arch.append("</ul>")
                year = p["date"].year
                arch.append(f"<h2>{year}</h2>\n<ul class=\"archive\">")
            arch.append(f'<li><time datetime="{fmt_date(p["date"])}">{fmt_date(p["date"])}</time> '
                        f'<a href="/posts/{p["slug"]}/">{esc(p["meta"]["title"])}</a></li>')
        arch.append("</ul>")
    else:
        arch.append('<p class="empty">NOTHING IN THE ARCHIVE YET.</p>')
    files["archive/index.html"] = page(cfg, "Archive", "\n".join(arch), "archive", "/archive/")

    # Comments
    com = ["<h1>Comments</h1>", cintro]
    if comments:
        for c in comments:
            on = c["meta"].get("on", "")
            on_html = ""
            if on and on in {p["slug"] for p in posts}:
                on_html = f' on <a href="/posts/{esc(on)}/">{esc(on)}</a>'
            com.append(
                f'<article class="comment">\n<p class="meta">{esc(c["meta"]["from"])}{on_html} &middot; '
                f'<time datetime="{fmt_date(c["date"])}">{fmt_date(c["date"])}</time></p>\n'
                f'<div class="body">\n{markdown(c["body"])}\n</div>\n</article>')
    else:
        com.append('<p class="empty">NO LETTERS YET.</p>')
    files["comments/index.html"] = page(cfg, "Comments", "\n".join(com), "comments", "/comments/")

    # Bio
    files["bio/index.html"] = page(
        cfg, "Bio",
        f'<h1>{esc(cfg["author"])}</h1>\n<div class="body">\n{bio}\n</div>',
        "bio", "/bio/")

    # 404
    files["404.html"] = page(
        cfg, "Not found",
        '<h1>?FILE NOT FOUND ERROR</h1>\n<p>READY.<span class="cursor"></span></p>\n<p><a href="/">Back to the blog</a></p>',
        "", "/404.html", noindex=True)

    # RSS
    base = f"https://{cfg['domain']}"
    items = []
    for p in posts[:20]:
        link = f"{base}/posts/{p['slug']}/"
        items.append(
            "<item>"
            f"<title>{esc(p['meta']['title'])}</title>"
            f"<link>{esc(link)}</link>"
            f"<guid isPermaLink=\"true\">{esc(link)}</guid>"
            f"<pubDate>{rfc822(p['date'])}</pubDate>"
            f"<description>{html.escape(markdown(p['body']), quote=False)}</description>"
            "</item>")
    files["feed.xml"] = (
        '<?xml version="1.0" encoding="UTF-8"?>\n<rss version="2.0"><channel>'
        f"<title>{esc(cfg['title'])}</title><link>{esc(base)}/</link>"
        f"<description>{esc(cfg['short_description'])}</description><language>en</language>"
        + "".join(items) + "</channel></rss>\n")

    files["robots.txt"] = f"User-agent: *\nAllow: /\nSitemap: {base}/sitemap.xml\n"
    urls = ["/", "/archive/", "/comments/", "/bio/"] + [f"/posts/{p['slug']}/" for p in posts]
    files["sitemap.xml"] = (
        '<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
        + "".join(f"<url><loc>{esc(base + u)}</loc></url>" for u in urls) + "</urlset>\n")
    files["CNAME"] = cfg["domain"] + "\n"
    files[".nojekyll"] = ""

    # Static assets (allow-listed extensions only, no symlinks)
    sdir = root / "static"
    for path in sorted(sdir.iterdir()):
        if path.is_symlink() or not path.is_file() or path.suffix not in (".css", ".svg"):
            raise BuildError(f"static/{path.name}: only plain .css and .svg files are allowed")
        files[path.name] = read_text(path)

    if out.exists():
        shutil.rmtree(out)
    for rel, content in files.items():
        target = out / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    return len(posts), len(comments)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=str(ROOT))
    ap.add_argument("--out", default=str(ROOT / "dist"))
    a = ap.parse_args()
    try:
        np_, nc = build(a.root, a.out)
    except BuildError as e:
        print(f"BUILD FAILED: {e}", file=sys.stderr)
        sys.exit(1)
    print(f"Built {np_} post(s), {nc} comment(s) into {a.out}")


if __name__ == "__main__":
    main()
