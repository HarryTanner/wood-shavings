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
import xml.etree.ElementTree as ET
from datetime import date
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent

MAX_FILE_BYTES = 200_000
MAX_TITLE = 140
POST_NAME = re.compile(r"^(\d{4}-\d{2}-\d{2})-([a-z0-9]+(?:-[a-z0-9]+)*)\.md$")
FRONT_KEY = re.compile(r"^([a-z]+):[ \t]*(.*)$")
REL_URL = re.compile(r"^/[A-Za-z0-9\-._~/#?=&%]*$")
MAX_IMAGE_BYTES = 5_000_000
IMG_URL = re.compile(r"^/images/([a-z0-9][a-z0-9_-]{0,60}\.(png|jpe?g|gif|webp|svg))$")
FULL_IMAGE = re.compile(r"^!\[([^\]\n]{1,200})\]\(([^)\s]{1,300})\)$")
_IMAGE_REFS = set()  # every /images/ file the posts use; build() checks they all exist
ABS_URL_CHARS = re.compile(r"^[A-Za-z0-9\-._~:/?#\[\]@!$&'*+,;=%()]+$")

# C0/C1 controls (except \n and \t), bidi overrides/isolates, line/para
# separators, BOM. These are used for "Trojan Source" style tricks.
FORBIDDEN_CHARS = re.compile(
    "[\x00-\x08\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069\u2028\u2029\ufeff]"
)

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


# ----------------------------------------------------------------- images
SVG_NS = "http://www.w3.org/2000/svg"
SVG_TAGS = {"svg", "g", "defs", "path", "rect", "circle", "ellipse", "line", "polyline", "polygon",
            "text", "tspan", "title", "desc", "linearGradient", "radialGradient", "stop", "clipPath",
            "marker", "symbol", "use", "pattern"}
SVG_ATTRS = {"id", "class", "x", "y", "x1", "x2", "y1", "y2", "cx", "cy", "r", "rx", "ry", "fx", "fy",
             "width", "height", "d", "points", "transform", "fill", "stroke", "stroke-width",
             "stroke-linecap", "stroke-linejoin", "stroke-dasharray", "stroke-dashoffset",
             "stroke-opacity", "fill-opacity", "opacity", "fill-rule", "clip-rule", "viewBox",
             "preserveAspectRatio", "xmlns", "version", "font-family", "font-size", "font-weight",
             "font-style", "text-anchor", "dominant-baseline", "dx", "dy", "offset", "stop-color",
             "stop-opacity", "gradientUnits", "gradientTransform", "href", "clip-path", "marker-start",
             "marker-mid", "marker-end", "markerWidth", "markerHeight", "refX", "refY", "orient",
             "markerUnits", "patternUnits", "patternTransform", "space", "style", "role", "aria-label"}
SVG_BAD_VALUE = re.compile(r"(?i)javascript:|data:|vbscript:|@import|expression\(|://|url\((?!['\"]?#)")
SVG_STYLE_OK = re.compile(r"^[A-Za-z0-9#.,:;%\s()_-]*$")


def check_svg(name, data):
    """Strict allow-list check. An SVG opened directly runs with the site's origin, so it
    must contain nothing active: no scripts, handlers, external references or CSS tricks."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise BuildError(f"images/{name}: SVG is not valid UTF-8")
    if FORBIDDEN_CHARS.search(text) or re.search(r"(?i)<!doctype|<!entity|<\?(?!xml\s)", text):
        raise BuildError(f"images/{name}: SVG contains a DOCTYPE, entity, processing instruction or hidden character")
    try:
        root = ET.fromstring(text)
    except ET.ParseError as e:
        raise BuildError(f"images/{name}: SVG is not well-formed ({e})")
    if root.tag != f"{{{SVG_NS}}}svg":
        raise BuildError(f"images/{name}: root element must be a plain <svg>")
    for el in root.iter():
        ns, _, tag = el.tag.rpartition("}")
        if ns != "{" + SVG_NS or tag not in SVG_TAGS:
            raise BuildError(f"images/{name}: SVG element <{tag}> is not allowed. Export as PNG instead.")
        for key, val in el.attrib.items():
            local = key.rpartition("}")[2]
            if local not in SVG_ATTRS or local.lower().startswith("on"):
                raise BuildError(f"images/{name}: SVG attribute {local!r} is not allowed. Export as PNG instead.")
            if local == "href" and not val.startswith("#"):
                raise BuildError(f"images/{name}: SVG may only link to its own parts (#...)")
            if local != "xmlns" and SVG_BAD_VALUE.search(val):
                raise BuildError(f"images/{name}: SVG attribute {local!r} has a disallowed value")
            if local == "style" and not SVG_STYLE_OK.match(val):
                raise BuildError(f"images/{name}: SVG style attribute has disallowed characters")


def load_image(path):
    name = path.name
    m = re.match(r"^[a-z0-9][a-z0-9_-]{0,60}\.(png|jpg|jpeg|gif|webp|svg)$", name)
    if not m:
        raise BuildError(f"images/{name}: name must be lowercase letters, digits, - or _ with a "
                         "png/jpg/jpeg/gif/webp/svg extension")
    if path.is_symlink() or not path.is_file():
        raise BuildError(f"images/{name}: must be a plain file")
    if path.stat().st_size > MAX_IMAGE_BYTES:
        raise BuildError(f"images/{name}: larger than {MAX_IMAGE_BYTES // 1_000_000} MB")
    data = path.read_bytes()
    ext = m.group(1)
    magic_ok = {
        "png": data.startswith(b"\x89PNG\r\n\x1a\n"),
        "jpg": data.startswith(b"\xff\xd8\xff"), "jpeg": data.startswith(b"\xff\xd8\xff"),
        "gif": data[:6] in (b"GIF87a", b"GIF89a"),
        "webp": data[:4] == b"RIFF" and data[8:12] == b"WEBP",
        "svg": True,
    }[ext]
    if not magic_ok:
        raise BuildError(f"images/{name}: contents do not match the .{ext} extension")
    if ext == "svg":
        check_svg(name, data)
    return data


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
    r"|!\[(?P<atext>[^\]\n]{1,200})\]\((?P<aurl>[^)\s]{1,300})\)"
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
        elif m.group("atext") is not None:
            if IMG_URL.match(m.group("aurl")) and not in_link:
                _IMAGE_REFS.add(m.group("aurl"))
                out.append(f'<img src="{esc(m.group("aurl"))}" alt="{esc(m.group("atext"))}" loading="lazy">')
            else:  # remote, malformed or unexpected image: shown as plain text, never loaded
                out.append(esc(m.group(0)))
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
            joined = " ".join(s.strip() for s in para)
            fm = FULL_IMAGE.match(joined)
            if fm and IMG_URL.match(fm.group(2)):
                _IMAGE_REFS.add(fm.group(2))
                alt = esc(fm.group(1))
                out.append(f'<figure><img src="{esc(fm.group(2))}" alt="{alt}" loading="lazy">'
                           f"<figcaption>{alt}</figcaption></figure>")
            else:
                out.append("<p>" + inline(joined) + "</p>")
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


NAV = [("/", "Blog", "blog"), ("/archive/", "Archive", "archive")]


def page(cfg, title, body, current, path, description=None, noindex=False):
    site = cfg["title"]
    full_title = site if title is None else f"{title} | {site}"
    desc = description or cfg["short_description"]
    nav = []
    for href, label, key in NAV:
        cur = ' aria-current="page"' if key == current else ""
        nav.append(f'<li><a href="{href}"{cur}>{esc(label)}</a></li>')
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

    return cfg, posts


def build(root, out):
    root, out = Path(root).resolve(), Path(out).resolve()
    if out in (root, root.parent, Path("/"), Path.home()) or root.is_relative_to(out):
        raise BuildError(f"refusing to wipe {out}")
    _IMAGE_REFS.clear()
    cfg, posts = load_all(root)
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

    # 404
    files["404.html"] = page(
        cfg, "Not found",
        '<h1>?FILE NOT FOUND ERROR</h1>\n<p>READY.<span class="cursor"></span></p>\n<p><a href="/">Back to the blog</a></p>',
        "", "/404.html", noindex=True)

    base = f"https://{cfg['domain']}"
    files["robots.txt"] = f"User-agent: *\nAllow: /\nSitemap: {base}/sitemap.xml\n"
    urls = ["/", "/archive/"] + [f"/posts/{p['slug']}/" for p in posts]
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

    # Images (validated one by one; every image a post uses must exist)
    images = {}
    idir = root / "images"
    if idir.is_symlink() or (idir.exists() and not idir.is_dir()):
        raise BuildError("images: must be a plain folder")
    if idir.is_dir():
        for path in sorted(idir.iterdir()):
            if path.name != ".gitkeep":
                images[path.name] = load_image(path)
    for ref in sorted(_IMAGE_REFS):
        if ref.rsplit("/", 1)[1] not in images:
            raise BuildError(f"a post uses {ref} but images/{ref.rsplit('/', 1)[1]} does not exist")

    if out.exists():
        shutil.rmtree(out)
    for rel, content in files.items():
        target = out / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    for name, data in images.items():
        target = out / "images" / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    return len(posts)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=str(ROOT))
    ap.add_argument("--out", default=str(ROOT / "dist"))
    a = ap.parse_args()
    try:
        np_ = build(a.root, a.out)
    except BuildError as e:
        print(f"BUILD FAILED: {e}", file=sys.stderr)
        sys.exit(1)
    print(f"Built {np_} post(s) into {a.out}")


if __name__ == "__main__":
    main()
