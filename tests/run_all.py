#!/usr/bin/env python3
"""Security and quality test suite for the site. Standard library only.

Run:  python3 tests/run_all.py
Also runs in CI before every deploy, so a bad post cannot ship.
"""
import html
import re
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import xml.etree.ElementTree as ET
from html.parser import HTMLParser
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import build  # noqa: E402

ALLOWED_TAGS = {
    "html", "head", "meta", "title", "link", "body", "a", "div", "header", "p", "nav", "ul",
    "ol", "li", "main", "article", "section", "footer", "hr", "span", "em", "strong", "code",
    "pre", "blockquote", "time", "br", "h1", "h2", "h3", "h4", "h5", "h6",
}
ALLOWED_ATTRS = {
    "html": {"lang"}, "meta": {"charset", "http-equiv", "content", "name"},
    "link": {"rel", "href", "type", "title"}, "a": {"href", "rel", "class", "aria-current"},
    "time": {"datetime"}, "div": {"class"}, "p": {"class", "aria-hidden"},
    "section": {"class"}, "article": {"class"}, "ul": {"class"}, "nav": {"aria-label"},
    "main": {"id"}, "span": {"class"}, "h2": {"class"},
}


class Audit(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.problems = []
        self.hrefs = []

    def handle_starttag(self, tag, attrs):
        if tag not in ALLOWED_TAGS:
            self.problems.append(f"disallowed tag <{tag}>")
        for k, v in attrs:
            if k.startswith("on") or k == "style" or k == "srcdoc":
                self.problems.append(f"dangerous attribute {k} on <{tag}>")
            if k not in ALLOWED_ATTRS.get(tag, set()):
                self.problems.append(f"unexpected attribute {k} on <{tag}>")
            if k == "href":
                self.hrefs.append((tag, v or ""))

    handle_startendtag = handle_starttag


def audit_html(text):
    a = Audit()
    a.feed(text)
    a.close()
    for tag, href in a.hrefs:
        if tag == "link":
            if href.startswith("https://harryjamestanner.com/"):
                continue  # canonical URL on our own domain
            if not (href.startswith("/") and not href.startswith("//")):
                a.problems.append(f"<link> to non-local {href!r}")
            continue
        if href == "#main":
            continue  # skip link
        if not re.match(r"^(/(?!/)|https?://)", href):
            a.problems.append(f"bad href scheme {href[:40]!r}")
        if re.match(r"(?i)^\s*(javascript|data|vbscript|file|blob):", href):
            a.problems.append(f"dangerous href {href[:40]!r}")
    return a.problems


PAYLOADS = [
    "<script>alert(1)</script>",
    "<img src=x onerror=alert(1)>",
    "<svg/onload=alert(1)>",
    "<iframe src=javascript:alert(1)></iframe>",
    "<a href=\"javascript:alert(1)\">x</a>",
    "[x](javascript:alert(1))",
    "[x](JaVaScRiPt:alert(1))",
    "[x]( javascript:alert(1))",
    "[x](&#106;avascript:alert(1))",
    "[x](data:text/html,<script>alert(1)</script>)",
    "[x](vbscript:msgbox(1))",
    "[x](//evil.example/x)",
    "[x](https://good.example" + "@" + "evil.example/)",
    "[x](https://a.example/\"onmouseover=\"alert(1))",
    "[x](https://a.example/'onmouseover='alert(1))",
    "[x](https://a.example/<script>)",
    "[[x](https://a.example)](https://b.example)",
    "![img](https://tracker.example/p.gif)",
    "![x](x\" onerror=\"alert(1))",
    "**<b onclick=alert(1)>**",
    "*<u>*",
    "`</code><script>alert(1)</script>`",
    "```\n</code></pre><script>alert(1)</script>\n```",
    "    </pre><script>alert(1)</script>",
    "&lt;script&gt;alert(1)&lt;/script&gt;",
    "&#x3C;script&#x3E;alert(1)",
    "<!-- --><script>alert(1)</script>",
    "<style>body{display:none}</style>",
    "<meta http-equiv=refresh content=0;url=https://evil.example>",
    "<base href=https://evil.example/>",
    "<form action=https://evil.example><input name=x></form>",
    "<math><mtext></mtext></math>",
    "]]></description><script>alert(1)</script>",
    "# <script>alert(1)</script>",
    "> <script>alert(1)</script>",
    "- <script>alert(1)</script>",
    "1. <img src=x onerror=alert(1)>",
    "\u202e txet desrever \u202c",
]


class Fixture:
    def __enter__(self):
        self.dir = Path(tempfile.mkdtemp(prefix="ws-test-"))
        for name in ("site.json", "content", "static", "posts", "comments"):
            src = ROOT / name
            if src.is_dir():
                shutil.copytree(src, self.dir / name, symlinks=True)
            elif src.exists():
                shutil.copy(src, self.dir / name)
        (self.dir / "posts").mkdir(exist_ok=True)
        (self.dir / "comments").mkdir(exist_ok=True)
        for f in (self.dir / "posts").glob("*"):
            f.unlink()
        for f in (self.dir / "comments").glob("*"):
            f.unlink()
        return self

    def __exit__(self, *a):
        shutil.rmtree(self.dir, ignore_errors=True)

    def post(self, name, title="T", body="b", extra="", folder="posts"):
        (self.dir / folder / name).write_text(f"---\ntitle: {title}\n{extra}---\n\n{body}\n", encoding="utf-8")

    def raw(self, name, data, folder="posts"):
        p = self.dir / folder / name
        p.write_bytes(data if isinstance(data, bytes) else data.encode("utf-8"))
        return p

    def build(self):
        out = self.dir / "dist"
        build.build(self.dir, out)
        return out


class TestXSSFuzz(unittest.TestCase):
    def test_markdown_payloads_stay_inert(self):
        for payload in PAYLOADS:
            with self.subTest(payload=payload):
                rendered = build.markdown(payload)
                problems = audit_html(f"<div>{rendered}</div>")
                self.assertEqual(problems, [], f"{payload!r} -> {rendered!r}")
                self.assertNotRegex(rendered.lower(), r"<script|<img|<iframe|<svg|<style|<form|<base|<meta")

    def test_full_pages_with_hostile_posts(self):
        with Fixture() as fx:
            for i, payload in enumerate(PAYLOADS):
                if "\u202e" in payload:
                    continue  # rejected at read time, covered below
                fx.post(f"2026-01-{i % 28 + 1:02d}-p{i}.md", title=payload.replace("\n", " "), body=payload)
            out = fx.build()
            for page in out.rglob("*.html"):
                problems = audit_html(page.read_text("utf-8"))
                self.assertEqual(problems, [], f"{page.relative_to(out)}: {problems[:3]}")

    def test_hostile_comment_fields(self):
        with Fixture() as fx:
            fx.raw("2026-01-01-a.md", "---\nfrom: <script>x</script>\n---\nhi\n", "comments")
            with self.assertRaises(build.BuildError):
                fx.build()
            fx.raw("2026-01-01-a.md", "---\nfrom: Bob\non: \"><script>alert(1)</script>\n---\n<script>1</script>\n", "comments")
            out = fx.build()
            self.assertEqual(audit_html((out / "comments/index.html").read_text()), [])

    def test_feed_is_wellformed_xml_with_hostile_text(self):
        with Fixture() as fx:
            fx.post("2026-01-01-x.md", title="]]> & <b> \"q\" 'a'", body="]]> <![CDATA[ & </description><x/>")
            out = fx.build()
            root = ET.fromstring((out / "feed.xml").read_text("utf-8"))
            self.assertEqual(root.tag, "rss")
            ET.fromstring((out / "sitemap.xml").read_text("utf-8"))


class TestInputRejection(unittest.TestCase):
    def rejects(self, fx):
        with self.assertRaises(build.BuildError):
            fx.build()

    def test_bad_file_names(self):
        for name in ["my post.md", "2026-01-01-UPPER.md", "2026-01-01-.md", "2026-01-01-..md",
                     "2026-1-1-x.md", "x.md", "2026-01-01-a_b.md", "2026-01-01-a--b.md",
                     "2026-01-01-x.md.txt", "2026-01-01-x.html", ".2026-01-01-x.md", "index.md"]:
            with self.subTest(name=name), Fixture() as fx:
                fx.raw(name, "---\ntitle: t\n---\nb")
                self.rejects(fx)

    def test_impossible_dates(self):
        for d in ["2026-02-30", "2026-13-01", "2026-00-10", "0000-01-01"]:
            with self.subTest(d=d), Fixture() as fx:
                fx.raw(f"{d}-x.md", "---\ntitle: t\n---\nb")
                self.rejects(fx)

    def test_symlink_post_rejected(self):
        with Fixture() as fx:
            (fx.dir / "posts" / "2026-01-01-link.md").symlink_to("/etc/passwd")
            self.rejects(fx)

    def test_symlink_static_and_content_rejected(self):
        with Fixture() as fx:
            (fx.dir / "static" / "evil.css").symlink_to("/etc/passwd")
            self.rejects(fx)
        with Fixture() as fx:
            (fx.dir / "content" / "bio.md").unlink()
            (fx.dir / "content" / "bio.md").symlink_to("/etc/passwd")
            self.rejects(fx)

    def test_directory_in_posts_rejected(self):
        with Fixture() as fx:
            (fx.dir / "posts" / "sub.md").mkdir()
            self.rejects(fx)

    def test_script_in_static_rejected(self):
        for n in ("x.js", "x.html", "x.xml", "x.svg.js"):
            with self.subTest(n=n), Fixture() as fx:
                (fx.dir / "static" / n).write_text("alert(1)")
                self.rejects(fx)

    def test_oversize_rejected(self):
        with Fixture() as fx:
            fx.raw("2026-01-01-big.md", "---\ntitle: t\n---\n" + "a" * (build.MAX_FILE_BYTES + 1))
            self.rejects(fx)

    def test_invalid_utf8_rejected(self):
        with Fixture() as fx:
            fx.raw("2026-01-01-bad.md", b"---\ntitle: t\n---\n\xff\xfe\xfa")
            self.rejects(fx)

    def test_hidden_characters_rejected(self):
        for ch in ["\u202e", "\u202a", "\u2066", "\u2029", "\ufeff", "\x00", "\x1b", "\x85"]:
            with self.subTest(ch=repr(ch)), Fixture() as fx:
                fx.raw("2026-01-01-h.md", f"---\ntitle: t\n---\nhello {ch} world")
                self.rejects(fx)

    def test_front_matter_abuse(self):
        cases = {
            "no front matter": "just text",
            "unclosed": "---\ntitle: t\nbody",
            "unknown key": "---\ntitle: t\nlayout: evil\n---\nb",
            "dup key": "---\ntitle: a\ntitle: b\n---\nb",
            "missing title": "---\ndraft: false\n---\nb",
            "empty title": "---\ntitle:\n---\nb",
            "bad draft": "---\ntitle: t\ndraft: maybe\n---\nb",
            "long title": "---\ntitle: " + "a" * 500 + "\n---\nb",
            "yaml tag": "---\ntitle: !!python/object/apply:os.system ['id']\n---\nb",
        }
        for label, text in cases.items():
            with self.subTest(label=label), Fixture() as fx:
                fx.raw("2026-01-01-x.md", text)
                if label == "yaml tag":
                    # accepted only as inert literal text, never interpreted
                    out = fx.build()
                    self.assertEqual(audit_html((out / "index.html").read_text()), [])
                else:
                    self.rejects(fx)

    def test_duplicate_slug_rejected(self):
        with Fixture() as fx:
            fx.post("2026-01-01-same.md")
            fx.post("2026-01-02-same.md")
            self.rejects(fx)

    def test_drafts_never_published(self):
        with Fixture() as fx:
            fx.post("2026-01-01-secret-draft.md", title="TOPSECRETDRAFT", extra="draft: true\n")
            fx.post("2026-01-02-public.md", title="PUBLICPOST")
            out = fx.build()
            blob = "".join(p.read_text("utf-8") for p in out.rglob("*") if p.is_file())
            self.assertNotIn("TOPSECRETDRAFT", blob)
            self.assertNotIn("secret-draft", blob)
            self.assertIn("PUBLICPOST", blob)

    def test_refuses_to_wipe_dangerous_output_dirs(self):
        with Fixture() as fx:
            real_rmtree = build.shutil.rmtree

            def never_delete(*a, **k):
                raise AssertionError(f"rmtree was reached for {a}")

            build.shutil.rmtree = never_delete  # safety net: nothing can really be deleted here
            try:
                for bad in (fx.dir, fx.dir.parent, Path("/"), Path.home()):
                    with self.subTest(bad=str(bad)), self.assertRaises(build.BuildError):
                        build.build(fx.dir, bad)
            finally:
                build.shutil.rmtree = real_rmtree


class TestRobustness(unittest.TestCase):
    def timed(self, text, limit=3.0):
        t = time.time()
        out = build.markdown(text)
        self.assertLess(time.time() - t, limit, f"slow on {text[:30]!r}")
        return out

    def test_pathological_inputs_are_fast_and_safe(self):
        big = 150_000
        for text in ["*" * big, "[" * big, "[a](" * (big // 4), "**a*" * (big // 4), "`" * big,
                     ">" * big, "> " * 20000, "- " * 40000, "# " * 40000, "1. " * 40000,
                     "[a](" + "b" * big + ")", "\n".join(["> " * i for i in range(1, 300)]),
                     "[[[[[[[[x](https://a.example)](https://a.example)](https://a.example)](https://a.example)", "```\n" * 50000,
                     "    \n" * 50000, "a\n" * 100000]:
            with self.subTest(text=text[:20]):
                out = self.timed(text)
                self.assertEqual(audit_html(f"<div>{out}</div>"), [])

    def test_deep_blockquotes_do_not_crash(self):
        out = self.timed(">" * 5000 + " hi")
        self.assertIn("hi", out)


class TestBuildOutput(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fx = Fixture().__enter__()
        cls.fx.post("2026-03-01-hello.md", title="Hello", body="A [link](https://example.org/) and [local](/archive/).")
        cls.fx.post("2026-04-01-second.md", title="Second", body="text")
        cls.fx.raw("2026-04-02-ann.md", "---\nfrom: Ann\non: hello\n---\nNice.", "comments")
        cls.out = cls.fx.build()
        cls.real = ROOT / "dist"
        build.build(ROOT, cls.real)

    @classmethod
    def tearDownClass(cls):
        cls.fx.__exit__()

    def pages(self):
        yield from self.out.rglob("*.html")
        yield from self.real.rglob("*.html")

    def test_every_page_passes_audit(self):
        for p in self.pages():
            self.assertEqual(audit_html(p.read_text("utf-8")), [], str(p))

    def test_every_page_has_csp_and_no_script(self):
        for p in self.pages():
            t = html.unescape(p.read_text("utf-8"))
            self.assertIn("Content-Security-Policy", t, str(p))
            self.assertIn("default-src 'none'", t)
            self.assertNotIn("'unsafe-inline'", t)
            self.assertNotIn("'unsafe-eval'", t)
            self.assertNotRegex(t.lower(), r"<script|<iframe|<object|<embed|<form|<img|style=")

    def test_external_links_have_noopener(self):
        t = (self.out / "posts/hello/index.html").read_text("utf-8")
        self.assertRegex(t, r'<a href="https://example.org/" rel="noopener noreferrer">')
        self.assertIn('<a href="/archive/">local</a>', t)

    def test_expected_files_exist(self):
        for f in ["index.html", "archive/index.html", "comments/index.html", "bio/index.html",
                  "404.html", "feed.xml", "CNAME", ".nojekyll", "style.css", "favicon.svg", "robots.txt"]:
            self.assertTrue((self.real / f).exists(), f)
        self.assertEqual((self.real / "CNAME").read_text().strip(), "harryjamestanner.com")

    def test_ordering_and_pager(self):
        idx = (self.out / "index.html").read_text("utf-8")
        self.assertLess(idx.index("Second"), idx.index("Hello"))
        arch = (self.out / "archive/index.html").read_text("utf-8")
        self.assertIn("<h2>2026</h2>", arch)

    def test_only_expected_files_in_dist(self):
        allowed = re.compile(r"^(index\.html|404\.html|CNAME|\.nojekyll|style\.css|favicon\.svg|robots\.txt|"
                             r"feed\.xml|sitemap\.xml|(archive|comments|bio)/index\.html|posts/[a-z0-9-]+/index\.html)$")
        for out in (self.out, self.real):
            for f in out.rglob("*"):
                if f.is_file():
                    self.assertRegex(str(f.relative_to(out)), allowed)

    def test_css_is_self_contained(self):
        css = (ROOT / "static/style.css").read_text()
        self.assertNotRegex(css, r"(?i)@import|url\(|expression\(|javascript:|behavior:|-moz-binding")
        svg = (ROOT / "static/favicon.svg").read_text()
        self.assertNotRegex(svg, r"(?i)<script|\son\w+=|href=|<foreignObject|<image|<use")

    def test_contrast(self):
        css = (ROOT / "static/style.css").read_text()
        v = dict(re.findall(r"--([a-z]+):(#[0-9a-f]{6})", css))

        def lum(h):
            c = [int(h[i:i + 2], 16) / 255 for i in (1, 3, 5)]
            c = [x / 12.92 if x <= 0.03928 else ((x + 0.055) / 1.055) ** 2.4 for x in c]
            return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2]

        def ratio(a, b):
            la, lb = sorted((lum(a), lum(b)), reverse=True)
            return (la + 0.05) / (lb + 0.05)

        for fg in ("text", "dim", "gold", "link", "visited"):
            self.assertGreaterEqual(ratio(v[fg], v["screen"]), 4.5, f"{fg} on screen")
        self.assertGreaterEqual(ratio(v["deep"], v["link"]), 4.5, "hover state")
        self.assertGreaterEqual(ratio(v["screen"], v["text"]), 4.5, "current nav")


class TestPrivacy(unittest.TestCase):
    """Nothing personal may be in the repo or in the built site."""
    EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+\.[A-Za-z]{2,}")
    SECRET = re.compile(r"(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|gho_[A-Za-z0-9]{20,}|"
                        r"AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|"
                        r"xox[baprs]-[A-Za-z0-9-]{10,})")
    BAD_WORDS = re.compile(r"(?i)claude|anthropic|session_[0-9a-z]{8}|/home/|/root/|/tmp/|\bsandbox\b|localhost")

    def repo_files(self):
        for p in ROOT.rglob("*"):
            if p.is_file() and not any(part in (".git", "__pycache__", "node_modules") for part in p.parts):
                yield p

    def test_no_emails_or_secrets_anywhere(self):
        for p in self.repo_files():
            try:
                t = p.read_text("utf-8")
            except UnicodeDecodeError:
                continue
            self.assertIsNone(self.EMAIL.search(t), f"email-like text in {p.relative_to(ROOT)}")
            self.assertIsNone(self.SECRET.search(t), f"secret-like text in {p.relative_to(ROOT)}")

    # Posts and comments are the author's own writing, so they may mention anything and link
    # anywhere. These two checks cover everything ELSE (templates, bio, settings, styles) by
    # building the site with no posts or comments at all. Emails and secrets are still blocked
    # everywhere, posts included, by test_no_emails_or_secrets_anywhere.
    def template_only_site(self):
        fx = Fixture().__enter__()
        self.addCleanup(fx.__exit__)
        return fx.build()

    def test_site_content_has_no_identifying_leaks(self):
        dist = self.template_only_site()
        scan = [p for p in dist.rglob("*") if p.is_file()]
        for d in ("content", "static"):
            scan += [p for p in (ROOT / d).rglob("*") if p.is_file()]
        scan += [ROOT / "site.json"]
        for p in scan:
            t = p.read_text("utf-8")
            self.assertIsNone(self.BAD_WORDS.search(t), f"leak-ish text in {p.name}: {self.BAD_WORDS.search(t)}")
            self.assertNotRegex(t, r"(?i)github\.(com|io)", str(p))
            self.assertNotRegex(t, r"(?i)(twitter|linkedin|facebook|instagram|mailto:)", str(p))

    def test_no_third_party_hosts_in_built_site(self):
        for p in self.template_only_site().rglob("*"):
            if p.is_file():
                hosts = set(re.findall(r"https?://([A-Za-z0-9.-]+)", p.read_text("utf-8")))
                self.assertLessEqual(hosts, {"harryjamestanner.com", "www.sitemaps.org", "www.w3.org"}, f"{p}: {hosts}")


class TestWorkflowSecurity(unittest.TestCase):
    def setUp(self):
        self.wf = (ROOT / ".github/workflows/deploy.yml").read_text()

    def test_actions_pinned_to_full_sha(self):
        uses = re.findall(r"^\s*-?\s*uses:\s*(\S+)", self.wf, re.M)
        self.assertGreaterEqual(len(uses), 3)
        for u in uses:
            self.assertRegex(u, r"^[\w.-]+/[\w.-]+@[0-9a-f]{40}$", u)

    def test_default_permissions_are_empty_and_scoped(self):
        self.assertRegex(self.wf, r"(?m)^permissions:\s*\{\}\s*$")
        grants = re.findall(r"(?m)^\s+(\w[\w-]*):\s*(read|write)\s*$", self.wf)
        self.assertEqual(sorted(grants), sorted([("contents", "read"), ("pages", "write"), ("id-token", "write")]))

    def test_safe_triggers(self):
        for bad in ("pull_request_target", "pull_request:", "issue_comment", "issues:", "workflow_run", "fork"):
            self.assertNotIn(bad, self.wf)
        self.assertRegex(self.wf, r"(?m)^on:\n\s+push:\n\s+branches:\s*\[main\]")

    def test_no_expression_injection_in_run_steps(self):
        for block in re.findall(r"run:\s*\|?\s*\n?(.*?)(?=\n\s*-\s|\n\S|\Z)", self.wf, re.S):
            self.assertNotIn("${{", block)

    def test_misc_hardening(self):
        self.assertIn("persist-credentials: false", self.wf)
        self.assertIn("github.actor == github.repository_owner", self.wf)
        self.assertNotIn("secrets.", self.wf)
        self.assertIn("python3 tests/run_all.py", self.wf)
        self.assertRegex(self.wf, r"(?m)^\s+timeout-minutes:")
        self.assertTrue((ROOT / ".github/dependabot.yml").exists())
        self.assertTrue((ROOT / ".github/CODEOWNERS").exists())


class TestRepoHygiene(unittest.TestCase):
    def test_builder_has_no_dangerous_calls(self):
        src = (ROOT / "build.py").read_text()
        for bad in ("eval(", "exec(", "subprocess", "os.system", "pickle", "yaml.load", "__import__",
                    "urllib.request", "socket", "requests"):
            self.assertNotIn(bad, src, bad)
        imports = set(re.findall(r"^(?:import|from)\s+([\w.]+)", src, re.M))
        stdlib_ok = {"argparse", "html", "json", "re", "shutil", "sys", "unicodedata", "datetime", "pathlib", "urllib.parse"}
        self.assertLessEqual(imports, stdlib_ok)

    def test_no_dependency_manifests(self):
        for n in ("package.json", "requirements.txt", "Pipfile", "pyproject.toml", "go.mod", "Gemfile"):
            self.assertFalse((ROOT / n).exists(), n)

    def test_no_executable_content_files(self):
        for d in ("posts", "comments", "content", "static"):
            for p in (ROOT / d).glob("*"):
                self.assertFalse(p.stat().st_mode & 0o111, f"{p} is executable")


class TestSetupScript(unittest.TestCase):
    def run_script(self, arg):
        env = dict(os.environ, DRY_RUN="1")
        return subprocess.run(["bash", str(ROOT / "scripts/setup-github.sh"), arg],
                              capture_output=True, text=True, env=env, timeout=30)

    def test_dry_run_emits_valid_calls(self):
        r = self.run_script("someone/wood-shavings")
        self.assertEqual(r.returncode, 0, r.stderr)
        for needle in ("required_signatures", "non_fast_forward", "deletion", "harryjamestanner.com",
                       "https_enforced", "secret_scanning_push_protection", "custom_branch_policies"):
            self.assertIn(needle, r.stdout)

    def test_rejects_injection_in_repo_argument(self):
        for bad in ("a/b;rm -rf /", "a/b$(id)", "../x", "a b/c", "", "a/b\nc"):
            with self.subTest(bad=bad):
                self.assertEqual(self.run_script(bad).returncode, 2)


if __name__ == "__main__":
    unittest.main(verbosity=1)
