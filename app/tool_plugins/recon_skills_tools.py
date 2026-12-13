"""Recon tools added for the Recon Skills (methodologies distilled from recent HackerOne reports).

No new binaries: three stdlib helpers in app/helpers and a recon profile of the existing ffuf installation.
  wpprobe        WordPress / forum public surface (REST index, users, author archives & sitemaps, version, XML-RPC,
                 debug.log, media-library archives, plugin slugs) — read-only
  extlinks       external links on pages: listable cloud buckets, dead GitHub/GitLab/npm links (takeover
                 candidates), shared Google/OneDrive documents, social profiles to verify
  pdfmeta        PDF Producer/Creator metadata — fingerprints server-side HTML-to-PDF renderers and internal names
  ffuf-exposure  ffuf (same binary as the Testing tool) restricted to curated exposure / platform-endpoint lists
"""
from app.tools import Ffuf, Invocation, PyHelper, _write, finding, rec

SEV = {"info", "low", "medium", "high", "critical"}


class _Helper(PyHelper):
    phase, active, produces = "recon", True, "finding"
    category = "CMS & content"

    def to_records(self, j):
        out = [finding(self.id, j.get("check", "check"), j["url"], f"{self.name}: {j.get('check')}",
                       j.get("severity") if j.get("severity") in SEV else "info", j.get("evidence", ""),
                       category=self.id, **{k: v for k, v in j.items() if k in ("version", "plugins", "namespaces",
                                                                                 "notable", "files", "meta", "page",
                                                                                 "route", "kind")})]
        if j.get("check") in ("plugin rest route", "rest batch endpoint", "forum post type exposed in REST"):
            out.append(rec("url", j["url"], self.id, data={"from": j.get("check")}))
        return out


class WpProbe(_Helper):
    id, name, stage, consumes, script = "wpprobe", "WP probe", 37, "live", "wpprobe.py"
    description = ("WordPress/forum public-surface probe (~20 read-only requests per site): REST index and plugin "
                   "namespaces/routes (bbPress, BuddyPress, Jet, ACF/SCF, batch), REST users, ?author=N archives and "
                   "author sitemaps (emails as display names), version (generator/feed), XML-RPC methods, "
                   "wp-content/debug.log, media-library archives (zip/sql), plugin slugs + versions in page source.")
    options = [{"key": "authors", "label": "Author IDs to sample (?author=1..N)", "type": "number", "default": 3,
                "min": 0, "max": 10},
               {"key": "max_targets", "label": "Max sites", "type": "number", "default": 10, "min": 1, "max": 50}]

    def build(self, ctx):
        f = _write(ctx, "wpprobe.in", ctx.inputs[: self.opt(ctx, "max_targets")])
        return [Invocation(self.base_cmd(ctx, f) + ["--authors", str(self.opt(ctx, "authors"))])]


class ExtLinks(_Helper):
    id, name, stage, consumes, script = "extlinks", "External links", 38, "live", "extlinks.py"
    category = "Exposure & takeover"
    description = ("Audits links that leave the site on the given pages: checks whether linked S3/GCS/Azure/Spaces "
                   "buckets are publicly listable and whether linked GitHub/GitLab/npm accounts or packages still "
                   "exist (404 = takeover candidate), and lists shared Google/OneDrive/Dropbox documents and social "
                   "profiles for manual review. One request per distinct external target.")
    options = [{"key": "max_pages", "label": "Max pages to read", "type": "number", "default": 20, "min": 1, "max": 200}]

    def build(self, ctx):
        f = _write(ctx, "extlinks.in", ctx.inputs)
        return [Invocation(self.base_cmd(ctx, f) + ["--max-pages", str(self.opt(ctx, "max_pages"))])]


class PdfMeta(_Helper):
    id, name, stage, consumes, script = "pdfmeta", "PDF metadata", 39, "live", "pdfmeta.py"
    category = "Fingerprinting"
    description = ("Reads Producer/Creator/Author metadata of PDFs (give PDF URLs, or pages to follow their .pdf "
                   "links). Identifies server-side HTML-to-PDF engines (ABCpdf, wkhtmltopdf, headless Chrome, "
                   "PhantomJS, DOMPDF, …), software versions and internal usernames.")
    options = [{"key": "max_pdfs", "label": "Max PDFs", "type": "number", "default": 20, "min": 1, "max": 100}]

    def build(self, ctx):
        f = _write(ctx, "pdfmeta.in", ctx.inputs)
        return [Invocation(self.base_cmd(ctx, f) + ["--max-pdfs", str(self.opt(ctx, "max_pdfs"))])]


class FfufExposure(Ffuf):
    """Recon profile of the existing ffuf: files mode, curated lists only, no extensions/recursion."""
    id, name, category, stage = "ffuf-exposure", "FFuf exposure check", "Exposure & takeover", 40
    consumes, produces, active, phase = "live", "fuzz", True, "recon"
    LISTS = [["custom/exposure-files.txt", "Exposed files: logs, debug, configs, backups, docs (recon skills)"],
             ["custom/platform-endpoints.txt", "Platform endpoints: WordPress, Umbraco, Shopify, ASP.NET, Laravel, …"],
             ["files/quickhits.txt", "quickhits (broad)"]]
    FIXED = {"mode": "files", "extensions": "", "recursion": False,
             "match_codes": "200,204,301,302,307,401,403,405"}
    description = ("Sensitive-file and platform-endpoint discovery with the existing ffuf binary, limited to curated "
                   "lists built from disclosed reports (debug.log, debug.txt, phpinfo, trace.axd, metrics, "
                   "wp-config copies, backups, swagger/openapi, Umbraco/Shopify/Laravel/ASP.NET endpoints). "
                   "Content fuzzing with big lists stays in Testing (ffuf).")
    options = [{"key": "wordlist", "label": "List", "type": "select", "default": "custom/exposure-files.txt",
                "choices": LISTS},
               {"key": "max_targets", "label": "Max base URLs", "type": "number", "default": 10, "min": 1, "max": 50},
               {"key": "max_time", "label": "Max time per URL (minutes)", "type": "number", "default": 3, "min": 1,
                "max": 15}]

    def available(self):
        from app.tools import binary
        import os
        b = binary("ffuf")
        return bool(b) and os.path.exists(b)

    def opt(self, ctx, key):
        if key in self.FIXED:
            return self.FIXED[key]
        return super().opt(ctx, key)


TOOLS = [WpProbe(), ExtLinks(), PdfMeta(), FfufExposure()]
