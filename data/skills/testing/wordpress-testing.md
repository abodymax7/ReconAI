---
name: WordPress testing
description: Low-noise content checks on WordPress sites (testing part of the original WordPress skill).
triggers: wordpress, wp-content, wp-json, wp-includes, woocommerce
tools:
always: false
kind: technology
---

Use after the analysis has confirmed WordPress (see the Analysis skill "Technology-specific signals").

Testing (low-noise first):
- ffuf dirs mode on `<site>/wp-content/plugins/` with a small plugin wordlist if one is available, otherwise
  rely on crawled/archived URLs for plugin slugs.
- ffuf files mode on the site root with `files/quickhits.txt` for `wp-config.php.bak`, `.wp-config.php.swp`,
  `debug.log` under `/wp-content/`.
- Run the `apidocs`-style review manually on `/wp-json/` output: organize namespaces and routes for manual
  authorization testing.
