---
name: Forum sites: private topics readable through core REST single-item routes
description: Select when a bbPress forum exposes `topic`/`reply`/`forum` routes in its REST index.
triggers: bbpress, forums, wp-json/wp/v2/topic, wp-json/wp/v2/reply, topic, reply, private forum
tools: httpx, wpprobe, katana
always: false
kind: real-world
report: HackerOne report 3801107
disclosed: 2026-10-12
vuln: Unauthenticated read of private/hidden forum topics and replies via /wp-json/wp/v2/topic/{id}
tech: WordPress forums (bbPress 2.7 development line exposes forum/topic/reply post types to REST)
related: 
source: https://hackerone.com/reports/3801107 (WordPress (bbPress), disclosed 2026-10-12); methodology summarized in ReconAI's own words
---

## Original report
- HackerOne report 3801107 — https://hackerone.com/reports/3801107
- Program: WordPress (bbPress) · disclosed 2026-10-12 · severity: critical
- Vulnerability: Unauthenticated read of private/hidden forum topics and replies via /wp-json/wp/v2/topic/{id}
- Target type: WordPress forums (bbPress 2.7 development line exposes forum/topic/reply post types to REST)
- Recon tools named by the researcher: none named — iterated `/wp-json/wp/v2/topic/1..10` anonymously

## How the researcher got there (recon → finding)
bbPress hides private forum content with a query filter that the core REST single-item endpoint skips. Topics and replies are stored as `publish`, so requesting them by ID through `/wp-json/wp/v2/topic/<id>` returned private content to anonymous users; iterating a few IDs found the restricted ones.

## Select this skill when
- wpprobe reports 'forum post type exposed in REST'
- the forum has private/hidden or members-only areas

## Run the same methodology (ReconAI tools, in order)
1. httpx — WordPress
2. wpprobe — REST routes for topic/reply/forum
3. katana — public topic IDs to learn the ID range
4. analysis: request a handful of IDs between public ones; compare REST single-item vs collection vs front-end

## Look for in the results
- 200 with content for IDs whose front-end URL 404s
- parent forum IDs that are private/hidden

## Hand-off and boundaries
Sample a few IDs only; do not mass-download members-only content.
