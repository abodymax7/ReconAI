---
name: Forum sites: public activity stream leaking posts from private forums
description: Select when a WordPress community uses bbPress + BuddyPress (forums, groups, activity feed).
triggers: bbpress, buddypress, forums, /forums/, activity, community, groups, topic
tools: httpx, wpprobe, katana
always: false
kind: real-world
report: HackerOne report 4053546
disclosed: 2026-10-10
vuln: Information disclosure of private forum topics via the BuddyPress activity stream
tech: WordPress community/forum sites running bbPress with BuddyPress
related: 
source: https://hackerone.com/reports/4053546 (WordPress (bbPress/BuddyPress), disclosed 2026-10-10); methodology summarized in ReconAI's own words
---

## Original report
- HackerOne report 4053546 — https://hackerone.com/reports/4053546
- Program: WordPress (bbPress/BuddyPress) · disclosed 2026-10-10 · severity: medium
- Vulnerability: Information disclosure of private forum topics via the BuddyPress activity stream
- Target type: WordPress community/forum sites running bbPress with BuddyPress
- Recon tools named by the researcher: none named — curl against the public REST activity route

## How the researcher got there (recon → finding)
Topics posted in a public sub-forum nested under a private forum were broadcast to BuddyPress's public activity stream with title and full body, although the topic permalink itself returned 404 to the same anonymous viewer. Reading `/wp-json/buddypress/v1/activity` anonymously showed the content.

## Select this skill when
- wpprobe shows a `buddypress/v1` namespace or bbPress post types
- site has `/forums/`, `/groups/`, `/activity/` sections

## Run the same methodology (ReconAI tools, in order)
1. httpx — WordPress
2. wpprobe — BuddyPress/bbPress namespaces, public activity stream check
3. katana — forum structure (private vs public forums, sub-forums)
4. analysis: compare items in the activity feed with what topic permalinks allow anonymously

## Look for in the results
- activity items whose links 404 anonymously
- forum names marked private/hidden appearing in the feed
- full topic/reply bodies in `content.rendered`

## Hand-off and boundaries
Read only the public feed; do not register accounts or post (posting is out of this agent's scope).
