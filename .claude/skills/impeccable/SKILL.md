---
name: impeccable
description: "Use when changing, reviewing or polishing how the 청미르 RAS homepage looks or reads: layout, type, color, spacing, wording, motion, accessibility, phone and tablet fit. Text-only design rules adapted from Impeccable."
user-invocable: true
argument-hint: "[audit · polish · layout · typeset · colorize · clarify · adapt · distill · harden · onboard · animate · delight · bolder · quieter · optimize] [screen]"
license: Apache-2.0
---

# Impeccable design rules for 청미르 RAS

Text-only adaptation of [Impeccable](https://github.com/pbakaus/impeccable) by Paul Bakaus. See [NOTICE.md](NOTICE.md) for what was changed. There is no Impeccable program here: do not install, download or run one (`npx impeccable`, hooks, plugins) unless the user asks for it.

## This project comes first

Where a rule in `reference/` conflicts with this section, this section wins.

- **Users:** elementary students (grades 1 to 6) on phones and shared tablets, their teachers, and guardians. Write in Korean that a first grader can follow on student screens.
- **Kind of screen:** people come here to do a task. Read [operate.md](reference/operate.md) as the default, with warmth suited to children.
- **Keep the identity:** the Mir dragon, the school emblem, the Jua display face, rounded cards, and the R / A / S colors (`--r`, `--a`, `--s` in `public/index.html`). Existing emoji icons and gradients are part of the current look; do not strip them just because `craft-floor.md` discourages them. Suggest it and let the user decide.
- **Do not add:** rankings, special missions, 책마루 or RAS학교갤러리 content.
- **Do not weaken** login, shared-tablet or photo protections, or change stored data, for a visual reason.
- **Scope:** change only what was asked. A new overall look needs the user's explicit approval.
- **Live site:** merging to `main` deploys to the school's homepage. Show the user before and after screenshots and wait for their approval before merging.

## How to work

1. Read the code of the target screen in `public/index.html` and look at it rendered.
2. Open the one playbook below that fits the request.
3. Read [craft-floor.md](reference/craft-floor.md) just before editing.
4. Edit, reusing the CSS variables at the top of `public/index.html`.
5. Check with Playwright at phone (390px) and tablet (820px) widths: no overflow, readable contrast, touch targets of at least 44px, long names, empty and error states, reduced motion. Say what was not tested.

## Playbooks

| Request | File |
|---|---|
| Technical check, no edits | [audit](reference/audit.md) |
| Design review with scores | [critique-rubric](reference/critique-rubric.md) |
| Final cleanup | [polish](reference/polish.md) |
| Spacing, order, grouping | [layout](reference/layout.md) |
| Fonts and text sizes | [typeset](reference/typeset.md) |
| Color | [colorize](reference/colorize.md) |
| Clearer wording | [clarify](reference/clarify.md) |
| Phone, tablet, print | [adapt](reference/adapt.md) |
| Simplify a busy screen | [distill](reference/distill.md) |
| Errors, long text, edge cases | [harden](reference/harden.md) |
| First use and empty screens | [onboard](reference/onboard.md) |
| Motion | [animate](reference/animate.md) |
| Small joyful moments | [delight](reference/delight.md) |
| Stronger, or calmer | [bolder](reference/bolder.md), [quieter](reference/quieter.md) |
| Speed | [optimize](reference/optimize.md) |
