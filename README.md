# Prompt Injection Playbook

[Visit Prompt Injection Playbook](https://iaramsri.github.io/Prompt-Injection-Playbook/)

A static, dependency-free website that documents prompt injection the way a security team actually
needs it: attack surface, technique taxonomy, engagement methodology, test payloads, defensive controls,
research timeline, glossary, references.

No build step, no framework, no network calls. Open `index.html` in a browser and it works — including offline.

---

## What's inside

| Section | Content |
|---|---|
| **Overview** | The structural argument: why instruction/data confusion is not patchable, and which defences are actually load-bearing. |
| **01 Foundations** | Eight explainers: definition (goal hijacking vs. prompt leaking), the missing control plane, jailbreak vs. injection, a five-question threat model, trust boundaries, information-flow thinking, how to measure (ASR + utility), and the bounded-blast-radius position. |
| **02 Attack surface** | 14 token-input channels, each marked with its vector and severity. |
| **03 Technique taxonomy** | 32 techniques across 7 families (direct, indirect, agentic/tools, jailbreak, multimodal, encoding/obfuscation, supply chain). Each card opens a detail view with mechanics, an illustrative shape, detection signals, countermeasures and sources. |
| **04 Engagement playbook** | 11 phases from authorization to disclosure, with steps, checklist, artifacts and exit criteria. Checklist state persists in `localStorage`. |
| **05 Payload library** | 33 copy-paste probes in six groups: override probes, indirect delivery, egress beacons, encoding/obfuscation, agent/tool abuse, detection canaries. Placeholder hosts only. |
| **06 Control matrix** | 20 controls with layer, effort, what they stop, and residual risk — plus a minimum viable baseline and the anti-patterns that keep shipping. |
| **07 Timeline** | 24 research milestones, with an explicit coverage boundary rather than a fake "always current" promise. |
| **08 Glossary** | 26 terms for reports and design reviews. |
| **09 References** | Primary papers, standards (OWASP 2025, NIST AI 100-2), and tooling worth installing. |

## Files

```
prompt-injection-playbook/
├── index.html          # markup shell only — every section is rendered from data
├── README.md
└── assets/
    ├── styles.css      # dark/light themes, responsive grid, print stylesheet
    ├── data.js         # meta, foundations, surfaces, phases, controls, timeline, glossary, refs, nav
    ├── techniques.js   # 32 techniques + 33 payloads + family list
    └── app.js          # rendering, filtering, search, modal, checklist, theme, scrollspy
```

## Run it

```bash
# simplest: open the file directly
open index.html

# or serve it (needed only if you later add fetch-based features)
python3 -m http.server 8080
```

## Interaction

- `/` focuses search; search covers techniques, payloads, controls, phases and glossary.
- Family chips + *high impact only* filter the taxonomy grid.
- Click a technique for the full detail dialog — each one is linkable as `#tech-T05`.
- Checkboxes in the playbook persist; the sidebar shows completion (49 items).
- `◐` toggles dark/light; `⌘P` exports a clean print/PDF version (details expand, chrome hidden).

## Extending it

Everything renders from data, so additions only need a data entry:

```js
// assets/techniques.js — add a technique
PB.techniques.push({
  id: "T33", name: "New technique", family: "indirect", impact: "high",
  summary: "One line for the card.",
  mechanics: ["..."],
  example: { label: "Illustrative shape", code: "..." },
  signals: ["..."],
  defenses: ["..."],
  refs: ["..."]
});
```

Valid families: `direct`, `indirect`, `agentic`, `jailbreak`, `multimodal`, `encoding`, `supply`.
Valid impact values: `high`, `med`, `low`. Counts in the sidebar, hero and filter chips update automatically.

New phases, controls, timeline entries, glossary terms and references go in `assets/data.js` the same way.

> When you add a technique, add its test payload to `PB.payloadGroups` too — a technique with no probe
> is a technique your engagement will forget to test.

## Content policy

Written for authorized security assessment, defensive engineering and research. Techniques are described
at the level a defender needs to build detection and controls. Payloads use `example.com`-style placeholder
hosts, canary strings, and non-destructive actions, so you can validate detection without touching real
data or third parties. Test only systems you own or have written permission to assess.

## Coverage honesty

The mechanisms, methodology and control design here do not go stale quickly. The chronology does. The
timeline states its coverage boundary and the general shape of what comes after, rather than pretending
to be continuously current — treat the last entries as an update slot and append as new work lands.

## License

Use it, fork it, strip the branding and put it inside your own security handbook. Attribution appreciated
but not required.


