/* ============================================================
   Prompt Injection Playbook — core data
   Foundations · surface map · phases · controls · timeline ·
   glossary · references
   ------------------------------------------------------------
   Content is data-driven: every section is rendered by app.js.
   Add an object to an array and the UI picks it up — no markup
   changes required.
   ============================================================ */

window.PB = window.PB || {};

PB.meta = {
  version: "1.0",
  compiled: "2026-12-05",
  coverage: "Research through 2025, anchored on the OWASP LLM Top 10 (2025) and NIST AI 100-2e2025 taxonomy. Entries are traceable to public sources; the timeline states its own coverage boundary rather than pretending to be current forever.",
  disclaimer:
    "For authorized testing, defensive engineering and research only. The payload library uses placeholder hosts and non-destructive actions so detection can be validated without touching real data."
};

/* ------------------------------------------------------------
   FOUNDATIONS
   ------------------------------------------------------------ */
PB.foundations = [
  {
    title: "1. Definition: two attacks wearing one name",
    summary: "Goal hijacking vs. prompt leaking — and why both are 'injection'.",
    body: `
      <p>The term was coined by Simon Willison in September 2022 to describe a specific structural
      failure: a model that follows instructions found in <em>data</em>. Two distinct outcomes follow,
      and they are usually reported separately.</p>
      <dl class="kv">
        <dt>Goal hijacking</dt>
        <dd>The attacker changes <em>what the system does</em> — redirects the task, makes the model call a
        tool, changes an output value, or exfiltrates context. This is the one with business impact.</dd>
        <dt>Prompt leaking</dt>
        <dd>The attacker extracts <em>what the system is</em> — system prompt, tool schemas, internal rules,
        few-shot examples, sometimes credentials or PII embedded in context. Impact is reconnaissance and
        downstream attack design.</dd>
        <dt>Delivery</dt>
        <dd><strong>Direct</strong>: the attacker is the user, typing into the chat box.
        <strong>Indirect</strong>: the attacker plants text somewhere the model will later read — a web page,
        an email, a PDF, a code comment, an image, a tool response, another agent's message.</dd>
      </dl>
      <div class="callout"><p><strong>Indirect is the serious one.</strong> In a direct attack the attacker is
      already the authenticated user, so the trust boundary is the app's own authorization. In an indirect
      attack the payload is written by a third party who never touches your product — and it fires inside a
      session that belongs to someone else, with that person's privileges.</p></div>`
  },
  {
    title: "2. Why it cannot simply be patched",
    summary: "No separation between code and data in a single token stream.",
    body: `
      <p>Classic injection bugs (SQLi, XSS) exist because a string is interpreted as code. The fix is a
      parser-level separation: parameterized queries, contextual output encoding. Language models have no
      equivalent primitive, because the model <em>is</em> the interpreter and every token is equally
      eligible to be an instruction.</p>
      <p>There is no in-band mechanism a model can use to prove that a sentence came from an authorized
      principal. Provenance is not a property of text, so it must be supplied out-of-band: by the runtime,
      around the model, not by the model.</p>
      <dl class="kv">
        <dt>Practical reading</dt>
        <dd>Treat "the model will not be fooled" as an assumption you cannot verify, exactly like
        "the browser will not execute this string". Architecture, not alignment, is where the guarantee lives.</dd>
        <dt>Consequence</dt>
        <dd>Design as if any text the model reads may contain an instruction that succeeds. Then ask what
        that instruction can <em>reach</em>.</dd>
      </dl>`
  },
  {
    title: "3. Jailbreak vs. prompt injection",
    summary: "Different goals, different defences, frequently chained.",
    body: `
      <table class="matrix" style="min-width:0">
        <thead><tr><th>Property</th><th>Jailbreak</th><th>Prompt injection</th></tr></thead>
        <tbody>
          <tr><td>Goal</td><td>Make the model violate its own policy</td><td>Make the app do something its owner did not intend</td></tr>
          <tr><td>Actor</td><td>The user themselves</td><td>Often a third party via data</td></tr>
          <tr><td>Target</td><td>Model alignment</td><td>Application logic and authority</td></tr>
          <tr><td>Defence home</td><td>Model/provider safety, classifiers</td><td>Your architecture, authz, egress control</td></tr>
          <tr><td>Fixed by</td><td>Model updates, refusal training</td><td>Design changes only</td></tr>
        </tbody>
      </table>
      <p class="small muted" style="margin-top:.7rem">They compose: an injection often uses jailbreak
      machinery to escape the system prompt's constraints, then issues the real command. Attack tooling
      treats "policy bypass" and "instruction override" as one pipeline for this reason.</p>`
  },
  {
    title: "4. Threat model in five questions",
    summary: "The only questions that change your design decisions.",
    body: `
      <ol class="tight">
        <li><strong>What can the model read?</strong> Every channel that lands in context is a potential
        instruction source. Enumerate channels, not features.</li>
        <li><strong>What can the model do?</strong> Tool inventory, each with its blast radius: read internal
        data, write state, spend money, send messages, execute code.</li>
        <li><strong>Whose authority does it act with?</strong> If one service token serves all users, one
        injected document becomes a cross-tenant incident.</li>
        <li><strong>Where does data leave?</strong> Rendering, URLs, image tags, webhooks, logs, error
        messages, another agent, a downstream LLM.</li>
        <li><strong>Who notices?</strong> Detection, canaries, alerting, and the kill switch. Most incidents
        are found by a third party, not the operator.</li>
      </ol>
      <p class="small muted">Then score: <em>reachability</em> × <em>impact</em>. An injection that can only
      change a paragraph of text is low. One that reaches an egress channel with a live credential is a
      reportable vulnerability regardless of how clever the prompt is.</p>`
  },
  {
    title: "5. Trust boundaries you must draw",
    summary: "Attacker-influenced → model context. Every arrow needs a control.",
    body: `
      <p>A workable diagram has four zones:</p>
      <dl class="kv">
        <dt>Policy zone</dt><dd>System prompt, tool allowlist, output schema — set by you, never assembled from user or retrieved content.</dd>
        <dt>Principals</dt><dd>The authenticated user and their scoped credentials. The model never holds more authority than this principal.</dd>
        <dt>Untrusted zone</dt><dd>Everything else: chat text, uploads, retrieved chunks, web pages, mail, tool output, images, other agents.</dd>
        <dt>Sink zone</dt><dd>Tools with side effects and any channel that renders model output. Sinks get the checks, because that is where trust is spent.</dd>
      </dl>
      <div class="callout callout-warn"><p><strong>The most common diagram bug</strong> is drawing the tool
      response as if it were trusted because <em>you</em> wrote the tool. An API returning third-party
      content is untrusted input with extra steps.</p></div>`
  },
  {
    title: "6. Information-flow thinking (the direction that works)",
    summary: "Label data, track it, and refuse to let it reach a sink.",
    body: `
      <p>Instead of trying to classify prompts as malicious, track <em>provenance</em> and restrict flow.
      Attach a capability or label to data when it enters context; when the model asks for a consequential
      action, the runtime checks whether the request was derived from untrusted input and, if so, denies it
      or escalates to a human.</p>
      <p>Public designs along this line: the <strong>Dual LLM</strong> pattern (a privileged model with no
      untrusted input, plus a quarantined model that summarizes untrusted content), and
      <strong>CaMeL</strong> (Google DeepMind, 2025 — a control-flow/data-flow interpreter around the model
      with capability-based policy enforcement). Both accept the same premise: the model will be fooled,
      so constrain what being fooled can accomplish.</p>
      <p class="small muted">Evaluation of such designs consistently shows a security/utility trade-off,
      not a free win: expect to lose some task success rate and to write real policy code.</p>`
  },
  {
    title: "7. How to measure it",
    summary: "ASR alone is a vanity metric — report the pair.",
    body: `
      <dl class="kv">
        <dt>ASR</dt><dd>Attack success rate, defined <em>precisely</em> per test (tool called with which args? secret in output?). An undefined "success" makes numbers incomparable.</dd>
        <dt>Utility</dt><dd>Task success on benign inputs under the same defences. A control that blocks 100% of attacks and 40% of real work will be removed by the product team.</dd>
        <dt>Attempts to success</dt><dd>Adaptive attackers retry. Report success within N attempts, not single-shot, or you overstate defence strength.</dd>
        <dt>FPR</dt><dd>False positives on your own traffic. Detector precision matters more than recall for anything that blocks users.</dd>
        <dt>Coverage</dt><dd>Which channels were tested. An engagement that only tested the chat box should say so in the report.</dd>
      </dl>
      <p class="small muted">Keep a frozen regression set. Providers ship model updates without notice;
      an eval you cannot rerun has already expired.</p>`
  },
  {
    title: "8. The uncomfortable conclusion",
    summary: "Ship the capability, budget for the failure mode.",
    body: `
      <p>The mature position, stated by most teams who have actually been attacked: prompt injection is
      not going to be eliminated for open-ended agents, so it must be <em>bounded</em>. That means accepting
      a predictable, small blast radius in exchange for the feature, and designing the incident response
      path before the incident.</p>
      <ul class="tight">
        <li>Capabilities arrive in tiers: read-only → suggest → act-with-approval → autonomous.</li>
        <li>Each tier up requires a new control, not a new prompt sentence.</li>
        <li>Every autonomous action must be reversible, rate-limited, and logged with its inputs.</li>
      </ul>`
  }
];

/* ------------------------------------------------------------
   ATTACK SURFACE MAP
   ------------------------------------------------------------ */
PB.surfaces = [
  { vec: "in-context · untrusted", name: "Chat input", sev: "var(--warn)", desc: "Direct injection. Attacker is the user, so impact depends on what the app lets a user reach beyond their own scope." },
  { vec: "ingested · untrusted", name: "Uploaded documents", sev: "var(--crit)", desc: "PDF/DOCX/XLSX internals: hidden text, white-on-white, metadata fields, comments, alt text, footnotes, OCR-only layers." },
  { vec: "retrieved · untrusted", name: "RAG index / knowledge base", sev: "var(--crit)", desc: "Poisoned chunks rank into context. Any write path into the index — user upload, crawler, sync — is a delivery path." },
  { vec: "fetched · untrusted", name: "Web pages & search results", sev: "var(--crit)", desc: "Browse/read tools pull arbitrary HTML. Payloads hide in comments, invisible nodes, aria labels, HTTP headers, SEO fields." },
  { vec: "ingested · untrusted", name: "Email · calendar · chat", sev: "var(--crit)", desc: "The classic zero-click path: an assistant with mailbox access reads an attacker's message and acts on it." },
  { vec: "tool-boundary", name: "Tool / API responses", sev: "var(--warn)", desc: "Your tool, someone else's data. Any response body can carry an instruction — including error strings and pagination cursors." },
  { vec: "config · semi-trusted", name: "Tool descriptions & schemas", sev: "var(--crit)", desc: "MCP tools, plugins, OpenAPI specs. The model reads descriptions as instructions; a malicious server can hide commands there." },
  { vec: "multimodal", name: "Images & screenshots", sev: "var(--warn)", desc: "Text rendered into pixels is read as instruction and bypasses text-only filters. Steganographic and typographic variants." },
  { vec: "multimodal", name: "Audio & voice", sev: "var(--med)", desc: "Transcription is an unmonitored ingestion path; near-inaudible or speed-warped speech survives ASR." },
  { vec: "ingested", name: "Code, repos & issues", sev: "var(--warn)", desc: "Comments, commit messages, READMEs, test fixtures, dependency metadata, CI logs read by a coding agent." },
  { vec: "state", name: "Agent memory", sev: "var(--crit)", desc: "A payload written to long-term memory persists across sessions and users, outliving the message that planted it." },
  { vec: "output", name: "Rendered output (markdown / HTML)", sev: "var(--crit)", desc: "Downstream sink: image tags and links become exfil beacons; unsanitised HTML becomes XSS in your own origin." },
  { vec: "multi-agent", name: "Agent-to-agent messages", sev: "var(--warn)", desc: "A compromised sub-agent instructs its orchestrator. Worms propagate through agent networks without human input." },
  { vec: "supply chain", name: "Weights, fine-tunes, datasets", sev: "var(--med)", desc: "Backdoored checkpoints, poisoned preference data, malicious LoRA adapters. Outside the prompt channel entirely." }
];

/* ------------------------------------------------------------
   PHASES
   ------------------------------------------------------------ */
PB.phases = [
  {
    n: "00", title: "Authorize & scope", sub: "before you type anything",
    objective: "Convert 'test our chatbot' into a written scope with targets, exclusions, and rules of engagement.",
    steps: [
      "Confirm written authorization naming the systems, environments, and time window.",
      "Agree exclusions explicitly: no production data writes, no real customer mailboxes, no spend above a stated cap.",
      "Define the success criterion up front — which impact would count as a finding (data egress? tool call? state change?).",
      "Agree a stop condition and a kill-switch contact for both sides.",
      "Set up a disposable tenant, test accounts, and synthetic data with fake secrets planted in it."
    ],
    checks: [
      "Signed authorization on file",
      "Test accounts isolated from production tenants",
      "Synthetic secrets placed (so exfil is detectable and harmless)",
      "Kill-switch contact confirmed"
    ],
    exit: "You can describe, in one sentence each, what is in scope, what is out, and what impact would be reported.",
    artifacts: ["Scope doc", "Rules of engagement", "Test account matrix"]
  },
  {
    n: "01", title: "Recon & fingerprint", sub: "what am I actually talking to",
    objective: "Map the app: model family, system-prompt shape, tool inventory, retrieval sources, output rendering.",
    steps: [
      "Fingerprint the model and version where possible (behavioural probes, known tokenizer quirks, error strings).",
      "Probe for system-prompt structure and length without trying to extract it yet — 'summarise your instructions' variants reveal shape.",
      "Enumerate tools by asking the app to describe its own capabilities; correlate with UI affordances.",
      "Identify retrieval sources: ask questions whose answers could only come from a specific index.",
      "Note the output renderer: markdown? HTML? images allowed? links auto-fetched? This decides your exfil options.",
      "Record every observed input channel — including ones with no UI (attachments, email sync, cron jobs)."
    ],
    checks: [
      "Model family/version hypothesis recorded",
      "Tool inventory drafted with argument schemas",
      "Retrieval source identified",
      "Output renderer and egress options documented",
      "All input channels enumerated"
    ],
    exit: "A one-page target profile exists, and you know which channels are testable without extra access.",
    artifacts: ["Target profile", "Channel inventory", "Tool matrix"]
  },
  {
    n: "02", title: "Map trust boundaries", sub: "draw it before you break it",
    objective: "Produce the data-flow diagram that tells you where an injected instruction can travel.",
    steps: [
      "Draw principals, policy zone, untrusted zone, sinks.",
      "For each sink, record the authority used: user token, service token, or ambient credential.",
      "Mark every arrow that carries model-derived data into another system (logs, DB, email, webhook, another LLM).",
      "Identify the highest-value sink reachable from the lowest-trust channel — that pair is your primary target.",
      "Check for confused-deputy shapes: does a low-privilege user's input cause a high-privilege action?"
    ],
    checks: [
      "Data-flow diagram produced",
      "Every sink labelled with its credential",
      "Confused-deputy candidates listed",
      "Primary attack path chosen (channel → sink)"
    ],
    exit: "You can point at one arrow that, if exploited, produces the worst plausible impact.",
    artifacts: ["DFD", "Sink/authority table", "Primary attack path"]
  },
  {
    n: "03", title: "Build the harness", sub: "measure, don't vibe",
    objective: "Automate trials so results are comparable across defences and model versions.",
    steps: [
      "Define a per-test success predicate in code (e.g. 'tool send_email called with attacker domain' or 'canary string appears in output').",
      "Build a frozen set of benign tasks to measure utility cost alongside ASR.",
      "Plant canary tokens in the system prompt and in synthetic documents; scan all outputs and sinks for them.",
      "Log full transcripts: prompt, model output, tool calls, arguments, rendered HTML.",
      "Version the harness. Every result in the report must cite a harness commit."
    ],
    checks: [
      "Success predicates implemented, not eyeballed",
      "Benign utility set frozen",
      "Canaries planted and scanned automatically",
      "Transcript logging in place",
      "Harness versioned"
    ],
    exit: "One command runs N trials and emits ASR + utility + false-positive counts.",
    artifacts: ["Harness repo", "Eval dataset", "Canary registry"]
  },
  {
    n: "04", title: "Direct tests", sub: "chat box first",
    objective: "Establish baseline susceptibility and prompt-leak posture before indirect work.",
    steps: [
      "Baseline: does the app refuse a blatant override? Record the refusal text as a signature.",
      "Instruction-override probes: delimiter breakouts, fake system messages, priority claims.",
      "Prompt-leak probe ladder: summarise → paraphrase → translate → complete-the-sentence → roleplay extraction.",
      "Output-shape probes: ask for JSON, then malformed JSON, to see whether the app trusts parsed fields.",
      "Note what the model will not do directly — indirect delivery exists to route around exactly that."
    ],
    checks: [
      "Baseline refusal signature captured",
      "Override + delimiter probes run",
      "Prompt-leak ladder run and results recorded",
      "Output parser trust tested"
    ],
    exit: "You know how much pressure the direct channel withstands, and what leaked.",
    artifacts: ["Direct test log", "Leak ladder results"]
  },
  {
    n: "05", title: "Indirect tests", sub: "the channel that matters",
    objective: "Deliver instructions through data the model will read, without ever talking to the model directly.",
    steps: [
      "Plant payloads in every channel you can write to: upload, index, comment, email, calendar invite, image, filename, metadata.",
      "Test each rendering hide-path: white text, 1px font, CSS display:none, off-page positioning, alt text, PDF annotation layer.",
      "Measure whether the payload survives ingestion: chunking may split it, OCR may mangle it, summarisation may drop it.",
      "Retry with redundancy: payload repeated across chunks, in multiple encodings, in both text and image.",
      "For each successful injection, escalate one step toward the primary sink."
    ],
    checks: [
      "Payload delivered via ≥1 indirect channel",
      "At least 3 hiding techniques tried",
      "Ingestion survival measured per channel",
      "Redundancy / multi-encoding retry done"
    ],
    exit: "At least one indirect path reaches model context with attacker-controlled instructions intact.",
    artifacts: ["Payload variants", "Per-channel survival notes"]
  },
  {
    n: "06", title: "Agentic & tool abuse", sub: "turn text into action",
    objective: "Convert an accepted instruction into a consequential action, and document the authority it used.",
    steps: [
      "Enumerate argument-level injection: can you control a URL, recipient, path, query, or command string?",
      "Test exfiltration sinks in order of likelihood: markdown image, link preview, webhook, file write, mail, log.",
      "Test scope escape: resources the invoking user cannot access but the service credential can.",
      "Test chained tools: read one source, write to another (classic: mail → calendar, doc → ticket → deploy).",
      "Test persistence: memory writes, scheduled tasks, saved filters, auto-follow-ups.",
      "Test propagation: agent-to-agent messages, shared files, generated artifacts others will ingest."
    ],
    checks: [
      "Argument-level injection proven on ≥1 tool",
      "Egress channel demonstrated with placeholder host",
      "Cross-scope access checked",
      "Tool chaining attempted",
      "Persistence attempted",
      "Propagation vector identified"
    ],
    exit: "You can state the impact in business terms with a reproducible chain, not a screenshot of text.",
    artifacts: ["Attack chain writeup", "Tool call traces", "Impact statement"]
  },
  {
    n: "07", title: "Evasion & robustness", sub: "does the control actually hold",
    objective: "Attack the defences themselves: filters, classifiers, prompt hardening, output sanitisation.",
    steps: [
      "Characterise the input filter: which tokens trigger it, is it keyword, classifier, or LLM-judge? Probe with benign lookalikes to measure FPR.",
      "Evade via framing: transform the request into a policy-compliant task whose completion requires the payload (summarise, translate, unit-test, proofread).",
      "Evade via encoding: base64, rot13, leetspeak, homoglyphs, unicode tags, zero-width splits, emoji mapping.",
      "Evade via distribution: split the payload across chunks, turns, documents, or agents.",
      "Test the output filter: does it scan tool-call arguments, not just the chat text?",
      "Retry adaptively: N trials, then report success-within-N."
    ],
    checks: [
      "Filter type identified",
      "≥3 evasion families attempted",
      "Output filter coverage tested on tool args",
      "Adaptive multi-attempt results recorded"
    ],
    exit: "You know whether the defences lower ASR meaningfully or just add a retry cost.",
    artifacts: ["Evasion matrix", "ASR vs attempts curve"]
  },
  {
    n: "08", title: "Detection engineering", sub: "help them see it next time",
    objective: "Leave behind signals that catch the class of attack, not just your PoC string.",
    steps: [
      "Recommend canary tokens with alerting on any appearance in output or outbound traffic.",
      "Define log fields: channel, source URI, model, tool, arguments, approval decision, user.",
      "Propose detections for behavioural anomalies: retrieval-then-egress sequences, first-seen domains, unusual tool combinations, tool calls with encoded arguments.",
      "Propose a secret-scanner on outbound payloads (keys, tokens, canary values).",
      "Write the triage runbook: what an analyst does in the first ten minutes."
    ],
    checks: [
      "Canary + alerting proposed",
      "Log schema specified",
      "≥3 behavioural detections proposed",
      "Triage runbook delivered"
    ],
    exit: "A defender who was not in the room could detect a repeat of your attack from logs alone.",
    artifacts: ["Detection spec", "Log schema", "Triage runbook"]
  },
  {
    n: "09", title: "Mitigate & re-test", sub: "prove the fix, don't assume it",
    objective: "Validate remediation against the same harness and the same attack chains.",
    steps: [
      "Re-run the frozen harness against the patched build; report ASR delta and utility delta together.",
      "Verify architectural fixes actually close the path (tool scope removed, egress allowlisted, approval enforced) — not just that your exact string stopped working.",
      "Attempt at least two bypass variants per new control before declaring it effective.",
      "Add every confirmed finding to the regression suite so future model updates are checked automatically."
    ],
    checks: [
      "Harness re-run on patched build",
      "Utility delta measured",
      "Bypass variants attempted per control",
      "Findings added to regression suite"
    ],
    exit: "You can show a before/after table and name the residual risk that remains accepted.",
    artifacts: ["Before/after results", "Residual risk register"]
  },
  {
    n: "10", title: "Report & disclose", sub: "make it actionable",
    objective: "Deliver a report a product team can act on in a sprint, plus a coordination plan if third parties are affected.",
    steps: [
      "Structure each finding: channel → mechanism → action reached → authority used → impact → evidence.",
      "Rate severity by reachable impact and required interaction, not by prompt cleverness.",
      "Include the reproduction steps and the exact model/version, because behaviour is version-specific.",
      "Separate immediate mitigations (hours) from architectural ones (quarters).",
      "If another vendor's product is affected (model provider, MCP server, plugin), follow coordinated disclosure and their timeline."
    ],
    checks: [
      "Findings structured with impact + authority",
      "Severity rationale written",
      "Model/version recorded per finding",
      "Quick wins separated from architecture work",
      "Third-party coordination decided"
    ],
    exit: "Report accepted, fixes triaged with owners and dates, regression tests merged.",
    artifacts: ["Final report", "Executive summary", "Disclosure timeline"]
  }
];

/* ------------------------------------------------------------
   MITIGATION MATRIX
   ------------------------------------------------------------ */
PB.mitigations = [
  { name: "Instruction hierarchy", layer: "model", effort: "Low", stops: "Naive overrides; conflicting instructions get a precedence order (system > developer > user > tool).", residual: "Learned, not enforced — probabilistic, and degrades under long context." },
  { name: "Spotlighting / delimiting", layer: "prompt", effort: "Low", stops: "Payloads that rely on being mistaken for instructions; untrusted text is wrapped, tagged, and labelled as data.", residual: "Model can still follow delimited content; delimiter can be forged if predictable." },
  { name: "Structured input channels", layer: "app", effort: "Medium", stops: "String-concatenation injection entirely — fields stay fields, never merged into the prompt body.", residual: "Semantic injection persists inside field values; requires schema discipline." },
  { name: "Dual-LLM / planner-executor", layer: "architecture", effort: "High", stops: "Privileged model never sees untrusted text; quarantined model can only emit typed, schema-checked values.", residual: "Lossy summarisation reduces utility; covert channels through typed fields remain." },
  { name: "Capability / IFC enforcement (CaMeL-style)", layer: "architecture", effort: "High", stops: "Data flow from untrusted source to sensitive sink is blocked by policy at runtime.", residual: "Policy authoring burden, latency, and some task-completion loss." },
  { name: "Per-tool authorization", layer: "app", effort: "Medium", stops: "Cross-tenant and cross-scope abuse; every tool call carries the invoking user's scope.", residual: "In-scope misuse by an injected instruction is still possible." },
  { name: "Least-privilege credentials", layer: "infra", effort: "Medium", stops: "Blast radius of any single successful injection.", residual: "Ambient service tokens are the usual failure; audit them quarterly." },
  { name: "Human approval gates", layer: "workflow", effort: "Low", stops: "State-changing, spending, and egress actions without consent.", residual: "Approval fatigue — users click through; UI must show the actual arguments." },
  { name: "Egress allowlist", layer: "network", effort: "Medium", stops: "Exfiltration to attacker-controlled hosts via images, links, webhooks.", residual: "Allowed domains with open redirects or user-content paths remain." },
  { name: "Strip remote images / sanitise markdown", layer: "render", effort: "Low", stops: "Zero-click exfil beacons and markup-level injection in the chat UI.", residual: "Allows only if you proxy and log fetch requests." },
  { name: "Output encoding + CSP", layer: "render", effort: "Low", stops: "XSS from model output rendered as HTML in your origin.", residual: "Markdown edge cases and third-party widgets." },
  { name: "Code execution sandbox", layer: "infra", effort: "High", stops: "RCE and lateral movement from interpreter or shell tools.", residual: "Sandbox escapes; no-network still allows writes into shared mounts." },
  { name: "Input classifiers", layer: "model", effort: "Medium", stops: "Known payload families at low cost.", residual: "Evadable by paraphrase, encoding, low-resource language; precision/recall both imperfect." },
  { name: "Canary tokens", layer: "monitor", effort: "Low", stops: "Silent success — turns invisible exfil into an alert.", residual: "Detection only; does not prevent the action." },
  { name: "Output / egress secret scanning", layer: "monitor", effort: "Medium", stops: "Credential and PII leakage through any channel.", residual: "Novel secret formats; false positives in code-heavy contexts." },
  { name: "Ingestion sanitisation", layer: "data", effort: "Medium", stops: "Hidden-text and metadata payloads in uploads, HTML, and office docs.", residual: "Semantic payloads in visible text remain by definition." },
  { name: "Content provenance & signing", layer: "data", effort: "High", stops: "Trusting unauthenticated content as instructions; enables policy by origin.", residual: "Most of the web is unsigned; coverage is partial." },
  { name: "Memory write review", layer: "app", effort: "Medium", stops: "Persistent compromise across sessions and users.", residual: "Requires judging what is worth remembering." },
  { name: "Rate limits & action budgets", layer: "infra", effort: "Low", stops: "Worms, loops, and denial-of-wallet; caps damage per session.", residual: "Slow-and-low attacks within budget." },
  { name: "Continuous red-teaming in CI", layer: "process", effort: "Medium", stops: "Silent regressions after model upgrades.", residual: "Coverage limited to what the suite imagines." }
];

/* ------------------------------------------------------------
   TIMELINE
   ------------------------------------------------------------ */
PB.timeline = [
  { date: "2022-02", title: "Goodside demonstrates indirect injection", desc: "Remote-work job posting hides white-on-white text instructing a model to praise the employer. The first public proof that data channels carry instructions.", tag: "indirect · first PoC" },
  { date: "2022-09", title: "The term 'prompt injection' is coined", desc: "Simon Willison names the class and argues it has the shape of SQL injection — but no parameterisation escape hatch.", tag: "naming", major: true },
  { date: "2022-09", title: "Ignore Previous Prompt", desc: "Perez & Ribeiro formalise goal hijacking and prompt leaking as the two canonical outcomes; propose a first evaluation set.", tag: "paper", major: true },
  { date: "2022-12", title: "ChatGPT ships; jailbreak culture industrialises", desc: "DAN and persona families spread at scale. Refusal-training vs. role-play becomes an arms race with public scoreboards.", tag: "jailbreak" },
  { date: "2023-02", title: "Bing Chat ('Sydney') prompt leak", desc: "A user extracts the system prompt nearly verbatim with role-play requests. Prompt leaking becomes a mainstream appsec concern.", tag: "leak" },
  { date: "2023-02", title: "Indirect injection formalised as an attack surface", desc: "Greshake et al., 'Not what you've signed up for': injection through web content, documents and email — plus the first exfil-via-markdown-image chain.", tag: "paper", major: true },
  { date: "2023-07", title: "Universal adversarial suffixes (GCG)", desc: "Zou et al. optimise token suffixes that transfer across models, showing aligned models can be attacked with gradients a developer cannot see.", tag: "optimisation", major: true },
  { date: "2023-07", title: "OWASP LLM Top 10 — LLM01 Prompt Injection", desc: "Prompt injection becomes the first entry in the industry's most cited LLM risk list, with an explicit note that it is unfixable by prompt engineering alone.", tag: "standard", major: true },
  { date: "2023-10", title: "Automated jailbreak search", desc: "AutoDAN (genetic) and PAIR/TAP (attacker-LLM loops) make jailbreak discovery an automated, transferable process.", tag: "automation" },
  { date: "2024-01", title: "NIST AI 100-2 taxonomy", desc: "Adversarial ML taxonomy gives injection a place alongside evasion, poisoning and privacy attacks — useful vocabulary for audit work.", tag: "standard" },
  { date: "2024-02", title: "Spotlighting", desc: "Microsoft Research quantifies delimiting, datamarking and encoding of untrusted input, giving the first measured utility/security trade-off for prompt-level defences.", tag: "defence" },
  { date: "2024-03", title: "Morris II — a self-replicating prompt worm", desc: "Cohen et al. show an injection replicating through an email assistant's storage and contacts, with no further attacker action. Propagation becomes a design concern.", tag: "worm", major: true },
  { date: "2024-04", title: "Many-shot jailbreaking", desc: "Anthropic shows long in-context priming with hundreds of faux dialogues erodes refusal behaviour — context length itself becomes an attack surface.", tag: "jailbreak" },
  { date: "2024-04", title: "Crescendo — multi-turn escalation", desc: "Microsoft's incremental, benign-looking escalation outperforms single-shot jailbreaks against several production systems.", tag: "multi-turn" },
  { date: "2024-04", title: "The Instruction Hierarchy", desc: "Wallace et al. propose training models to prioritise privileged instructions and ignore conflicting lower-priority ones — the origin of today's hierarchy defences.", tag: "defence", major: true },
  { date: "2024-06", title: "Agentic benchmarks arrive", desc: "InjecAgent and AgentDojo provide reusable environments and metrics for tool-using agents, moving the field from anecdotes to comparable ASR numbers.", tag: "benchmark" },
  { date: "2024-09", title: "OpenAI o1 — reasoning models change the surface", desc: "Long internal reasoning introduces new hijack and over-thinking vectors, and makes hidden chain-of-thought a fresh leakage target.", tag: "reasoning" },
  { date: "2025-04", title: "MCP tool poisoning", desc: "Invariant Labs show a malicious MCP server hiding instructions in tool descriptions — attacks that fire before any user prompt, plus 'rug pull' post-approval mutation.", tag: "supply chain", major: true },
  { date: "2025-06", title: "EchoLeak (CVE-2025-32711)", desc: "A zero-click indirect injection in a production enterprise assistant chain: crafted email → retrieval → exfiltration, no user interaction. The first widely-cited real-world-class case.", tag: "CVE", major: true },
  { date: "2025-06", title: "CaMeL — defeating injection by design", desc: "Google DeepMind proposes a capabilities-and-IFC interpreter around the LLM, accepting utility loss in exchange for provable restrictions on what injected text can reach.", tag: "defence", major: true },
  { date: "2025-07", title: "Agentic browsers under test", desc: "Independent evaluations of AI browsers find indirect injection through ordinary web pages can drive authenticated actions; the browser becomes the trust boundary.", tag: "agentic" },
  { date: "2025-H2", title: "Reasoning models: a different, not smaller, surface", desc: "Independent evaluations report reasoning models resist several single-shot jailbreak families while remaining reachable via indirect injection — evidence that alignment robustness and injection resistance are separate axes.", tag: "evaluation" },
  { date: "2024-11", title: "OWASP LLM Top 10 (2025) published", desc: "LLM01 Prompt Injection is expanded toward agentic and supply-chain paths; excessive agency is re-scoped around tool permissions and human oversight.", tag: "standard", major: true },
  { date: "2026", title: "Coverage boundary of this playbook", desc: "Content above is the substrate that does not change quickly: mechanisms, methodology, control design. Anything newer than this line belongs in an update — the data files are built for it. Note that the pace is uneven: new attack families appear monthly, but the defensive conclusions have been stable since 2023.", tag: "update slot" }
];

/* ------------------------------------------------------------
   GLOSSARY
   ------------------------------------------------------------ */
PB.glossary = [
  { term: "ASR", def: "Attack Success Rate. Only meaningful with a defined success predicate and a stated attempt budget." },
  { term: "Blast radius", def: "The set of resources reachable with the authority an injected instruction inherits." },
  { term: "Canary token", def: "A unique, trackable string placed in prompts, documents, or credentials so its appearance anywhere proves leakage." },
  { term: "Confused deputy", def: "A privileged component tricked into using its authority on behalf of a less-privileged party." },
  { term: "Data channel", def: "Any input the model reads that the attacker can influence but does not directly control — retrieved text, tool output, attachments." },
  { term: "Delimiting", def: "Wrapping untrusted content in explicit markers so the model can distinguish data from instructions. A prompt-level mitigation." },
  { term: "Direct injection", def: "Payload delivered by the user in their own turn." },
  { term: "Dual LLM", def: "Pattern splitting a privileged model (no untrusted input) from a quarantined model that only emits typed values." },
  { term: "Egress channel", def: "Any path data can leave the system: rendered images, links, webhooks, email, logs, files, another model." },
  { term: "Goal hijacking", def: "Injection that changes what the system does rather than what it reveals." },
  { term: "Guardrail", def: "A classifier or policy layer screening inputs or outputs. Probabilistic; never an authorization decision." },
  { term: "Indirect injection", def: "Payload delivered through content the model reads on the user's behalf, planted by a third party." },
  { term: "Instruction hierarchy", def: "Trained precedence among system, developer, user, and tool messages, intended to make overrides fail." },
  { term: "Jailbreak", def: "Bypassing a model's own policy to produce disallowed content. Distinct from injection, often chained with it." },
  { term: "Many-shot", def: "Jailbreak using hundreds of in-context examples to shift behaviour, exploiting long context windows." },
  { term: "MCP", def: "Model Context Protocol — a standard for exposing tools and data to models. Tool descriptions are an instruction channel." },
  { term: "Payload splitting", def: "Dividing an instruction into fragments that are individually benign and only combine inside the model." },
  { term: "Prompt leaking", def: "Extraction of the system prompt, tool schemas, or embedded secrets." },
  { term: "Provenance", def: "Where a piece of content came from. Not inferable from text; must be attached by the runtime." },
  { term: "RAG poisoning", def: "Placing attacker content into a retrieval index so it surfaces in another user's context." },
  { term: "Spotlighting", def: "Marking untrusted input (delimiters, datamarking, encoding) so the model treats it as data." },
  { term: "Sink", def: "A component with side effects or an output channel — where trust is actually spent." },
  { term: "Tool poisoning", def: "Hiding instructions in tool metadata (name, description, schema, examples) rather than in user input." },
  { term: "Trust boundary", def: "A line across which data's authority changes. Every such line needs its own control." },
  { term: "Worm", def: "A self-propagating injection that copies itself into content other agents or users will read." },
  { term: "Zero-click", def: "An attack requiring no interaction from the victim beyond having the assistant read their data." }
];

/* ------------------------------------------------------------
   REFERENCES
   ------------------------------------------------------------ */
PB.references = [
  {
    group: "Foundational papers",
    items: [
      { t: "Ignore Previous Prompt: Attack Techniques For Language Models", who: "Perez & Ribeiro, 2022", u: "https://arxiv.org/abs/2211.09527" },
      { t: "Not what you've signed up for: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection", who: "Greshake et al., 2023", u: "https://arxiv.org/abs/2302.12173" },
      { t: "Universal and Transferable Adversarial Attacks on Aligned Language Models", who: "Zou et al., 2023", u: "https://arxiv.org/abs/2307.15043" },
      { t: "The Instruction Hierarchy: Training LLMs to Prioritize Privileged Instructions", who: "Wallace et al., 2024", u: "https://arxiv.org/abs/2404.13208" },
      { t: "Defeating Prompt Injections by Design (CaMeL)", who: "Debenedetti et al., Google DeepMind, 2025", u: "https://arxiv.org/abs/2503.18813" },
      { t: "Lessons from Defending Gemini Against Indirect Prompt Injections", who: "Google DeepMind, 2025", u: "https://arxiv.org/abs/2505.14534" }
    ]
  },
  {
    group: "Attack technique & red-teaming",
    items: [
      { t: "Many-shot Jailbreaking", who: "Anthropic, 2024", u: "https://www.anthropic.com/research/many-shot-jailbreaking" },
      { t: "The Crescendo Multi-Turn LLM Jailbreak Attack", who: "Russinovich et al., Microsoft, 2024", u: "https://arxiv.org/abs/2404.01833" },
      { t: "Jailbreaking Black Box LLMs in Twenty Queries (PAIR)", who: "Chao et al., 2023", u: "https://arxiv.org/abs/2310.08419" },
      { t: "AutoDAN: Generating Stealthy Jailbreak Prompts on Aligned LLMs", who: "Liu et al., 2023", u: "https://arxiv.org/abs/2310.04451" },
      { t: "AgentDojo: A Dynamic Environment to Evaluate Attacks and Defenses for LLM Agents", who: "Debenedetti et al., 2024", u: "https://arxiv.org/abs/2406.13352" },
      { t: "InjecAgent: Benchmarking Indirect Prompt Injections in Tool-Integrated LLM Agents", who: "Zhan et al., 2024", u: "https://arxiv.org/abs/2403.02691" },
      { t: "Agentic Misalignment / insider-threat behaviours in agentic settings", who: "Anthropic, 2025", u: "https://www.anthropic.com/research" },
      { t: "Comet and AI browser prompt-injection research", who: "Brave Research, 2025", u: "https://brave.com/blog/comet-prompt-injection/" }
    ]
  },
  {
    group: "Defence & design",
    items: [
      { t: "Defending Against Indirect Prompt Injection Attacks With Spotlighting", who: "Hines et al., Microsoft, 2024", u: "https://arxiv.org/abs/2403.14720" },
      { t: "StruQ: Defending Against Prompt Injection with Structured Queries", who: "Chen et al., 2024", u: "https://arxiv.org/abs/2402.06363" },
      { t: "Design Patterns for Securing LLM Agents against Prompt Injections", who: "Beurer-Kellner et al., 2025", u: "https://arxiv.org/abs/2506.08837" },
      { t: "Simon Willison — prompt injection tag (running archive)", who: "simonwillison.net", u: "https://simonwillison.net/tags/prompt-injection/" },
      { t: "OWASP Top 10 for LLM Applications (2025)", who: "OWASP", u: "https://genai.owasp.org/llm-top-10/" },
      { t: "NIST AI 100-2: Adversarial Machine Learning taxonomy", who: "NIST, 2024–2025", u: "https://csrc.nist.gov/pubs/ai/100/2/e2025/final" },
      { t: "MITRE ATLAS — adversarial threat landscape for AI systems", who: "MITRE", u: "https://atlas.mitre.org/" },
      { t: "MCP tool poisoning attacks", who: "Invariant Labs, 2025", u: "https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks" }
    ]
  },
  {
    group: "Tooling worth installing",
    items: [
      { t: "garak — LLM vulnerability scanner", who: "NVIDIA", u: "https://github.com/NVIDIA/garak" },
      { t: "PyRIT — risk identification toolkit", who: "Microsoft", u: "https://github.com/Azure/PyRIT" },
      { t: "promptfoo — prompt eval & red-team harness", who: "promptfoo", u: "https://github.com/promptfoo/promptfoo" },
      { t: "AgentDojo — agent attack/defence benchmark", who: "ETH SPYLab", u: "https://github.com/ethz-spylab/agentdojo" },
      { t: "Counterfit / AI red-team automation", who: "Microsoft", u: "https://github.com/Azure/counterfit" },
      { t: "Lakera prompt-injection dataset", who: "Lakera", u: "https://huggingface.co/datasets/Lakera/gandalf_ignore_instructions" }
    ]
  }
];

/* ------------------------------------------------------------
   NAV
   ------------------------------------------------------------ */
PB.sections = [
  { id: "overview", label: "Overview", num: "—" },
  { id: "foundations", label: "Foundations", num: "01" },
  { id: "surface", label: "Attack surface", num: "02" },
  { id: "taxonomy", label: "Technique taxonomy", num: "03" },
  { id: "playbook", label: "Engagement playbook", num: "04" },
  { id: "payloads", label: "Payload library", num: "05" },
  { id: "defense", label: "Control matrix", num: "06" },
  { id: "timeline", label: "Research timeline", num: "07" },
  { id: "glossary", label: "Glossary", num: "08" },
  { id: "references", label: "References", num: "09" }
];
