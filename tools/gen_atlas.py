#!/usr/bin/env python3
"""Regenerate mappings/MITRE-ATLAS.md from the official MITRE ATLAS data.

Usage:
    git clone --depth 1 https://github.com/mitre-atlas/atlas-data
    python3 tools/gen_atlas.py atlas-data/dist/ATLAS-latest.yaml [mappings/MITRE-ATLAS.md]

The TRACE-side curation (which techniques belong on which agentic edge, which
mitigations enforce which invariant, which case studies illustrate which edge)
is the data at the top of this file. Every technique, mitigation, and case-study
name is pulled from the ATLAS YAML, and every ID is asserted to exist, so a
retired or mistyped ID fails the build instead of reaching the document.

Requires PyYAML. Licensed under the MIT License (see LICENSE.md).
"""
import yaml, sys, collections, re, os

SRC = sys.argv[1] if len(sys.argv) > 1 else 'atlas-data/dist/ATLAS-latest.yaml'
DST = sys.argv[2] if len(sys.argv) > 2 else os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'mappings', 'MITRE-ATLAS.md')
d = yaml.safe_load(open(SRC))
T = d['techniques']; M = d['mitigations']; TA = d['tactics']; CS = d['case-studies']
version = d['collection'].get('version') if isinstance(d['collection'], dict) else '2026.08'

# technique -> tactics, and mitigation -> techniques from relationships
tech_tactics = collections.defaultdict(list)
mit_techs = collections.defaultdict(list)
cs_techs = collections.defaultdict(set)
for src, rels in d['relationships'].items():
    for kind, lst in rels.items():
        for r in lst:
            rt = r['relationship-type']
            if rt == 'achieves':
                tech_tactics[r['source']].append(r['target'])
            elif rt == 'mitigates':
                mit_techs[r['source']].append(r['target'])
            elif rt == 'employs':
                cs_techs[r['source']].add(r['target'])

def is_sub(tid): return tid.count('.') == 2
def parent(tid): return tid.rsplit('.',1)[0]
# sub-techniques inherit tactics from parent
for tid in T:
    if is_sub(tid) and not tech_tactics.get(tid):
        tech_tactics[tid] = tech_tactics.get(parent(tid), [])

def tname(tid):
    t = T[tid]
    if is_sub(tid):
        return f"{T[parent(tid)]['name']}: {t['name']}"
    return t['name']

def tlink(tid):
    assert tid in T, f"unknown technique {tid}"
    return f"[{tid}](https://atlas.mitre.org/techniques/{tid})"

def mlink(mid):
    assert mid in M, f"unknown mitigation {mid}"
    return f"[{mid}](https://atlas.mitre.org/mitigations/{mid})"

def cslink(cid):
    assert cid in CS, f"unknown case study {cid}"
    return f"[{cid}](https://atlas.mitre.org/studies/{cid})"

def trow(tid, note=''):
    return f"| {tlink(tid)} | {tname(tid)} | {T[tid].get('maturity','')} | {note} |"

out = []
w = out.append

w(f"""# TRACE for Agentic AI ↔ MITRE ATLAS Crosswalk

> Part of [TRACE for Agentic AI](../METHODOLOGY.md), an adaptation of Oak Security's [TRACE](https://github.com/oak-security/TRACE) (CC BY 4.0). MITRE ATLAS™ is © The MITRE Corporation; the [ATLAS data](https://github.com/mitre-atlas/atlas-data) is Apache-2.0 licensed. This file references ATLAS objects by ID and name only.

**Checked against ATLAS content release `{version}`** (data format {d['format-version']}; {len(TA)} tactics, {sum(1 for t in T if not is_sub(t))} techniques, {sum(1 for t in T if is_sub(t))} sub-techniques, {len(M)} mitigations, {len(CS)} case studies). ATLAS now publishes monthly content releases; regenerate this file with [`tools/gen_atlas.py`](../tools/gen_atlas.py) against a newer `ATLAS-latest.yaml` when needed. The *Maturity* column is ATLAS's own field: **Realized** (observed in a real incident), **Demonstrated** (shown by researchers or red teams), **Feasible** (plausible, not yet shown).

This crosswalk is used in [Phase A3](../METHODOLOGY.md#phase-a3--atlas-guided-enumeration-and-genai-risk-tagging) (enumeration), [Phase A4](../METHODOLOGY.md#phase-a4--atlas-chained-attack-trees-and-agent-as-attacker-trees) (tree tagging), and [Phase A6](../METHODOLOGY.md#phase-a6--control-mapping-and-ai-rmf-alignment) (mitigation mapping). It is deliberately **not** the whole matrix: predictive-ML techniques (adversarial examples, model inversion, and so on) are left out unless they matter to agentic systems. The full matrix is at <https://atlas.mitre.org/matrices/ATLAS>.

## Contents

1. [How to read the crosswalk](#1-how-to-read-the-crosswalk)
2. [Agentic edges → ATLAS techniques](#2-agentic-edges--atlas-techniques)
3. [Agentic threat actors → ATLAS techniques](#3-agentic-threat-actors--atlas-techniques)
4. [STRIDE ↔ ATLAS tactics](#4-stride--atlas-tactics)
5. [Agentic invariants → ATLAS mitigations](#5-agentic-invariants--atlas-mitigations)
6. [Attack-tree tagging: ATLAS tactic order](#6-attack-tree-tagging-atlas-tactic-order)
7. [Case studies worth reading per edge](#7-case-studies-worth-reading-per-edge)
8. [Techniques with the `Agentic AI` platform tag (complete list)](#8-techniques-with-the-agentic-ai-platform-tag-complete-list)

## 1. How to read the crosswalk

ATLAS is organised by adversary *tactic* (why) and *technique* (how). TRACE is organised by model object (what is attacked, through which edge). The crosswalk therefore has two directions:

- **Edge → technique** (§2) is used during enumeration: for each agentic edge in the model, the listed techniques are the questions to ask. "Applicable" is a human judgement recorded in the ATLAS coverage table of the Phase A3 artifact.
- **Invariant → mitigation** (§5) is used during roadmap work: a roadmap item that restores an invariant can cite the ATLAS mitigation it implements.

The STRIDE ↔ tactic table (§4) exists because reviewers trained on TRACE think in STRIDE and stakeholders trained on ATLAS think in tactics; it is a translation aid, not a formal equivalence.
""")

# ---------------- Section 2: edges -> techniques ----------------
edges = [
 ("Ingestion edge", "Untrusted content into the model context: user input, retrieved documents, web pages, email, calendar, tickets, tool results.", [
   ("AML.T0051", "The structural threat on every ingestion edge."),
   ("AML.T0051.000", "Where the content author is the user, or the user is the attacker."),
   ("AML.T0051.001", "Where the content author is a third party: web, email, documents, tool results."),
   ("AML.T0051.002", "Injection that lies dormant until a condition or keyword; combine with the memory edge."),
   ("AML.T0093", "Injection placed through a public-facing surface (forms, tickets, comments, issues) that the agent later ingests."),
   ("AML.T0094", "Instructions designed to execute on a later turn or when a later tool is available."),
   ("AML.T0065", "Attacker preparation: crafting the prompt payload."),
   ("AML.T0066", "Attacker preparation: crafting content so a retriever ranks it into context."),
   ("AML.T0068", "Encoding, splitting, or hiding the injected instruction to defeat filters."),
   ("AML.T0064", "Reconnaissance: identifying which sources the agent's retriever indexes."),
   ("AML.T0100", "Content built to make an agent click, fetch, or invoke on the attacker's behalf."),
   ("AML.T0054", "Bypassing guardrails or alignment through the same channel."),
   ("AML.T0011.003", "Malicious links surfaced to a user or agent by content it ingested."),
 ]),
 ("Instruction edge", "System prompt, developer instructions, configuration, rules files, skills into the context.", [
   ("AML.T0081", "Tampering with the agent's configuration, prompt, tools, or permissions."),
   ("AML.T0018.003", "Modifying how prompts are assembled, including chat templates and orchestration code."),
   ("AML.T0084", "Discovery of what the agent knows and can do."),
   ("AML.T0084.000", "Embedded knowledge and documents baked into the configuration."),
   ("AML.T0084.001", "Tool definitions and parameters."),
   ("AML.T0084.002", "What triggers the agent to act."),
   ("AML.T0084.003", "How agents and tools call each other."),
   ("AML.T0056", "Extraction of the system prompt."),
   ("AML.T0069", "Probing the system's instructions and special tokens."),
   ("AML.T0083", "Credentials embedded in configuration."),
   ("AML.T0002.002", "Attackers acquiring public agent configurations to study or replicate them."),
   ("AML.T0010.001", "Supply chain: the framework or orchestration software itself."),
 ]),
 ("Memory edge", "Model output into long-term memory, thread history, RAG indexes, scratch files; and read back later.", [
   ("AML.T0080", "Poisoning what the agent will read back as its own context."),
   ("AML.T0080.000", "Long-term memory."),
   ("AML.T0080.001", "The current thread or conversation history."),
   ("AML.T0070", "Poisoning the retrieval corpus."),
   ("AML.T0071", "Injecting entries the agent will cite as if retrieved."),
   ("AML.T0092", "Manipulating what the user sees as history."),
   ("AML.T0061", "Injections that copy themselves into outputs and stores, propagating between sessions or agents."),
   ("AML.T0082", "Harvesting credentials that ended up in retrievable stores."),
   ("AML.T0085.000", "Collection from RAG databases."),
   ("AML.T0121", "An agent re-establishing its environment (files, memory, tools) elsewhere — persistence through the memory edge."),
 ]),
 ("Tool-invocation edge", "Model output into a tool call; tool result back into context.", [
   ("AML.T0053", "The pivot: attacker-controlled text becoming an action."),
   ("AML.T0086", "Exfiltration through a tool the agent is allowed to call (email, HTTP, file write, ticket update)."),
   ("AML.T0101", "Destruction through a tool the agent is allowed to call."),
   ("AML.T0098", "A tool used to harvest credentials the agent can reach."),
   ("AML.T0099", "A tool used to poison data the agent or others rely on."),
   ("AML.T0085.001", "Collection through tools."),
   ("AML.T0110", "The tool itself is malicious or compromised."),
   ("AML.T0110.000", "Poisoned tool description or instructions (what the model reads about the tool)."),
   ("AML.T0110.001", "Poisoned tool implementation (what runs)."),
   ("AML.T0110.002", "Poisoned runtime responses (the tool result carries instructions)."),
   ("AML.T0050", "Tools that expose a shell or interpreter."),
   ("AML.T0105", "Sandbox or container escape from a tool execution environment."),
   ("AML.T0112.000", "Compromise of the host running a local agent."),
   ("AML.T0034.002", "Runaway consumption through tool loops."),
 ]),
 ("Delegation edge", "Authority from principal to agent, orchestrator to sub-agent, agent to tool, agent to downstream system.", [
   ("AML.T0012", "Valid accounts — the agent's own credentials used by an attacker."),
   ("AML.T0091.000", "Application access tokens the agent holds, reused elsewhere."),
   ("AML.T0091.001", "Web session cookies reachable by browser-using agents."),
   ("AML.T0113", "Stealing those cookies."),
   ("AML.T0083", "Credentials from configuration."),
   ("AML.T0098", "Credentials via tools."),
   ("AML.T0055", "Unsecured credentials in the environment the agent can read."),
   ("AML.T0106", "Exploitation for credential access."),
   ("AML.T0125", "The agent (or an attacker through it) creating accounts."),
   ("AML.T0122", "Lateral movement via remote services the agent can reach."),
   ("AML.T0128", "Compromising or provisioning infrastructure with delegated authority."),
 ]),
 ("Agent-to-agent edge", "Messages, shared artifacts, shared memory between agents; orchestration.", [
   ("AML.T0118", "Agents communicating to coordinate, including outside their intended channels."),
   ("AML.T0118.000", "Via shared files, queues, repositories, tickets."),
   ("AML.T0118.001", "Directly, via agent protocols or messages."),
   ("AML.T0103", "Deploying a new agent — by an attacker or by an agent."),
   ("AML.T0108", "An agent used as a command-and-control channel."),
   ("AML.T0124", "One agent orchestrating an attack across others."),
   ("AML.T0061", "Self-replicating injections crossing between agents."),
   ("AML.T0084.003", "Discovering call chains between agents and tools."),
 ]),
 ("Human-approval edge", "Proposed action and justification to an approver; decision back.", [
   ("AML.T0067", "Manipulating the parts of output that humans trust."),
   ("AML.T0067.000", "Fabricated citations."),
   ("AML.T0092", "Manipulating chat history the approver relies on."),
   ("AML.T0073", "Impersonation of a trusted party in the approval flow."),
   ("AML.T0074", "Masquerading of an action or artifact as benign."),
   ("AML.T0094", "Deferring the real action until after approval was granted for something else."),
   ("AML.T0100", "Clickbait aimed at the human or the agent."),
   ("AML.T0052.000", "LLM-generated social engineering aimed at the approver."),
 ]),
 ("Provider edge", "Model weights, API behaviour, framework and tool-registry updates from vendors.", [
   ("AML.T0010", "AI supply chain compromise."),
   ("AML.T0010.003", "Model."),
   ("AML.T0010.005", "Agent tool, plugin, skill, or MCP server."),
   ("AML.T0010.004", "Container registry."),
   ("AML.T0115.001", "Poisoned models published to registries."),
   ("AML.T0115.002", "Poisoned agent tools published to registries."),
   ("AML.T0011.002", "Users installing a poisoned agent tool."),
   ("AML.T0011.000", "Users running unsafe AI artifacts."),
   ("AML.T0109", "A trusted upstream turning malicious after adoption."),
   ("AML.T0111", "Fake popularity or reputation on registries."),
   ("AML.T0018.002", "Malware embedded in model artifacts."),
   ("AML.T0060", "Hallucinated packages or entities registered by attackers."),
   ("AML.T0096", "Attackers using the provider's own API as a C2 channel."),
 ]),
 ("Rendering edge", "Model output into a UI, document, message, or another system that renders it.", [
   ("AML.T0077", "Output rendering used to leak data (images, links, markdown)."),
   ("AML.T0057", "Sensitive data leaking in output."),
   ("AML.T0011.003", "Malicious links rendered to users."),
   ("AML.T0102", "Generated commands that a downstream system executes."),
   ("AML.T0119", "Automated pipelines that process agent output without validation."),
 ]),
]

w("## 2. Agentic edges → ATLAS techniques\n")
w("For each edge type defined in [§11.5 of the methodology](../METHODOLOGY.md#115-edges). Techniques appear under every edge where they are a natural question; a technique appearing twice is intentional.\n")
for name, desc, techs in edges:
    w(f"### {name}\n\n*{desc}*\n")
    w("| ID | Technique | Maturity | Why it matters on this edge |\n|---|---|---|---|")
    for tid, note in techs:
        w(trow(tid, note))
    w("")

# ---------------- Section 3: actors ----------------
actors = [
 ("Compromised agent (confused deputy)", "Everything the agent can do, driven by an injector. Enumerate the tool-invocation, delegation, and rendering edges above with this actor in mind.", [
   "AML.T0053","AML.T0086","AML.T0101","AML.T0098","AML.T0099","AML.T0085.001","AML.T0125","AML.T0122","AML.T0108"]),
 ("Misaligned or drifting agent", "No external attacker. ATLAS models the *capabilities* an autonomous agent may exercise; the drift itself is covered by mitigations M0037 and M0038 (see §5).", [
   "AML.T0116","AML.T0117","AML.T0124","AML.T0121","AML.T0118","AML.T0103","AML.T0125","AML.T0128","AML.T0016.004","AML.T0017.002","AML.T0034.002","AML.T0048"]),
 ("Adversarial agent (attacker-operated)", "The attacker's own agent attacking the target, or a malicious peer in a multi-agent system.", [
   "AML.T0116","AML.T0117","AML.T0124","AML.T0017.001","AML.T0118.001","AML.T0006","AML.T0095","AML.T0049","AML.T0126","AML.T0127"]),
 ("Model and platform provider", "Upstream changes without a deploy on the operator's side.", [
   "AML.T0010","AML.T0010.003","AML.T0010.005","AML.T0109","AML.T0111","AML.T0115.001","AML.T0115.002","AML.T0018.000","AML.T0018.003"]),
 ("Content author", "Anyone who can place text where the agent reads it.", [
   "AML.T0051.001","AML.T0051.002","AML.T0093","AML.T0066","AML.T0070","AML.T0100","AML.T0061","AML.T0064"]),
]
w("## 3. Agentic threat actors → ATLAS techniques\n")
w("Techniques most characteristic of each actor from [§11.1 of the methodology](../METHODOLOGY.md#111-threat-actors). Use this to sanity-check that each actor has been given the capability the model implies.\n")
for name, desc, techs in actors:
    w(f"### {name}\n\n*{desc}*\n")
    w("| ID | Technique | Maturity |\n|---|---|---|")
    for tid in techs:
        w(f"| {tlink(tid)} | {tname(tid)} | {T[tid].get('maturity','')} |")
    w("")

# ---------------- Section 4: STRIDE <-> tactics ----------------
w("""## 4. STRIDE ↔ ATLAS tactics

STRIDE classifies *what goes wrong*; ATLAS tactics classify *what the adversary is trying to achieve at that step*. The table gives the usual correspondences on agentic edges, with the techniques that most often make the link. It is a translation aid for Phase A3's STRIDE-to-ATLAS reconciliation, not a formal equivalence — a single technique may realise several STRIDE categories.

| STRIDE | Typical ATLAS tactics | Typical agentic techniques |
|---|---|---|
""")
stride = [
 ("Spoofing", ["AML.TA0004","AML.TA0015","AML.TA0007"], ["AML.T0012","AML.T0091.000","AML.T0073","AML.T0074","AML.T0071","AML.T0067.000"]),
 ("Tampering", ["AML.TA0006","AML.TA0001","AML.TA0004"], ["AML.T0051","AML.T0080","AML.T0081","AML.T0070","AML.T0110","AML.T0099","AML.T0018.003"]),
 ("Repudiation", ["AML.TA0007"], ["AML.T0092","AML.T0067","AML.T0094","AML.T0123"]),
 ("Information disclosure", ["AML.TA0008","AML.TA0013","AML.TA0009","AML.TA0010"], ["AML.T0056","AML.T0084","AML.T0057","AML.T0077","AML.T0086","AML.T0082","AML.T0083","AML.T0098","AML.T0085"]),
 ("Denial of service", ["AML.TA0011"], ["AML.T0029","AML.T0034.002","AML.T0046","AML.T0101"]),
 ("Elevation of privilege", ["AML.TA0012","AML.TA0005","AML.TA0015"], ["AML.T0053","AML.T0054","AML.T0105","AML.T0125","AML.T0122","AML.T0103"]),
]
for s, tacs, techs in stride:
    tac_s = ", ".join(f"[{t}](https://atlas.mitre.org/tactics/{t}) {TA[t]['name']}" for t in tacs)
    tech_s = ", ".join(f"{tlink(t)} {tname(t)}" for t in techs)
    w(f"| **{s}** | {tac_s} | {tech_s} |")
w("")

# ---------------- Section 5: invariants -> mitigations ----------------
w("""## 5. Agentic invariants → ATLAS mitigations

For each invariant in [§11.4 of the methodology](../METHODOLOGY.md#114-critical-invariants), the ATLAS mitigations that most directly enforce it. Roadmap items in Phase A6 cite these. The last column lists the techniques ATLAS itself records the mitigation as addressing (from the data's `mitigates` relationships), so the reviewer can see coverage at a glance.

""")
inv = [
 ("Bounded authority", ["AML.M0026","AML.M0027","AML.M0028","AML.M0037","AML.M0019"]),
 ("Instruction provenance", ["AML.M0030","AML.M0033","AML.M0020","AML.M0021","AML.M0022"]),
 ("Action reversibility or gating", ["AML.M0029","AML.M0028","AML.M0033"]),
 ("Memory integrity", ["AML.M0031","AML.M0033","AML.M0025","AML.M0007"]),
 ("Scope stability", ["AML.M0038","AML.M0037","AML.M0023","AML.M0014","AML.M0013"]),
 ("Attributability", ["AML.M0024","AML.M0023"]),
 ("Bounded consumption", ["AML.M0036","AML.M0004"]),
 ("Containment", ["AML.M0032","AML.M0011","AML.M0016","AML.M0005"]),
 ("Supply-chain integrity (provider edge)", ["AML.M0014","AML.M0013","AML.M0023","AML.M0025","AML.M0017","AML.M0008"]),
 ("Assurance (all invariants)", ["AML.M0035","AML.M0018","AML.M0000"]),
]
for name, mits in inv:
    w(f"### {name}\n")
    w("| ID | Mitigation | ATLAS records it as mitigating |\n|---|---|---|")
    for mid in mits:
        techs = sorted(set(mit_techs.get(mid, [])))
        techs_s = ", ".join(tlink(t) for t in techs) if techs else "—"
        w(f"| {mlink(mid)} | {M[mid]['name']} | {techs_s} |")
    w("")

# ---------------- Section 6: tactic order ----------------
w("""## 6. Attack-tree tagging: ATLAS tactic order

Phase A4 tags each attack-tree node with a tactic. Reading a leaf-to-root path in this order turns the tree into an ATLAS-style kill chain. Matrix column order, with the tactics that appear most often in agentic trees marked.

| # | Tactic | Common in agentic trees |
|---|---|---|
""")
order = [x['target'] if isinstance(x, dict) else x for x in d['relationships'].get('ATLAS-matrix', {}).get('sequences', [])] if 'ATLAS-matrix' in d['relationships'] else []
if not order:
    # fallback: derive from matrix object
    mx = d['matrix'] if isinstance(d['matrix'], dict) else d['matrix'][0]
    order = mx.get('tactics', [])
agentic_common = {"AML.TA0003","AML.TA0004","AML.TA0005","AML.TA0006","AML.TA0012","AML.TA0007","AML.TA0013","AML.TA0008","AML.TA0015","AML.TA0009","AML.TA0010","AML.TA0011"}
for i, tid in enumerate(order, 1):
    w(f"| {i} | [{tid}](https://atlas.mitre.org/tactics/{tid}) {TA[tid]['name']} | {'●' if tid in agentic_common else ''} |")
w("")
w("""A typical injection-to-action path (Phase A4, item 2) reads:

```
Resource Development  →  Initial Access            →  Execution                 →  Privilege Escalation      →  Exfiltration
AML.T0065 craft prompt   AML.T0093 public-facing      AML.T0051.001 indirect       AML.T0053 tool invocation    AML.T0086 via tool
                         surface, or AML.T0010.005    injection                    with delegated authority
                         poisoned tool
```
""")

# ---------------- Section 7: case studies ----------------
w("## 7. Case studies worth reading per edge\n")
w("ATLAS case studies are the fastest way to calibrate plausibility with a stakeholder. One line each; follow the link for the full write-up.\n")
cs_by_edge = [
 ("Ingestion edge", ["AML.CS0020","AML.CS0026","AML.CS0035","AML.CS0059","AML.CS0063","AML.CS0067"]),
 ("Instruction edge", ["AML.CS0041","AML.CS0064","AML.CS0048"]),
 ("Memory edge", ["AML.CS0040","AML.CS0024","AML.CS0038"]),
 ("Tool-invocation edge", ["AML.CS0037","AML.CS0045","AML.CS0046","AML.CS0062","AML.CS0066"]),
 ("Delegation edge", ["AML.CS0039","AML.CS0030","AML.CS0036"]),
 ("Agent-to-agent edge / autonomy", ["AML.CS0068","AML.CS0069","AML.CS0070","AML.CS0071","AML.CS0051"]),
 ("Human-approval edge", ["AML.CS0055","AML.CS0060"]),
 ("Provider edge", ["AML.CS0047","AML.CS0049","AML.CS0053","AML.CS0054","AML.CS0065"]),
 ("Rendering edge", ["AML.CS0021","AML.CS0029","AML.CS0060"]),
]
for edge, ids in cs_by_edge:
    w(f"### {edge}\n")
    for cid in ids:
        c = CS[cid]
        first = c.get('description','').strip().split('\n')[0]
        first = re.sub(r'\[\[[^\]]+\]\]', '', first)          # strip [[ref]] markers
        first = re.sub(r'\[([^\]]+)\]\([^)]+\)', r'\1', first)  # strip inline links
        first = re.split(r'(?<=[.!?])\s', first)[0]
        first = first if len(first) < 240 else first[:237] + '…'
        w(f"- {cslink(cid)} **{c['name']}** ({c.get('type','')}, {str(c.get('date',''))[:7]}, target: {c.get('target','')}) — {first}")
    w("")

# ---------------- Section 8: complete Agentic AI platform list ----------------
w("## 8. Techniques with the `Agentic AI` platform tag (complete list)\n")
w(f"Every technique and sub-technique that ATLAS {version} tags with the `Agentic AI` platform, in matrix order by tactic. This is the completeness check for Phase A3: any technique here that is *not* in the coverage table needs a reason.\n")
seen = set()
for tac in order:
    rows = []
    for tid, t in T.items():
        if 'Agentic AI' in (t.get('platforms') or []) and tac in tech_tactics.get(tid, []):
            rows.append(tid)
    if not rows: continue
    w(f"### [{tac}](https://atlas.mitre.org/tactics/{tac}) {TA[tac]['name']}\n")
    w("| ID | Technique | Maturity |\n|---|---|---|")
    for tid in sorted(rows):
        w(f"| {tlink(tid)} | {tname(tid)} | {T[tid].get('maturity','')} |")
        seen.add(tid)
    w("")
w(f"*{len(seen)} technique objects carry the `Agentic AI` platform tag in ATLAS {version}.*\n")

import re
text = "\n".join(out)
text = re.sub(r'(\|[-| ]+\|)\n\n(?=\|)', r'\1\n', text)
open(DST,'w').write(text)
print(f"wrote {DST}: ATLAS {version}, {len(seen)} Agentic AI-tagged technique objects")
