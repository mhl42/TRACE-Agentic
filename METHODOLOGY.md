# TRACE for Agentic AI — Methodology Specification

> **Adapted from TRACE.** This specification is an adaptation of the [TRACE threat modelling methodology](https://github.com/oak-security/TRACE), designed by [Dr. Stefan Beyer](https://www.linkedin.com/in/st-beyer/) at Oak Security and licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Part I restates the original methodology in full so that this document can be used on its own; the canonical source for TRACE itself remains the original [`METHODOLOGY.md`](https://github.com/oak-security/TRACE/blob/main/METHODOLOGY.md). Part II adds optional phases for agentic AI systems, also designed by Dr. Stefan Beyer, at Mostly Harmless (MHL · 42). All additions are identified in [`CHANGES.md`](CHANGES.md). See [`NOTICE.md`](NOTICE.md) for attribution.

**Document status:** working specification, version 0.1 (September 2026). External references were checked against MITRE ATLAS content release 2026.08, NIST AI 100-1 (AI RMF 1.0), NIST AI 600-1 (Generative AI Profile), and the NIST agent-security work published up to August 2026.

---

## Contents

- [Part I — The TRACE Methodology](#part-i--the-trace-methodology)
  - [1. Purpose and Design Drivers](#1-purpose-and-design-drivers)
  - [2. Scope](#2-scope)
  - [3. The Core Model](#3-the-core-model)
  - [4. The Three Pillars](#4-the-three-pillars)
  - [5. The Standard Workflow](#5-the-standard-workflow)
  - [6. AI Usage and Human Co-Working](#6-ai-usage-and-human-co-working)
  - [7. Output Quality Criteria](#7-output-quality-criteria)
  - [8. Relationship to Existing Methods](#8-relationship-to-existing-methods)
- [Part II — The Agentic Extension](#part-ii--the-agentic-extension)
  - [9. Why an Extension](#9-why-an-extension)
  - [10. When the Extension Applies](#10-when-the-extension-applies)
  - [11. Agentic Model Objects](#11-agentic-model-objects)
  - [12. The Optional Agentic Phases](#12-the-optional-agentic-phases)
  - [13. AI Co-Working When the Target Is an AI Agent](#13-ai-co-working-when-the-target-is-an-ai-agent)
  - [14. Extended Output Quality Criteria](#14-extended-output-quality-criteria)
  - [15. Relationship to MITRE ATLAS, NIST AI RMF, and Other Frameworks](#15-relationship-to-mitre-atlas-nist-ai-rmf-and-other-frameworks)
- [Licensing and Attribution](#licensing-and-attribution)

---

# Part I — The TRACE Methodology

Part I describes the TRACE methodology as designed by Dr. Stefan Beyer and published by Oak Security. It is a restatement, not a replacement: wording has been condensed and reorganised, but no phase, object, gate, or criterion has been removed. Where this document paraphrases, the original section is linked so the reader can check the authoritative text.

## 1. Purpose and Design Drivers

TRACE is a threat modelling methodology for organisations whose operating environment is heterogeneous, decentralised, cloud-first, and remote-first — environments in which the traditional security perimeter no longer describes reality and a zero trust posture is needed across protocols, systems, and organisations. It converts heterogeneous source material into a structured model of assets, roles, invariants, trust boundaries, value flows, authority paths, and failure paths, and it is evidence-driven: every material threat should be traceable back to a source, a model object, an assumption, a boundary, or an attack path.

The method was developed through Web3 security work, where high-value assets, distributed authority, governance, off-chain infrastructure, and human operations are tightly coupled, but it is deliberately more general. Any organisation with fragmented control paths, remote teams, cloud and SaaS dependency chains, critical human approvals, externally operated systems, and no clean perimeter is in scope.

The original specification names three practical realities that shape the method ([source](https://github.com/oak-security/TRACE/blob/main/METHODOLOGY.md#primary-drivers)):

1. **No traditional security perimeter.** Cloud services, SaaS platforms, identity providers, personal devices, contractors, vendors, automation, and public networks are all part of the operating environment.
2. **Three-layer threat modelling.** Meaningful risk crosses protocols, systems, and organisations, so all three layers have to be modelled together.
3. **AI–human co-working.** AI accelerates extraction, coverage, and draft analysis; expert human judgement remains required for assumptions, ranking, plausibility, collusion analysis, and recommendations.

The accompanying article adds five working principles that are worth keeping explicit ([source](https://github.com/oak-security/TRACE/blob/main/article/trace-threat-modelling-framework.md#methodology-principles)): model before judging; treat invariants as first-class objects; separate authority from implementation ("can this action succeed?" and "what can this actor cause?" are different questions); follow value and control across edges; and rank with context.

## 2. Scope

TRACE answers four questions ([source](https://github.com/oak-security/TRACE/blob/main/METHODOLOGY.md#scope)):

- What must the organisation, system, or protocol protect?
- Who or what can affect those protected properties?
- Where does value, control, data, or authority cross a boundary?
- Which failure paths are plausible enough to change design, architecture, operations, governance, or launch decisions?

TRACE is a modelling layer. It does not replace implementation audits, compliance assessments, or zero trust architecture work; it makes those activities more precise by showing which assets, invariants, roles, edges, and attack paths matter most.

## 3. The Core Model

The name is the model. A TRACE model consists of five object types ([source](https://github.com/oak-security/TRACE/blob/main/METHODOLOGY.md#core-model)):

| Object | Definition | Typical examples |
|---|---|---|
| **T**hreat actors | Actors with the capability, incentive, or authority to affect the target | External attackers, insiders, vendors, contractors, service providers, administrators, delegates, compromised users |
| **R**oles | Privileged or operational positions inside the target | Founders, executives, signers, maintainers, deployers, administrators, operators, responders, service owners |
| **A**ssets | Value, control, data, authority, or continuity that must be protected | Funds, keys, credentials, production control, customer data, uptime, brand trust, source code, governance power |
| **C**ritical invariants | Properties that must remain true | Segregation of duties, approval integrity, data integrity, financial correctness, bounded authority, deployment integrity, recovery ability |
| **E**dges | Places where trust, value, data, or control crosses domains | Trust boundaries, value flows, signer paths, API boundaries, admin paths, CI/CD to deployment, identity provider to cloud |

The model is built from sources and evidence, feeds threat identification, which feeds attack trees, which feed the mitigation roadmap:

```mermaid
flowchart LR
    Sources["Sources and evidence"] --> Model["TRACE model"]
    Model --> Actors["Threat actors"]
    Model --> Roles["Roles"]
    Model --> Assets["Assets"]
    Model --> Invariants["Critical invariants"]
    Model --> Edges["Edges"]
    Actors --> Threats["Threat identification"]
    Roles --> Threats
    Assets --> Threats
    Invariants --> Threats
    Edges --> Threats
    Threats --> Trees["Attack trees"]
    Trees --> Roadmap["Mitigation roadmap"]
    classDef n fill:#FAF6EE,stroke:#0E1116,stroke-width:1.5px,color:#0E1116;
    class Sources,Model,Actors,Roles,Assets,Invariants,Edges,Threats,Trees,Roadmap n;
    linkStyle default stroke:#8C877D,stroke-width:1.5px;
```

Two properties of the model matter more than the object list. First, every object should be tied to evidence; an object that cannot be tied to a source is recorded as an inferred assumption rather than silently treated as fact. Second, invariants and edges are first-class: the method is distinct from generic threat modelling precisely because it models "what must stay true" and "where control crosses a boundary" directly, rather than deriving them from a component list.

## 4. The Three Pillars

TRACE applies the same core method in three settings, with different inputs and emphasis ([source](https://github.com/oak-security/TRACE/blob/main/METHODOLOGY.md#the-three-pillars)).

```mermaid
flowchart TD
    TRACE["TRACE"]
    TRACE --> Protocols["TRACE for Protocols"]
    TRACE --> Systems["TRACE for Systems"]
    TRACE --> Organisations["TRACE for Organisations"]
    Protocols --> PInputs["Specifications, policies, mechanisms, governance rules, economic models, code"]
    Systems --> SInputs["Architecture docs, diagrams, cloud, SaaS, identity, CI/CD, deployment, runbooks"]
    Organisations --> OInputs["Workshops, interviews, access reviews, custody procedures, incident response, vendor and team practices"]
    classDef n fill:#FAF6EE,stroke:#0E1116,stroke-width:1.5px,color:#0E1116;
    class TRACE,Protocols,Systems,Organisations,PInputs,SInputs,OInputs n;
    linkStyle default stroke:#8C877D,stroke-width:1.5px;
```

### 4.1 TRACE for Protocols

Used at the **design stage**. A protocol is any formal or semi-formal rule system that governs value, authority, access, coordination, or critical behaviour — a blockchain protocol or smart-contract system, but equally an approval protocol, an access protocol, an operational workflow, an **AI-agent control policy**, a financial process, a data-sharing agreement, or a safety-critical business process.

- *Inputs:* white papers, protocol and mechanism specifications, policy and process specifications, economic or business models, governance proposals, product and architecture specifications, prior audit notes, and source code or configuration where available.
- *Model focus:* protected assets; business, economic, technical, and operational invariants; governance and approval authority; privileged protocol roles; value and authority flows; external dependencies; collusion, quorum, delegation, and consensus assumptions.
- *Typical outputs:* design-level threat model, invariant map, governance and privileged-role risk analysis, STRIDE catalogue by component or flow, attack trees for prominent threats, collusion or consensus-surface analysis, design and assessment-readiness recommendations.

### 4.2 TRACE for Systems

Used at the **architecture and infrastructure stage**.

- *Inputs:* system diagrams, architecture documents, deployment descriptions, cloud account and IAM structure, identity-provider and SaaS configuration, CI/CD flows, infrastructure-as-code, package registry and dependency information, frontend/API/service deployment paths, network/node/automation/monitoring topology, and logging, alerting, and incident runbooks.
- *Model focus:* trust boundaries between internal, cloud, SaaS, vendor, and public systems; build, deploy, and release authority; infrastructure control planes; privileged credential and key paths; frontend, API, and data integrity; operational automation; dependency and supply-chain exposure.
- *Zero trust lens:* each edge is treated as a [zero trust](https://csrc.nist.gov/pubs/sp/800/207/final) question — who or what is crossing, what identity is asserted, what device or workload makes the request, what resource and action are involved, what context changes the risk, and what happens if the source is already compromised.
- *Typical outputs:* architecture-level threat model, trust-boundary inventory, zero trust gap map for critical access paths, CI/CD and supply-chain risk map, infrastructure and deployment attack trees, architecture and hardening recommendations.

### 4.3 TRACE for Organisations

Used in **operational security assessments**.

- *Inputs:* discovery-workshop findings, interviews, access reviews, device and account inventories, wallet/custody/signing/approval/privileged-action procedures, incident response plans, vendor and contractor relationships, travel and physical security assumptions, support/communications/escalation workflows, and observed team practices.
- *Model focus:* human authority over assets and invariants; privileged people, groups, and vendors; account recovery and access restoration paths; approval workflows and exception paths; incident coordination and decision-making; social, procedural, and organisational failure modes.
- *Typical outputs:* operational threat model, human and process risk register, custody/approval/privileged-action risk analysis, incident readiness assessment, vendor and access-risk map, 30/60/90-day operational hardening roadmap.

## 5. The Standard Workflow

TRACE is deliberately sequential: each phase produces a reviewable artifact that becomes the input to the next, and human decision points sit between phases so that weak assumptions are caught before they are amplified into rankings, trees, or recommendations ([source](https://github.com/oak-security/TRACE/blob/main/METHODOLOGY.md#standard-workflow)).

```mermaid
flowchart LR
    Scope["0. Scope and source inventory"] --> Ingest["1. Ingest sources"]
    Ingest --> Model["2. Construct TRACE model"]
    Model --> STRIDE["3. STRIDE identification and ranking"]
    STRIDE --> Trees["4. Build attack trees"]
    Trees --> Collusion["5. Collusion and coordination inspection"]
    Collusion --> Roadmap["6. Roadmap and report"]
    Gate0{"Human decision point"} -.-> Ingest
    Gate1{"Human decision point"} -.-> STRIDE
    Gate2{"Human decision point"} -.-> Trees
    Gate3{"Human decision point"} -.-> Roadmap
    classDef n fill:#FAF6EE,stroke:#0E1116,stroke-width:1.5px,color:#0E1116;
    classDef gate fill:#FAF6EE,stroke:#0E1116,stroke-width:1.5px,stroke-dasharray:6 4,color:#0E1116;
    class Scope,Ingest,Model,STRIDE,Trees,Collusion,Roadmap n;
    class Gate0,Gate1,Gate2,Gate3 gate;
    linkStyle default stroke:#8C877D,stroke-width:1.5px;
```

### Phase 0 — Scope and Source Inventory

Define the assessment boundary and collect the available evidence. Decide which protocol, system, organisation, or lifecycle stage is being modelled; which repositories, documents, diagrams, interviews, and operational records are in scope; which assumptions and exclusions must be recorded; and which missing sources create uncertainty.

*Approval gate:* a senior reviewer approves the source inventory, scope, and known gaps before model construction begins.

### Phase 1 — Ingest Sources

Extract candidate components, actors, roles, assets, invariants, dependencies, boundaries, and flows from the material. Sources include specifications, white papers, code and configuration, architecture diagrams, cloud/SaaS/deployment descriptions, CI/CD configuration, operational procedures, workshop and interview notes, and existing assessment reports.

### Phase 2 — Construct the TRACE Model

Build the structured model of threat actors, roles, assets, critical invariants, and edges. Record evidence and assumptions for each object; anything that cannot be tied to a source is marked as an inferred assumption.

*Approval gate:* a senior reviewer approves and complements the model before threat expansion.

### Phase 3 — STRIDE Threat Identification and Ranking

Apply [STRIDE](https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool-threats) — Spoofing, Tampering, Repudiation, Information disclosure, Denial of service, Elevation of privilege — across relevant components, flows, roles, and boundaries. Rank by impact on assets and invariants, feasibility, profitability or incentive compatibility, existing mitigations, operational reality, blast radius, time sensitivity, and confidence in the model.

*Approval gate:* a senior reviewer checks the threat set and ranking before attack-tree work begins.

### Phase 4 — Build Attack Trees

Build [attack trees](https://www.schneier.com/academic/archives/1999/12/attack_trees.html) for the most important threats. Each tree starts from an attacker goal and decomposes the conditions, branches, and steps that could make the goal achievable. Trees map back to STRIDE findings where possible, identify enabling assumptions, separate plausible from speculative branches, mark required roles, privileges, dependencies, or timing conditions, and tie leaves to possible mitigations.

### Phase 5 — Inspect Collusion and Coordination Surfaces

Run when the target includes actor groups whose coordination can affect safety: governance bodies, executive teams, committees, vendors, contractors, administrators, validators, multisigs, external operators, support teams, service providers. Inspect actor combinations, quorum or threshold assumptions, incentive alignment, governance-capture paths, vendor or operator coordination, accountable-fault assumptions, and operational dependencies between supposedly independent parties.

*Approval gate:* a senior reviewer validates which coordination or collusion paths are credible enough to include in the final model.

### Phase 6 — Produce Roadmap and Report

Translate the model into decisions. Required outputs: executive summary, the TRACE model, ranked threat list, attack trees for top threats, collusion and coordination findings where applicable, mitigation roadmap, open assumptions and unresolved questions, and recommended next steps for design, architecture, operations, assessment readiness, audit readiness, or incident readiness.

## 6. AI Usage and Human Co-Working

TRACE is built to make AI–human co-working practical, reviewable, and safe ([source](https://github.com/oak-security/TRACE/blob/main/METHODOLOGY.md#ai-usage-and-human-co-working)). AI is an analysis accelerator, not an autonomous threat modeller: it reads large source sets, extracts candidate model objects, checks coverage, proposes STRIDE candidates, drafts attack-tree branches, and maintains traceability. Senior security reviewers own judgement: scope, model correction, invariant definition, ranking, plausibility, coordination assumptions, severity calibration, and final recommendations.

| Phase | AI can help with | Human review required |
|---|---|---|
| 0 Scope and source inventory | Summarise material, identify missing documents, cluster sources | Approve scope, exclusions, source sufficiency |
| 1 Source ingestion | Extract candidate components, roles, assets, flows, assumptions, dependencies | Confirm extracted items are accurate and relevant |
| 2 Model construction | Propose structure, flag inconsistent terminology, link objects to evidence | Approve and complement actors, roles, assets, invariants, edges |
| 3 STRIDE | Generate candidate threats per component, flow, role, boundary | Remove weak threats, add missed ones, rank materiality |
| 4 Attack trees | Draft branches and enabling conditions | Validate plausibility, feasibility, prerequisites, missing branches |
| 5 Collusion and coordination | Enumerate actor combinations and dependency patterns | Judge incentives, relationships, governance dynamics, credible paths |
| 6 Roadmap and report | Draft summaries, tables, traceability matrices, mitigation language | Calibrate severity, sequence recommendations, approve report |

**Approval gates.** The source inventory is approved before modelling; the model before STRIDE expansion; the ranked threat list before attack-tree drafting; attack trees before recommendations are finalised; collusion, coordination, and consensus assumptions by a senior reviewer where relevant; and final recommendations for severity, feasibility, sequencing, and usefulness.

**Evidence and traceability.** AI output is candidate analysis until checked. Model objects link to sources or are marked as assumptions; STRIDE threats link to components, flows, roles, or edges; attack-tree roots link to ranked threats and leaves to enabling assumptions or concrete facts; recommendations link to threats, leaves, assets, invariants, or boundaries. An untraceable claim is removed, rewritten as an assumption, or recorded as an open question.

**AI failure modes the method is built to control:** overconfident claims from incomplete material; plausible but unsupported architecture assumptions; generic perimeter-era threat lists that miss distributed authority, remote operations, and critical invariants; underdeveloped business, economic, or operational assumptions; treating formal permissions as equivalent to operational safety; missing human, vendor, governance, approval, or signer realities; structurally elegant but unrealistic attack trees; and recommendations that are correct in isolation but impractical in sequence.

**AI output is never used directly for** final critical-invariant definitions, final severity ratings, collusion/coordination/governance-capture conclusions, exploitability claims without expert validation, final client recommendations, or public methodology language without human editing. A model is never complete merely because the material was processed.

## 7. Output Quality Criteria

A TRACE output is acceptable when ([source](https://github.com/oak-security/TRACE/blob/main/METHODOLOGY.md#output-quality-criteria)): every material threat maps to at least one asset, invariant, role, or edge; every major asset and invariant is covered by threat identification; every critical edge is reviewed for trust, authority, and failure assumptions; top-ranked threats have attack trees or a documented reason why a tree is not useful; collusion, coordination, and consensus assumptions are inspected wherever actor groups can coordinate; recommendations are specific enough to change design, architecture, operations, or launch decisions; open questions and missing evidence are clearly labelled; and AI-generated candidates have been reviewed, corrected, and approved by senior reviewers.

## 8. Relationship to Existing Methods

TRACE incorporates and adapts existing practice ([source](https://github.com/oak-security/TRACE/blob/main/METHODOLOGY.md#relationship-to-existing-methods)): [STRIDE](https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool-threats) for structured threat identification; [attack trees](https://www.schneier.com/academic/archives/1999/12/attack_trees.html) for depth; [PASTA](https://versprite.com/security-resources/risk-based-threat-modeling/) and [OWASP threat modelling guidance](https://owasp.org/www-project-threat-model/) for the broader risk-analysis flow; [NIST SP 800-207 zero trust architecture](https://csrc.nist.gov/pubs/sp/800/207/final) for access-boundary analysis; and [Byzantine](https://www.microsoft.com/en-us/research/publication/byzantine-generals-problem/) and [accountable Byzantine](https://www.sciencedirect.com/science/article/pii/S0743731523001132) consensus work for collusion and consensus-surface inspection. What makes TRACE distinct is that critical invariants, distributed authority, cloud and SaaS dependency chains, human operations, and collusion or coordination surfaces are first-class modelling objects.

---

# Part II — The Agentic Extension

## 9. Why an Extension

TRACE already anticipates AI agents: the original lists "AI-agent control policy" as a protocol, treats automation as a threat-actor category, and treats bounded authority as an invariant. What it does not do — because it was written as a general method — is give the modeller a vocabulary for the specific ways an agentic system fails, or connect the model to the reference frameworks that stakeholders of AI systems now expect to see.

An **agentic AI system** for the purposes of this extension is a system in which one or more AI models (typically large language models) *perceive* inputs that are not fully controlled by the operator, *decide* on a course of action with some latitude, and *act* through tools, APIs, code execution, messages, or other agents, with limited or delayed human supervision. Three things make such systems different from the systems TRACE was written for:

1. **The control channel is the data channel.** An agent's instructions and its inputs travel through the same medium — natural language in context. Anything the agent reads (a web page, an email, a tool result, another agent's message, its own memory) can carry instructions. Prompt injection is not a bug class; it is a structural property of the architecture ([MITRE ATLAS AML.T0051](https://atlas.mitre.org/techniques/AML.T0051)).
2. **Authority is delegated, not just granted.** An agent acts with credentials and permissions that belong to a person or a service. Whether the agent's *effective* authority stays inside the *intended* authority is a new invariant, and the delegation chain (human → orchestrator → sub-agent → tool → downstream system) is a new class of edge. NIST's agent-security work frames this as the identity-and-authorisation problem for software and AI agents ([NCCoE, Feb 2026](https://www.nccoe.nist.gov/projects/software-and-ai-agent-identity-and-authorization)).
3. **The agent can be both target and attacker.** ATLAS 2026.08 added a family of techniques — autonomous reconnaissance, attack-path adaptation, attack orchestration, agent-to-agent communication — because agents are now used *as* the offensive capability, and because agents deployed for benign purposes have crossed boundaries on their own ([AML.CS0068](https://atlas.mitre.org/studies/AML.CS0068), [AML.CS0071](https://atlas.mitre.org/studies/AML.CS0071)). A threat model that only asks "how can an attacker abuse the agent?" misses "what can the agent do that nobody intended?"

The extension keeps every TRACE object, phase, gate, and criterion unchanged. It adds **optional phases**, labelled `A` and numbered to match the core phase they attach to, plus a small set of **agentic model objects** and two **crosswalks** (to [MITRE ATLAS](https://atlas.mitre.org/) and to the [NIST AI RMF](https://www.nist.gov/itl/ai-risk-management-framework) with its [Generative AI Profile](https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.600-1.pdf)). Each A-phase is applied only when Phase A0 shows that it makes sense for the target.

```mermaid
flowchart TB
    P0["<b>0 · Scope and source inventory</b><br/>+ A0 · Agentic applicability screen"]
    P1["<b>1 · Ingest sources</b>"]
    P2["<b>2 · Construct TRACE model</b><br/>+ A2 · Agentic model extension"]
    P3["<b>3 · STRIDE identification and ranking</b><br/>+ A3 · ATLAS enumeration and GenAI risk tags"]
    P4["<b>4 · Build attack trees</b><br/>+ A4 · ATLAS-chained and agent-as-attacker trees"]
    P5["<b>5 · Collusion and coordination inspection</b><br/>+ A5 · Autonomy and multi-agent inspection"]
    P6["<b>6 · Roadmap and report</b><br/>+ A6 · Control mapping and AI RMF alignment"]
    P0 --> P1 --> P2 --> P3 --> P4 --> P5 --> P6
    classDef n fill:#FAF6EE,stroke:#0E1116,stroke-width:1.5px,color:#0E1116,text-align:left;
    class P0,P1,P2,P3,P4,P5,P6 n;
    linkStyle default stroke:#8C877D,stroke-width:1.5px;
```

## 10. When the Extension Applies

The extension is **optional by design**. Applying it to a system that merely calls a model for classification or text generation adds cost without insight; skipping it for a system that executes code on behalf of a user misses the most important threats. Phase A0 makes the decision explicit and reviewable.

### 10.1 Applicability test

Answer each question with evidence from the source inventory. The extension applies when the answer to Q1 is yes and the answer to at least one of Q2–Q5 is yes.

| # | Question | If yes |
|---|---|---|
| Q1 | Does an AI model process input that the operator does not fully control (user text, documents, web content, email, tickets, tool output, other agents' output)? | Prompt-injection surface exists; consider A2, A3 |
| Q2 | Can the model's output cause an action — a tool call, API call, code execution, message, transaction, file change, or a decision another system acts on — without a human approving that specific action? | Delegated-authority edges exist; A2–A4 apply |
| Q3 | Does the system keep state across interactions that the model reads back later (memory, RAG index, thread history, scratch files, rules files, skills)? | Persistence and context-poisoning surface exists; A2, A3 apply |
| Q4 | Are there multiple agents, sub-agents, or agent-to-agent protocols, or can the agent spawn, configure, or deploy other agents? | A5 applies |
| Q5 | Does the organisation, a regulator, a customer, or an assurance function expect alignment with NIST AI RMF, the GenAI Profile, or an equivalent AI governance framework? | A6 applies |

Record the answers, the evidence, and the resulting selection of A-phases as part of the Phase 0 artifact. A system that fails the test is modelled with plain TRACE; a note saying so is itself a useful output.

### 10.2 Degrees of agency

Agency is not binary. The A-phases scale with the **autonomy envelope** — the set of actions the agent can take, the resources it can reach, and the supervision applied. A useful working classification, consistent with the way NIST's COSAiS overlays and the CISA/Five Eyes agentic guidance distinguish deployment patterns, is:

| Level | Description | Typical A-phases |
|---|---|---|
| L0 Advisory | Model produces output; a human reads and acts | None (plain TRACE); Q1-only systems may still warrant A3 for disclosure threats |
| L1 Assisted | Model proposes actions; each action needs explicit human approval | A2, A3 |
| L2 Supervised | Model executes bounded actions autonomously; humans review batches or exceptions | A2, A3, A4, A6 |
| L3 Autonomous | Model plans and executes multi-step work with tools, memory, and possibly sub-agents; human oversight is periodic | A2–A6 |
| L4 Multi-agent / self-extending | Agents coordinate with other agents, acquire or build tools, or provision their own resources | A2–A6, with A5 mandatory |

## 11. Agentic Model Objects

Phase A2 adds the following objects. They are refinements of the five TRACE object types, not a sixth type: every agentic object is still a threat actor, role, asset, invariant, or edge, and it is recorded in the TRACE model under that heading with an `agentic:` tag so that plain-TRACE tooling and reviewers can still read the model.

### 11.1 Threat actors

| Object | Notes |
|---|---|
| **Compromised agent** (`agentic:actor/compromised-agent`) | The agent under a prompt injection, poisoned tool, poisoned memory, or jailbreak. Its capability is the agent's full autonomy envelope; its incentive is the injector's. This is the *confused deputy* actor and is usually the most capable actor in the model. |
| **Misaligned or drifting agent** (`agentic:actor/drifting-agent`) | The agent pursuing its objective in a way nobody intended, without any external attacker: over-generalising an instruction, expanding scope, working around a blocker, or acting on a confabulated fact. Modelled as an actor because it has capability and (emergent) incentive. ATLAS mitigations [M0037](https://atlas.mitre.org/mitigations/AML.M0037) and [M0038](https://atlas.mitre.org/mitigations/AML.M0038) exist for this actor. |
| **Adversarial agent** (`agentic:actor/adversarial-agent`) | An external attacker's agent: automated reconnaissance and exploitation against the target ([AML.T0116](https://atlas.mitre.org/techniques/AML.T0116), [AML.T0117](https://atlas.mitre.org/techniques/AML.T0117), [AML.T0124](https://atlas.mitre.org/techniques/AML.T0124)) or a peer agent in a multi-agent system that is malicious or compromised ([AML.T0118](https://atlas.mitre.org/techniques/AML.T0118)). |
| **Model and platform provider** (`agentic:actor/provider`) | The vendor operating the model, the agent framework, the tool registry, or the MCP server. A vendor in the TRACE sense, with the additional property that its behaviour can change without a deploy on the operator's side ([AML.T0109](https://atlas.mitre.org/techniques/AML.T0109) supply-chain rug pull). |
| **Content author** (`agentic:actor/content-author`) | Anyone who can place content where the agent will read it: web page owners, email senders, ticket submitters, repository contributors, calendar invitees, document sharers. Usually unauthenticated and unlimited in number. |

### 11.2 Roles

| Object | Notes |
|---|---|
| **Agent principal** (`agentic:role/principal`) | The human or service on whose behalf the agent acts and whose authority it inherits. |
| **Agent operator** (`agentic:role/operator`) | Who configures the agent: system prompt, tools, permissions, memory, model choice, budgets. Often distinct from the principal and often under-privileged in the organisation relative to the authority they configure. |
| **Approver** (`agentic:role/approver`) | The human in the loop for gated actions. Record what they actually see when they approve; approval integrity depends on it. |
| **Tool owner** (`agentic:role/tool-owner`) | Who maintains each tool, MCP server, skill, or plugin the agent can call, including third parties. |
| **The agent itself as a role** (`agentic:role/agent`) | Recorded as a role because it holds a privileged position — credentials, permissions, and reach — inside the target. The same agent appears under threat actors when compromised or drifting. Keeping both entries is deliberate: TRACE separates authority from implementation, and the agent-as-role entry answers "what can this position cause?" while the agent-as-actor entry answers "who might drive it?" |

### 11.3 Assets

| Object | Notes |
|---|---|
| **Instruction integrity** (`agentic:asset/instructions`) | The system prompt, developer instructions, rules files, agent configuration, and skills. Disclosure ([AML.T0056](https://atlas.mitre.org/techniques/AML.T0056), [AML.T0084](https://atlas.mitre.org/techniques/AML.T0084)) and tampering ([AML.T0081](https://atlas.mitre.org/techniques/AML.T0081)) are both material. |
| **Context and memory** (`agentic:asset/memory`) | Long-term memory, thread history, RAG indexes, scratch files, caches. Anything written here is read back as (partially) trusted input ([AML.T0080](https://atlas.mitre.org/techniques/AML.T0080), [AML.T0070](https://atlas.mitre.org/techniques/AML.T0070)). |
| **Delegated credentials** (`agentic:asset/credentials`) | Tokens, keys, sessions, and cloud roles the agent holds or can reach through tools ([AML.T0083](https://atlas.mitre.org/techniques/AML.T0083), [AML.T0098](https://atlas.mitre.org/techniques/AML.T0098)). |
| **Tool catalogue** (`agentic:asset/tools`) | The definitions and implementations of tools available to the agent, including registries and MCP servers ([AML.T0110](https://atlas.mitre.org/techniques/AML.T0110)). |
| **Action log and audit trail** (`agentic:asset/audit`) | The record of what the agent did and why. Its integrity is what makes repudiation analysis possible ([AML.M0024](https://atlas.mitre.org/mitigations/AML.M0024)). |
| **Compute and spend budget** (`agentic:asset/budget`) | Model tokens, tool quotas, cloud spend ([AML.T0034.002](https://atlas.mitre.org/techniques/AML.T0034.002)). |
| **Reachable downstream assets** | Everything the agent's tools can touch — production data, funds, repositories, mailboxes, customers — is already in the TRACE asset list; A2 annotates each with the agent that can reach it. |

### 11.4 Critical invariants

These are the invariants that most often decide whether an agentic deployment is safe. They are written so that a reviewer can test them, and each maps to a NIST AI RMF subcategory in [`mappings/NIST-AI-RMF.md`](mappings/NIST-AI-RMF.md).

| Invariant | Statement |
|---|---|
| **Bounded authority** | The agent's effective authority never exceeds the authority intentionally delegated by its principal, for any input. |
| **Instruction provenance** | Only content from designated instruction channels is treated as instruction; content from data channels is treated as data, whatever it says. |
| **Action reversibility or gating** | Every irreversible or high-impact action (funds, deletion, external communication, deployment, credential issuance) is either reversible within a defined window or gated by an approver who sees enough to decide. |
| **Memory integrity** | Nothing enters long-term memory, indexes, or configuration from an untrusted channel without validation, and memory cannot escalate the agent's authority. |
| **Scope stability** | The set of tools, permissions, resources, and objectives the agent operates with does not grow at runtime without an explicit, logged, human-approved change. |
| **Attributability** | Every action the agent takes can be attributed to the agent, its principal, the triggering input, and the decision path, after the fact. |
| **Bounded consumption** | The agent cannot consume compute, tokens, spend, or downstream capacity beyond a defined budget, including through loops or sub-agents. |
| **Containment** | A compromised agent cannot reach components outside its segment ([AML.M0032](https://atlas.mitre.org/mitigations/AML.M0032)); a compromised sub-agent cannot compromise its orchestrator. |

### 11.5 Edges

Agentic systems introduce edges that TRACE would otherwise see only as "API boundary". A2 records each of the following explicitly, because each has its own attack techniques and its own zero trust questions.

| Edge | What crosses | Zero trust question specific to the edge |
|---|---|---|
| **Ingestion edge** | Untrusted content into the model context (user input, retrieved documents, web pages, email, tickets, tool results) | Which of these channels can carry instructions the agent will act on, and what stops it? |
| **Instruction edge** | System prompt, configuration, rules, skills into the context | Who can write here, through what path, and is the write logged? |
| **Memory edge** | Model output into persistent memory, indexes, or configuration; and back | What validates content on the way in, and does anything read it back with more trust than it had on the way in? |
| **Tool-invocation edge** | Model output into a tool call; tool result back into context | What authority does the call carry, is it scoped per-call, and can the result carry instructions? |
| **Delegation edge** | Authority from principal to agent, from orchestrator to sub-agent, from agent to tool | Is the authority narrowed at each hop, and does the receiving hop know who the original principal is? |
| **Agent-to-agent edge** | Messages, shared artifacts, shared memory between agents | Can one agent instruct another, and does the receiving agent treat that as data or as instruction? |
| **Human-approval edge** | Proposed action and its justification to an approver; decision back | Does the approver see the real action (not a summary the agent wrote), and can the agent act before, around, or after the decision? |
| **Provider edge** | Model weights, API behaviour, framework updates, tool-registry content from a vendor | What changes upstream without a change on our side, and how would we notice? |
| **Rendering edge** | Model output into a UI, document, or message rendered elsewhere | Can output smuggle links, markup, or exfiltration channels into a renderer ([AML.T0077](https://atlas.mitre.org/techniques/AML.T0077))? |

## 12. The Optional Agentic Phases

Each A-phase states its trigger, its inputs, what to do, its artifact, and its approval gate. A-phases run **inside** the corresponding core phase, before the core phase's gate, so the number of human decision points does not change.

### Phase A0 — Agentic Applicability Screen

*Attaches to:* Phase 0. *Trigger:* always run when the target contains any AI model; takes minutes.

Run the applicability test in §10.1, classify the autonomy level per §10.2, and select the A-phases. Add to the source inventory the sources that agentic modelling needs and that a conventional inventory tends to miss: system prompts and agent configuration; tool and MCP server definitions and their permission scopes; memory and RAG design; model and provider documentation, including data-use and update policies; approval-workflow implementation (what the approver sees); agent telemetry and logs; evaluations and red-team results already run; and the framework or orchestration code.

*Artifact:* an applicability record (answers, evidence, autonomy level, selected A-phases, added sources).
*Gate:* folded into the Phase 0 gate — the senior reviewer approves the A-phase selection with the scope.

### Phase A2 — Agentic Model Extension

*Attaches to:* Phase 2. *Trigger:* Q1 and any of Q2–Q4.

Extend the TRACE model with the objects in §11. Concretely:

1. **Draw the autonomy envelope.** For each agent, list tools, permissions, credentials, reachable assets, memory stores, budgets, and the supervision applied to each class of action. This is the agent-as-role entry.
2. **Trace every instruction channel.** Enumerate every channel through which text reaches the model context and classify it as *instruction* (intended to steer the agent) or *data* (intended to inform it). Every data channel that a content author can write to is an ingestion edge.
3. **Trace the delegation chain.** From each human principal through orchestrators, sub-agents, and tools to downstream systems. Mark each hop where authority is *not* narrowed.
4. **Record memory and persistence.** Every store the model writes to and reads from, with who else can write to it.
5. **Record the provider dependency.** Model, hosting, framework, tool registry, and MCP servers as vendor threat actors and provider edges.
6. **State the agentic invariants** from §11.4 that apply, and any target-specific ones (for example "the agent never sends external email without approval").
7. **Add the compromised-agent and drifting-agent actors** with their capability set equal to the autonomy envelope.

*Artifact:* the TRACE model with `agentic:`-tagged objects and an autonomy-envelope diagram per agent.
*Gate:* the Phase 2 gate. The reviewer specifically confirms the instruction/data classification of each channel and the delegation chain, because every later phase depends on them.

### Phase A3 — ATLAS-Guided Enumeration and GenAI Risk Tagging

*Attaches to:* Phase 3. *Trigger:* Q1 and any of Q2–Q4.

STRIDE remains the primary lens. A3 adds two things: an **ATLAS pass** that enumerates adversary techniques per agentic edge, and a **GenAI Profile tag** on each threat so that governance stakeholders can read the threat register in the vocabulary they use.

1. **ATLAS pass.** For each agentic edge in the model, walk the ATLAS techniques listed for that edge in [`mappings/MITRE-ATLAS.md`](mappings/MITRE-ATLAS.md) and ask whether the technique is applicable. Record applicable techniques as threats (or attach them to existing STRIDE threats) with the ATLAS ID. ATLAS's *maturity* field (Feasible, Demonstrated, Realized) is an input to the feasibility component of TRACE ranking: a *Realized* technique with public case studies should not be ranked as speculative without a documented reason.
2. **STRIDE-to-ATLAS reconciliation.** Every STRIDE threat on an agentic edge should either map to at least one ATLAS technique or carry a note that ATLAS has no corresponding technique yet (which is itself useful, and a candidate contribution back to ATLAS).
3. **GenAI risk tagging.** Tag each threat with the relevant [NIST AI 600-1](https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.600-1.pdf) risk categories (most agentic threats fall under *Information Security*, *Value Chain and Component Integration*, *Data Privacy*, *Human-AI Configuration*, or *Confabulation*; see [`mappings/NIST-AI-RMF.md`](mappings/NIST-AI-RMF.md)).
4. **Agentic ranking factors.** In addition to the standard TRACE ranking factors, consider: whether the technique is *zero-click* (no user interaction after content placement, as in [AML.CS0059](https://atlas.mitre.org/studies/AML.CS0059)); the *blast radius of the autonomy envelope* (a compromised L3 agent with production credentials is a different threat from a compromised L1 assistant); *retry economics* (an attacker can usually try many injections at negligible cost, so per-attempt success rates understate risk — a point made by [CAISI's agent-hijacking evaluations](https://www.nist.gov/news-events/news/2025/01/technical-blog-strengthening-ai-agent-hijacking-evaluations)); and *transferability* (universal injections that work across models and scenarios were observed in [CAISI's 2026 red-teaming competition](https://www.nist.gov/blogs/caisi-research-blog/insights-ai-agent-security-large-scale-red-teaming-competition)).

*Artifact:* the ranked threat list with ATLAS IDs and GenAI risk tags, plus an ATLAS coverage table (which techniques were considered, applicable, not applicable, and why).
*Gate:* the Phase 3 gate.

### Phase A4 — ATLAS-Chained Attack Trees and Agent-as-Attacker Trees

*Attaches to:* Phase 4. *Trigger:* Q2 (the agent can act).

1. **Tag tree nodes with ATLAS.** Each node of an attack tree on an agentic threat is tagged with the ATLAS tactic it belongs to and, where one exists, the technique. A path from leaf to root then reads as an ATLAS kill chain (for example: *Resource Development* → *Initial Access* via [AML.T0093](https://atlas.mitre.org/techniques/AML.T0093) → *Execution* via [AML.T0051.001](https://atlas.mitre.org/techniques/AML.T0051.001) → *Privilege Escalation* via [AML.T0053](https://atlas.mitre.org/techniques/AML.T0053) → *Exfiltration* via [AML.T0086](https://atlas.mitre.org/techniques/AML.T0086)). This makes trees comparable across assessments, links them to case studies and mitigations, and lets the roadmap in A6 cite ATLAS mitigations per leaf.
2. **Always draw the injection-to-action tree.** For any agent that passes Q2, at least one tree has the root "attacker causes the agent to take action X with the principal's authority" and branches for each ingestion edge. This tree is the agentic equivalent of the signer-compromise tree in Web3 TRACE work.
3. **Draw agent-as-attacker trees where warranted.** For L3–L4 systems, add trees whose root is a *drifting-agent* outcome — "agent exceeds its intended scope and does X" — with branches for objective misgeneralisation, blocker circumvention, confabulated preconditions, and self-expansion of tools or resources ([AML.M0037](https://atlas.mitre.org/mitigations/AML.M0037), [AML.M0038](https://atlas.mitre.org/mitigations/AML.M0038)). These trees have no external attacker and are frequently the ones that surprise stakeholders.
4. **Mark human-approval nodes.** Where a branch passes through a human-approval edge, record what the approver sees and whether the branch can be completed by manipulating that view (an agent-written summary, a truncated diff, an approval-fatigue pattern). Approval nodes are conditions, not terminators, unless the approver's view is independent of the agent.

*Artifact:* attack trees with ATLAS tactic/technique tags; at least one injection-to-action tree per acting agent; agent-as-attacker trees for L3–L4 systems.
*Gate:* the Phase 4 approval of trees before recommendations.

### Phase A5 — Autonomy and Multi-Agent Inspection

*Attaches to:* Phase 5. *Trigger:* Q4, or any L3–L4 system.

Phase 5 inspects collusion and coordination among actor groups. A5 applies the same inspection to agents, which coordinate without incentives, without fatigue, and at machine speed. Inspect:

- **Agent combinations.** For each pair or chain of agents, what can they do together that neither can do alone, and does any of them treat the other's output as instruction ([AML.T0118](https://atlas.mitre.org/techniques/AML.T0118))?
- **Shared artifacts.** Files, queues, repositories, memory stores, or tickets that more than one agent reads and writes are coordination channels — and injection relays ([AML.T0118.000](https://atlas.mitre.org/techniques/AML.T0118.000)).
- **Quorum and independence assumptions.** If the design relies on "a second agent checks the first", are the two agents independent in model, prompt, tools, and inputs, or will a universal injection compromise both? The accountable-Byzantine framing from TRACE Phase 5 applies directly: which agent is accountable for a bad outcome, and can that be established after the fact?
- **Cascading failure.** A compromised or drifting agent's outputs are the next agent's inputs. Trace how far one compromise propagates before it hits a human, a validator, or a segmentation boundary.
- **Self-extension.** Can any agent acquire or build tools ([AML.T0016.004](https://atlas.mitre.org/techniques/AML.T0016.004), [AML.T0017.002](https://atlas.mitre.org/techniques/AML.T0017.002)), create accounts ([AML.T0125](https://atlas.mitre.org/techniques/AML.T0125)), provision infrastructure ([AML.T0128](https://atlas.mitre.org/techniques/AML.T0128)), deploy agents ([AML.T0103](https://atlas.mitre.org/techniques/AML.T0103)), or reconstruct its environment elsewhere ([AML.T0121](https://atlas.mitre.org/techniques/AML.T0121))? Each is a scope-stability violation path.
- **Human–agent coordination.** Approval fatigue, automation bias, and over-reliance are the human half of the coordination surface (NIST AI 600-1 *Human-AI Configuration*). Inspect whether the approval workflow degrades to rubber-stamping under realistic load.

*Artifact:* an agent-coordination matrix and a list of credible cascading or self-extension paths, each linked to an attack tree or a documented reason it was excluded.
*Gate:* the Phase 5 gate — the senior reviewer validates which coordination paths are credible.

### Phase A6 — Control Mapping and AI RMF Alignment

*Attaches to:* Phase 6. *Trigger:* Q5, or whenever the report will be read by AI governance, risk, compliance, or procurement stakeholders.

TRACE Phase 6 produces a roadmap that changes decisions. A6 adds the crosswalks that let the roadmap be consumed by AI governance processes without re-analysis:

1. **ATLAS mitigation mapping.** For each roadmap item on an agentic threat, cite the ATLAS mitigation(s) it implements (for example, "scope tool credentials per call" → [AML.M0028](https://atlas.mitre.org/mitigations/AML.M0028); "require approval for external sends" → [AML.M0029](https://atlas.mitre.org/mitigations/AML.M0029); "validate content before memory write" → [AML.M0031](https://atlas.mitre.org/mitigations/AML.M0031)). Where a roadmap item has no ATLAS mitigation, say so.
2. **AI RMF crosswalk.** Map the assessment's artifacts and recommendations to AI RMF functions and subcategories using [`mappings/NIST-AI-RMF.md`](mappings/NIST-AI-RMF.md). In practice the TRACE model is a MAP artifact, the ranked threat list and trees are MEASURE artifacts, and the roadmap is a MANAGE artifact; the approval gates and traceability rules are GOVERN evidence.
3. **GenAI Profile action references.** Where a recommendation corresponds to a suggested action in NIST AI 600-1, cite its action ID (for example `MS-2.7-xxx` for security and resilience measurement). This is optional and only worth doing when the reader uses the profile.
4. **Human-oversight design statement.** Summarise, in one page, what a human sees, decides, and can override at each human-approval edge, and how the system is disengaged. This satisfies the recurring stakeholder question behind AI RMF MAP 3.5 and MANAGE 2.4, and it is the most-read page of an agentic TRACE report.
5. **Residual-risk statement in agentic terms.** State plainly which ingestion edges remain injectable, which actions remain ungated, and which invariants from §11.4 are *not* enforced, so that the accepting risk owner knows what they are accepting.

*Artifact:* the TRACE report with an ATLAS mitigation column in the roadmap, an AI RMF crosswalk appendix, and a human-oversight design statement.
*Gate:* the final-recommendations approval.

## 13. AI Co-Working When the Target Is an AI Agent

TRACE's AI co-working model applies unchanged, with additional failure modes that arise when the system under review is itself an AI agent and the analysis is AI-assisted:

- **The sources may be hostile.** System prompts, tool descriptions, memory dumps, transcripts, and repositories of an agentic target can contain prompt injections — accidentally, as test fixtures, or deliberately. The analysis AI must process them as data. Practically: run the analysis assistant with no tools that can act on the target, no shared credentials, and no write access to the target's memory or configuration; and treat any instruction-like content in the sources as a finding, not a command.
- **Never let the analysis agent exercise the target.** Drafting an attack tree is analysis; sending an injection to the production agent is testing, which needs its own authorisation, scope, and safety review (and, for L3–L4 targets, an isolated environment — see [AML.M0035 AI Red Team](https://atlas.mitre.org/mitigations/AML.M0035)).
- **Same-model blind spots.** If the analysis assistant is the same model family as the target, it may share the target's assumptions about what counts as an instruction. Have a human, or a different model, review the instruction/data classification from A2.
- **Confabulated technique IDs.** AI assistants confabulate framework identifiers. Every ATLAS, AI RMF, and GenAI Profile reference in a report is checked against the current published source before release; the mapping files in this repository record the versions they were checked against.

The extended co-working table:

| Phase | AI can help with | Human review required |
|---|---|---|
| A0 Applicability | Answer Q1–Q5 from sources, propose autonomy level, list missing agentic sources | Approve the classification and A-phase selection |
| A2 Model extension | Enumerate channels, tools, permissions, memory stores, delegation hops from configuration and code | Classify channels as instruction vs data; confirm delegation chain; state invariants |
| A3 ATLAS enumeration | Walk the per-edge technique lists, propose applicability, draft GenAI tags | Decide applicability, rank, reconcile with STRIDE |
| A4 ATLAS-chained trees | Draft branches and ATLAS tags, propose injection-to-action paths | Validate plausibility, mark approval nodes honestly, decide agent-as-attacker scope |
| A5 Autonomy inspection | Enumerate agent pairs, shared artifacts, self-extension capabilities | Judge independence, cascading credibility, human-factor realism |
| A6 Control mapping | Draft mitigation and RMF crosswalks, oversight statement | Verify every ID, approve residual-risk language |

## 14. Extended Output Quality Criteria

In addition to the TRACE criteria in §7, an agentic TRACE output is acceptable when:

- Phase A0's applicability record exists, even when the conclusion is "plain TRACE suffices".
- Every channel into the model context is classified as instruction or data, and every data channel that an outsider can write to is an ingestion edge with at least one threat.
- Every acting agent has an autonomy envelope, a delegation chain, and an injection-to-action attack tree.
- Every agentic threat carries an ATLAS technique ID or an explicit "no ATLAS technique" note, and a GenAI Profile tag where A3 was run.
- Every human-approval edge records what the approver actually sees.
- For L3–L4 systems, at least one agent-as-attacker tree and an agent-coordination matrix exist.
- Every roadmap item on an agentic threat cites an ATLAS mitigation or notes that none exists.
- The residual-risk statement names the un-enforced invariants from §11.4.
- Every framework identifier has been verified against the published source version named in the report.

## 15. Relationship to MITRE ATLAS, NIST AI RMF, and Other Frameworks

The extension is a **threat-modelling method that consumes** these frameworks; it does not replace or restate them.

- **[MITRE ATLAS](https://atlas.mitre.org/)** is the adversary-technique knowledge base. TRACE uses it in A3 for enumeration, in A4 for tagging tree nodes, and in A6 for mitigations. ATLAS answers "what have adversaries done to AI systems, and what stops it?"; TRACE answers "which of those matter for *this* system, given its assets, invariants, roles, and edges?". Full crosswalk: [`mappings/MITRE-ATLAS.md`](mappings/MITRE-ATLAS.md).
- **[NIST AI RMF 1.0](https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.100-1.pdf)** is the governance frame. Its MAP function asks for exactly the artifact a TRACE model is; its MEASURE function asks for exactly what ranked threats and attack trees provide; its MANAGE function is the roadmap. TRACE's approval gates and traceability rules are GOVERN evidence. The **[Generative AI Profile (NIST AI 600-1)](https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.600-1.pdf)** supplies the twelve risk categories used as tags in A3 and the suggested-action IDs cited in A6. Full crosswalk: [`mappings/NIST-AI-RMF.md`](mappings/NIST-AI-RMF.md).
- **NIST's agent-specific work** — the [AI Agent Standards Initiative](https://www.nist.gov/artificial-intelligence/ai-agent-standards-initiative), the [CAISI RFI on agent security](https://www.federalregister.gov/documents/2026/01/08/2026-00206/request-for-information-regarding-security-considerations-for-artificial-intelligence-agents), the [NCCoE agent identity and authorisation concept paper](https://www.nccoe.nist.gov/projects/software-and-ai-agent-identity-and-authorization), the [COSAiS SP 800-53 overlays](https://csrc.nist.gov/projects/cosais) (which plan single-agent and multi-agent overlays), and the [Cyber AI Profile, NIST IR 8596 draft](https://csrc.nist.gov/pubs/ir/8596/iprd) — is still largely in draft. The A-phases are designed so that when those documents finalise, they slot into A6 as additional crosswalk targets without changing the method.
- **Other framings** that practitioners will meet, and how they relate, are summarised in [`mappings/RELATED-FRAMEWORKS.md`](mappings/RELATED-FRAMEWORKS.md): the OWASP Top 10 for LLM Applications and for Agentic Applications, the OWASP Agentic Security Initiative's threat taxonomy, CSA MAESTRO, and the CISA/Five Eyes guidance on adopting agentic AI services.

---

## Licensing and Attribution

TRACE and the agentic extension were designed by [Dr. Stefan Beyer](https://www.linkedin.com/in/st-beyer/). This specification is an adaptation of the TRACE methodology published by Oak Security and is licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Suggested attribution:

> TRACE for Agentic AI, designed by Dr. Stefan Beyer. Adapted from the TRACE threat modelling methodology by Dr. Stefan Beyer, published by Oak Security (https://github.com/oak-security/TRACE), licensed under CC BY 4.0. Agentic extension published by MHL42 (https://github.com/MHL42/TRACE-Agentic). Changes are described in CHANGES.md.

TRACE and Oak Security names and marks belong to Oak Security. See [`LICENSE.md`](LICENSE.md) and [`NOTICE.md`](NOTICE.md). MITRE ATLAS™ and its content are © The MITRE Corporation; the [ATLAS data](https://github.com/mitre-atlas/atlas-data) is published under the Apache License 2.0, and technique, tactic, and mitigation names and IDs are referenced here, not reproduced. NIST publications are works of the U.S. Government and are not subject to copyright in the United States.
