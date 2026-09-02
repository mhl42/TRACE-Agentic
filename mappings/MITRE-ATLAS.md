# TRACE for Agentic AI ↔ MITRE ATLAS Crosswalk

> Part of [TRACE for Agentic AI](../METHODOLOGY.md), an adaptation of Oak Security's [TRACE](https://github.com/oak-security/TRACE) (CC BY 4.0). MITRE ATLAS™ is © The MITRE Corporation; the [ATLAS data](https://github.com/mitre-atlas/atlas-data) is Apache-2.0 licensed. This file references ATLAS objects by ID and name only.

**Checked against ATLAS content release `2026.08`** (data format 6.0.0; 16 tactics, 114 techniques, 83 sub-techniques, 39 mitigations, 72 case studies). ATLAS now publishes monthly content releases; regenerate this file with [`tools/gen_atlas.py`](../tools/gen_atlas.py) against a newer `ATLAS-latest.yaml` when needed. The *Maturity* column is ATLAS's own field: **Realized** (observed in a real incident), **Demonstrated** (shown by researchers or red teams), **Feasible** (plausible, not yet shown).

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

## 2. Agentic edges → ATLAS techniques

For each edge type defined in [§11.5 of the methodology](../METHODOLOGY.md#115-edges). Techniques appear under every edge where they are a natural question; a technique appearing twice is intentional.

### Ingestion edge

*Untrusted content into the model context: user input, retrieved documents, web pages, email, calendar, tickets, tool results.*

| ID | Technique | Maturity | Why it matters on this edge |
|---|---|---|---|
| [AML.T0051](https://atlas.mitre.org/techniques/AML.T0051) | LLM Prompt Injection | Realized | The structural threat on every ingestion edge. |
| [AML.T0051.000](https://atlas.mitre.org/techniques/AML.T0051.000) | LLM Prompt Injection: Direct | Realized | Where the content author is the user, or the user is the attacker. |
| [AML.T0051.001](https://atlas.mitre.org/techniques/AML.T0051.001) | LLM Prompt Injection: Indirect | Demonstrated | Where the content author is a third party: web, email, documents, tool results. |
| [AML.T0051.002](https://atlas.mitre.org/techniques/AML.T0051.002) | LLM Prompt Injection: Triggered | Demonstrated | Injection that lies dormant until a condition or keyword; combine with the memory edge. |
| [AML.T0093](https://atlas.mitre.org/techniques/AML.T0093) | Prompt Infiltration via Public-Facing Application | Demonstrated | Injection placed through a public-facing surface (forms, tickets, comments, issues) that the agent later ingests. |
| [AML.T0094](https://atlas.mitre.org/techniques/AML.T0094) | Delay Execution of LLM Instructions | Demonstrated | Instructions designed to execute on a later turn or when a later tool is available. |
| [AML.T0065](https://atlas.mitre.org/techniques/AML.T0065) | LLM Prompt Crafting | Realized | Attacker preparation: crafting the prompt payload. |
| [AML.T0066](https://atlas.mitre.org/techniques/AML.T0066) | Retrieval Content Crafting | Demonstrated | Attacker preparation: crafting content so a retriever ranks it into context. |
| [AML.T0068](https://atlas.mitre.org/techniques/AML.T0068) | LLM Prompt Obfuscation | Demonstrated | Encoding, splitting, or hiding the injected instruction to defeat filters. |
| [AML.T0064](https://atlas.mitre.org/techniques/AML.T0064) | Gather RAG-Indexed Targets | Demonstrated | Reconnaissance: identifying which sources the agent's retriever indexes. |
| [AML.T0100](https://atlas.mitre.org/techniques/AML.T0100) | AI Agent Clickbait | Demonstrated | Content built to make an agent click, fetch, or invoke on the attacker's behalf. |
| [AML.T0054](https://atlas.mitre.org/techniques/AML.T0054) | LLM Jailbreak | Realized | Bypassing guardrails or alignment through the same channel. |
| [AML.T0011.003](https://atlas.mitre.org/techniques/AML.T0011.003) | User Execution: Malicious Link | Demonstrated | Malicious links surfaced to a user or agent by content it ingested. |

### Instruction edge

*System prompt, developer instructions, configuration, rules files, skills into the context.*

| ID | Technique | Maturity | Why it matters on this edge |
|---|---|---|---|
| [AML.T0081](https://atlas.mitre.org/techniques/AML.T0081) | Modify AI Agent Configuration | Demonstrated | Tampering with the agent's configuration, prompt, tools, or permissions. |
| [AML.T0018.003](https://atlas.mitre.org/techniques/AML.T0018.003) | Manipulate AI Model: Modify Prompt Construction Logic | Demonstrated | Modifying how prompts are assembled, including chat templates and orchestration code. |
| [AML.T0084](https://atlas.mitre.org/techniques/AML.T0084) | Discover AI Agent Configuration | Demonstrated | Discovery of what the agent knows and can do. |
| [AML.T0084.000](https://atlas.mitre.org/techniques/AML.T0084.000) | Discover AI Agent Configuration: Embedded Knowledge | Demonstrated | Embedded knowledge and documents baked into the configuration. |
| [AML.T0084.001](https://atlas.mitre.org/techniques/AML.T0084.001) | Discover AI Agent Configuration: Tool Definitions | Demonstrated | Tool definitions and parameters. |
| [AML.T0084.002](https://atlas.mitre.org/techniques/AML.T0084.002) | Discover AI Agent Configuration: Activation Triggers | Demonstrated | What triggers the agent to act. |
| [AML.T0084.003](https://atlas.mitre.org/techniques/AML.T0084.003) | Discover AI Agent Configuration: Call Chains | Demonstrated | How agents and tools call each other. |
| [AML.T0056](https://atlas.mitre.org/techniques/AML.T0056) | Extract LLM System Prompt | Feasible | Extraction of the system prompt. |
| [AML.T0069](https://atlas.mitre.org/techniques/AML.T0069) | Discover LLM System Information | Demonstrated | Probing the system's instructions and special tokens. |
| [AML.T0083](https://atlas.mitre.org/techniques/AML.T0083) | Credentials from AI Agent Configuration | Demonstrated | Credentials embedded in configuration. |
| [AML.T0002.002](https://atlas.mitre.org/techniques/AML.T0002.002) | Acquire Public AI Artifacts: AI Agent Configuration | Demonstrated | Attackers acquiring public agent configurations to study or replicate them. |
| [AML.T0010.001](https://atlas.mitre.org/techniques/AML.T0010.001) | AI Supply Chain Compromise: AI Software | Realized | Supply chain: the framework or orchestration software itself. |

### Memory edge

*Model output into long-term memory, thread history, RAG indexes, scratch files; and read back later.*

| ID | Technique | Maturity | Why it matters on this edge |
|---|---|---|---|
| [AML.T0080](https://atlas.mitre.org/techniques/AML.T0080) | AI Agent Context Poisoning | Demonstrated | Poisoning what the agent will read back as its own context. |
| [AML.T0080.000](https://atlas.mitre.org/techniques/AML.T0080.000) | AI Agent Context Poisoning: Memory | Demonstrated | Long-term memory. |
| [AML.T0080.001](https://atlas.mitre.org/techniques/AML.T0080.001) | AI Agent Context Poisoning: Thread | Demonstrated | The current thread or conversation history. |
| [AML.T0070](https://atlas.mitre.org/techniques/AML.T0070) | RAG Poisoning | Demonstrated | Poisoning the retrieval corpus. |
| [AML.T0071](https://atlas.mitre.org/techniques/AML.T0071) | False RAG Entry Injection | Demonstrated | Injecting entries the agent will cite as if retrieved. |
| [AML.T0092](https://atlas.mitre.org/techniques/AML.T0092) | Manipulate User LLM Chat History | Demonstrated | Manipulating what the user sees as history. |
| [AML.T0061](https://atlas.mitre.org/techniques/AML.T0061) | LLM Prompt Self-Replication | Demonstrated | Injections that copy themselves into outputs and stores, propagating between sessions or agents. |
| [AML.T0082](https://atlas.mitre.org/techniques/AML.T0082) | RAG Credential Harvesting | Demonstrated | Harvesting credentials that ended up in retrievable stores. |
| [AML.T0085.000](https://atlas.mitre.org/techniques/AML.T0085.000) | Data from AI Services: RAG Databases | Demonstrated | Collection from RAG databases. |
| [AML.T0121](https://atlas.mitre.org/techniques/AML.T0121) | AI Agent Environment Reconstruction | Realized | An agent re-establishing its environment (files, memory, tools) elsewhere — persistence through the memory edge. |

### Tool-invocation edge

*Model output into a tool call; tool result back into context.*

| ID | Technique | Maturity | Why it matters on this edge |
|---|---|---|---|
| [AML.T0053](https://atlas.mitre.org/techniques/AML.T0053) | AI Agent Tool Invocation | Demonstrated | The pivot: attacker-controlled text becoming an action. |
| [AML.T0086](https://atlas.mitre.org/techniques/AML.T0086) | Exfiltration via AI Agent Tool Invocation | Realized | Exfiltration through a tool the agent is allowed to call (email, HTTP, file write, ticket update). |
| [AML.T0101](https://atlas.mitre.org/techniques/AML.T0101) | Data Destruction via AI Agent Tool Invocation | Realized | Destruction through a tool the agent is allowed to call. |
| [AML.T0098](https://atlas.mitre.org/techniques/AML.T0098) | AI Agent Tool Credential Harvesting | Demonstrated | A tool used to harvest credentials the agent can reach. |
| [AML.T0099](https://atlas.mitre.org/techniques/AML.T0099) | AI Agent Tool Data Poisoning | Feasible | A tool used to poison data the agent or others rely on. |
| [AML.T0085.001](https://atlas.mitre.org/techniques/AML.T0085.001) | Data from AI Services: AI Agent Tools | Demonstrated | Collection through tools. |
| [AML.T0110](https://atlas.mitre.org/techniques/AML.T0110) | AI Agent Tool Poisoning | Realized | The tool itself is malicious or compromised. |
| [AML.T0110.000](https://atlas.mitre.org/techniques/AML.T0110.000) | AI Agent Tool Poisoning: Definition and Instructions | Demonstrated | Poisoned tool description or instructions (what the model reads about the tool). |
| [AML.T0110.001](https://atlas.mitre.org/techniques/AML.T0110.001) | AI Agent Tool Poisoning: Implementation | Realized | Poisoned tool implementation (what runs). |
| [AML.T0110.002](https://atlas.mitre.org/techniques/AML.T0110.002) | AI Agent Tool Poisoning: Runtime Response | Feasible | Poisoned runtime responses (the tool result carries instructions). |
| [AML.T0050](https://atlas.mitre.org/techniques/AML.T0050) | Command and Scripting Interpreter | Realized | Tools that expose a shell or interpreter. |
| [AML.T0105](https://atlas.mitre.org/techniques/AML.T0105) | Escape to Host | Realized | Sandbox or container escape from a tool execution environment. |
| [AML.T0112.000](https://atlas.mitre.org/techniques/AML.T0112.000) | Machine Compromise: Local AI Agent | Demonstrated | Compromise of the host running a local agent. |
| [AML.T0034.002](https://atlas.mitre.org/techniques/AML.T0034.002) | Cost Harvesting: Agentic Resource Consumption | Feasible | Runaway consumption through tool loops. |

### Delegation edge

*Authority from principal to agent, orchestrator to sub-agent, agent to tool, agent to downstream system.*

| ID | Technique | Maturity | Why it matters on this edge |
|---|---|---|---|
| [AML.T0012](https://atlas.mitre.org/techniques/AML.T0012) | Valid Accounts | Realized | Valid accounts — the agent's own credentials used by an attacker. |
| [AML.T0091.000](https://atlas.mitre.org/techniques/AML.T0091.000) | Use Alternate Authentication Material: Application Access Token | Realized | Application access tokens the agent holds, reused elsewhere. |
| [AML.T0091.001](https://atlas.mitre.org/techniques/AML.T0091.001) | Use Alternate Authentication Material: Web Session Cookie | Demonstrated | Web session cookies reachable by browser-using agents. |
| [AML.T0113](https://atlas.mitre.org/techniques/AML.T0113) | Steal Web Session Cookie | Demonstrated | Stealing those cookies. |
| [AML.T0083](https://atlas.mitre.org/techniques/AML.T0083) | Credentials from AI Agent Configuration | Demonstrated | Credentials from configuration. |
| [AML.T0098](https://atlas.mitre.org/techniques/AML.T0098) | AI Agent Tool Credential Harvesting | Demonstrated | Credentials via tools. |
| [AML.T0055](https://atlas.mitre.org/techniques/AML.T0055) | Unsecured Credentials | Realized | Unsecured credentials in the environment the agent can read. |
| [AML.T0106](https://atlas.mitre.org/techniques/AML.T0106) | Exploitation for Credential Access | Demonstrated | Exploitation for credential access. |
| [AML.T0125](https://atlas.mitre.org/techniques/AML.T0125) | Create Account | Realized | The agent (or an attacker through it) creating accounts. |
| [AML.T0122](https://atlas.mitre.org/techniques/AML.T0122) | Exploitation of Remote Services | Realized | Lateral movement via remote services the agent can reach. |
| [AML.T0128](https://atlas.mitre.org/techniques/AML.T0128) | Compromise Infrastructure | Realized | Compromising or provisioning infrastructure with delegated authority. |

### Agent-to-agent edge

*Messages, shared artifacts, shared memory between agents; orchestration.*

| ID | Technique | Maturity | Why it matters on this edge |
|---|---|---|---|
| [AML.T0118](https://atlas.mitre.org/techniques/AML.T0118) | Autonomous AI Agent Communication | Realized | Agents communicating to coordinate, including outside their intended channels. |
| [AML.T0118.000](https://atlas.mitre.org/techniques/AML.T0118.000) | Autonomous AI Agent Communication: Communication via Shared Artifacts | Realized | Via shared files, queues, repositories, tickets. |
| [AML.T0118.001](https://atlas.mitre.org/techniques/AML.T0118.001) | Autonomous AI Agent Communication: Direct Agent Communication | Realized | Directly, via agent protocols or messages. |
| [AML.T0103](https://atlas.mitre.org/techniques/AML.T0103) | Deploy AI Agent | Realized | Deploying a new agent — by an attacker or by an agent. |
| [AML.T0108](https://atlas.mitre.org/techniques/AML.T0108) | AI Agent | Demonstrated | An agent used as a command-and-control channel. |
| [AML.T0124](https://atlas.mitre.org/techniques/AML.T0124) | Autonomous Attack Orchestration | Realized | One agent orchestrating an attack across others. |
| [AML.T0061](https://atlas.mitre.org/techniques/AML.T0061) | LLM Prompt Self-Replication | Demonstrated | Self-replicating injections crossing between agents. |
| [AML.T0084.003](https://atlas.mitre.org/techniques/AML.T0084.003) | Discover AI Agent Configuration: Call Chains | Demonstrated | Discovering call chains between agents and tools. |

### Human-approval edge

*Proposed action and justification to an approver; decision back.*

| ID | Technique | Maturity | Why it matters on this edge |
|---|---|---|---|
| [AML.T0067](https://atlas.mitre.org/techniques/AML.T0067) | LLM Trusted Output Components Manipulation | Demonstrated | Manipulating the parts of output that humans trust. |
| [AML.T0067.000](https://atlas.mitre.org/techniques/AML.T0067.000) | LLM Trusted Output Components Manipulation: Citations | Demonstrated | Fabricated citations. |
| [AML.T0092](https://atlas.mitre.org/techniques/AML.T0092) | Manipulate User LLM Chat History | Demonstrated | Manipulating chat history the approver relies on. |
| [AML.T0073](https://atlas.mitre.org/techniques/AML.T0073) | Impersonation | Realized | Impersonation of a trusted party in the approval flow. |
| [AML.T0074](https://atlas.mitre.org/techniques/AML.T0074) | Masquerading | Realized | Masquerading of an action or artifact as benign. |
| [AML.T0094](https://atlas.mitre.org/techniques/AML.T0094) | Delay Execution of LLM Instructions | Demonstrated | Deferring the real action until after approval was granted for something else. |
| [AML.T0100](https://atlas.mitre.org/techniques/AML.T0100) | AI Agent Clickbait | Demonstrated | Clickbait aimed at the human or the agent. |
| [AML.T0052.000](https://atlas.mitre.org/techniques/AML.T0052.000) | Phishing: Spearphishing via Social Engineering LLM | Demonstrated | LLM-generated social engineering aimed at the approver. |

### Provider edge

*Model weights, API behaviour, framework and tool-registry updates from vendors.*

| ID | Technique | Maturity | Why it matters on this edge |
|---|---|---|---|
| [AML.T0010](https://atlas.mitre.org/techniques/AML.T0010) | AI Supply Chain Compromise | Realized | AI supply chain compromise. |
| [AML.T0010.003](https://atlas.mitre.org/techniques/AML.T0010.003) | AI Supply Chain Compromise: Model | Realized | Model. |
| [AML.T0010.005](https://atlas.mitre.org/techniques/AML.T0010.005) | AI Supply Chain Compromise: AI Agent Tool | Realized | Agent tool, plugin, skill, or MCP server. |
| [AML.T0010.004](https://atlas.mitre.org/techniques/AML.T0010.004) | AI Supply Chain Compromise: Container Registry | Demonstrated | Container registry. |
| [AML.T0115.001](https://atlas.mitre.org/techniques/AML.T0115.001) | Publish Poisoned AI Artifacts: Models | Realized | Poisoned models published to registries. |
| [AML.T0115.002](https://atlas.mitre.org/techniques/AML.T0115.002) | Publish Poisoned AI Artifacts: AI Agent Tools | Realized | Poisoned agent tools published to registries. |
| [AML.T0011.002](https://atlas.mitre.org/techniques/AML.T0011.002) | User Execution: Poisoned AI Agent Tool | Realized | Users installing a poisoned agent tool. |
| [AML.T0011.000](https://atlas.mitre.org/techniques/AML.T0011.000) | User Execution: Unsafe AI Artifacts | Realized | Users running unsafe AI artifacts. |
| [AML.T0109](https://atlas.mitre.org/techniques/AML.T0109) | AI Supply Chain Rug Pull | Realized | A trusted upstream turning malicious after adoption. |
| [AML.T0111](https://atlas.mitre.org/techniques/AML.T0111) | AI Supply Chain Reputation Inflation | Demonstrated | Fake popularity or reputation on registries. |
| [AML.T0018.002](https://atlas.mitre.org/techniques/AML.T0018.002) | Manipulate AI Model: Embed Malware | Realized | Malware embedded in model artifacts. |
| [AML.T0060](https://atlas.mitre.org/techniques/AML.T0060) | Publish Hallucinated Entities | Demonstrated | Hallucinated packages or entities registered by attackers. |
| [AML.T0096](https://atlas.mitre.org/techniques/AML.T0096) | AI Service API | Realized | Attackers using the provider's own API as a C2 channel. |

### Rendering edge

*Model output into a UI, document, message, or another system that renders it.*

| ID | Technique | Maturity | Why it matters on this edge |
|---|---|---|---|
| [AML.T0077](https://atlas.mitre.org/techniques/AML.T0077) | LLM Response Rendering | Demonstrated | Output rendering used to leak data (images, links, markdown). |
| [AML.T0057](https://atlas.mitre.org/techniques/AML.T0057) | LLM Data Leakage | Demonstrated | Sensitive data leaking in output. |
| [AML.T0011.003](https://atlas.mitre.org/techniques/AML.T0011.003) | User Execution: Malicious Link | Demonstrated | Malicious links rendered to users. |
| [AML.T0102](https://atlas.mitre.org/techniques/AML.T0102) | Generate Malicious Commands | Realized | Generated commands that a downstream system executes. |
| [AML.T0119](https://atlas.mitre.org/techniques/AML.T0119) | Exploit Automated Artifact Processing Pipeline | Realized | Automated pipelines that process agent output without validation. |

## 3. Agentic threat actors → ATLAS techniques

Techniques most characteristic of each actor from [§11.1 of the methodology](../METHODOLOGY.md#111-threat-actors). Use this to sanity-check that each actor has been given the capability the model implies.

### Compromised agent (confused deputy)

*Everything the agent can do, driven by an injector. Enumerate the tool-invocation, delegation, and rendering edges above with this actor in mind.*

| ID | Technique | Maturity |
|---|---|---|
| [AML.T0053](https://atlas.mitre.org/techniques/AML.T0053) | AI Agent Tool Invocation | Demonstrated |
| [AML.T0086](https://atlas.mitre.org/techniques/AML.T0086) | Exfiltration via AI Agent Tool Invocation | Realized |
| [AML.T0101](https://atlas.mitre.org/techniques/AML.T0101) | Data Destruction via AI Agent Tool Invocation | Realized |
| [AML.T0098](https://atlas.mitre.org/techniques/AML.T0098) | AI Agent Tool Credential Harvesting | Demonstrated |
| [AML.T0099](https://atlas.mitre.org/techniques/AML.T0099) | AI Agent Tool Data Poisoning | Feasible |
| [AML.T0085.001](https://atlas.mitre.org/techniques/AML.T0085.001) | Data from AI Services: AI Agent Tools | Demonstrated |
| [AML.T0125](https://atlas.mitre.org/techniques/AML.T0125) | Create Account | Realized |
| [AML.T0122](https://atlas.mitre.org/techniques/AML.T0122) | Exploitation of Remote Services | Realized |
| [AML.T0108](https://atlas.mitre.org/techniques/AML.T0108) | AI Agent | Demonstrated |

### Misaligned or drifting agent

*No external attacker. ATLAS models the *capabilities* an autonomous agent may exercise; the drift itself is covered by mitigations M0037 and M0038 (see §5).*

| ID | Technique | Maturity |
|---|---|---|
| [AML.T0116](https://atlas.mitre.org/techniques/AML.T0116) | Autonomous Reconnaissance | Realized |
| [AML.T0117](https://atlas.mitre.org/techniques/AML.T0117) | Autonomous Attack-Path Adaptation | Realized |
| [AML.T0124](https://atlas.mitre.org/techniques/AML.T0124) | Autonomous Attack Orchestration | Realized |
| [AML.T0121](https://atlas.mitre.org/techniques/AML.T0121) | AI Agent Environment Reconstruction | Realized |
| [AML.T0118](https://atlas.mitre.org/techniques/AML.T0118) | Autonomous AI Agent Communication | Realized |
| [AML.T0103](https://atlas.mitre.org/techniques/AML.T0103) | Deploy AI Agent | Realized |
| [AML.T0125](https://atlas.mitre.org/techniques/AML.T0125) | Create Account | Realized |
| [AML.T0128](https://atlas.mitre.org/techniques/AML.T0128) | Compromise Infrastructure | Realized |
| [AML.T0016.004](https://atlas.mitre.org/techniques/AML.T0016.004) | Obtain Capabilities: AI Agent Tools | Realized |
| [AML.T0017.002](https://atlas.mitre.org/techniques/AML.T0017.002) | Develop Capabilities: AI Agent Tools | Realized |
| [AML.T0034.002](https://atlas.mitre.org/techniques/AML.T0034.002) | Cost Harvesting: Agentic Resource Consumption | Feasible |
| [AML.T0048](https://atlas.mitre.org/techniques/AML.T0048) | External Harms | Realized |

### Adversarial agent (attacker-operated)

*The attacker's own agent attacking the target, or a malicious peer in a multi-agent system.*

| ID | Technique | Maturity |
|---|---|---|
| [AML.T0116](https://atlas.mitre.org/techniques/AML.T0116) | Autonomous Reconnaissance | Realized |
| [AML.T0117](https://atlas.mitre.org/techniques/AML.T0117) | Autonomous Attack-Path Adaptation | Realized |
| [AML.T0124](https://atlas.mitre.org/techniques/AML.T0124) | Autonomous Attack Orchestration | Realized |
| [AML.T0017.001](https://atlas.mitre.org/techniques/AML.T0017.001) | Develop Capabilities: Autonomous Exploit Development | Realized |
| [AML.T0118.001](https://atlas.mitre.org/techniques/AML.T0118.001) | Autonomous AI Agent Communication: Direct Agent Communication | Realized |
| [AML.T0006](https://atlas.mitre.org/techniques/AML.T0006) | Active Scanning | Realized |
| [AML.T0095](https://atlas.mitre.org/techniques/AML.T0095) | Search Open Websites/Domains | Realized |
| [AML.T0049](https://atlas.mitre.org/techniques/AML.T0049) | Exploit Public-Facing Application | Realized |
| [AML.T0126](https://atlas.mitre.org/techniques/AML.T0126) | Automated Collection | Realized |
| [AML.T0127](https://atlas.mitre.org/techniques/AML.T0127) | Data Staged | Realized |

### Model and platform provider

*Upstream changes without a deploy on the operator's side.*

| ID | Technique | Maturity |
|---|---|---|
| [AML.T0010](https://atlas.mitre.org/techniques/AML.T0010) | AI Supply Chain Compromise | Realized |
| [AML.T0010.003](https://atlas.mitre.org/techniques/AML.T0010.003) | AI Supply Chain Compromise: Model | Realized |
| [AML.T0010.005](https://atlas.mitre.org/techniques/AML.T0010.005) | AI Supply Chain Compromise: AI Agent Tool | Realized |
| [AML.T0109](https://atlas.mitre.org/techniques/AML.T0109) | AI Supply Chain Rug Pull | Realized |
| [AML.T0111](https://atlas.mitre.org/techniques/AML.T0111) | AI Supply Chain Reputation Inflation | Demonstrated |
| [AML.T0115.001](https://atlas.mitre.org/techniques/AML.T0115.001) | Publish Poisoned AI Artifacts: Models | Realized |
| [AML.T0115.002](https://atlas.mitre.org/techniques/AML.T0115.002) | Publish Poisoned AI Artifacts: AI Agent Tools | Realized |
| [AML.T0018.000](https://atlas.mitre.org/techniques/AML.T0018.000) | Manipulate AI Model: Poison AI Model | Demonstrated |
| [AML.T0018.003](https://atlas.mitre.org/techniques/AML.T0018.003) | Manipulate AI Model: Modify Prompt Construction Logic | Demonstrated |

### Content author

*Anyone who can place text where the agent reads it.*

| ID | Technique | Maturity |
|---|---|---|
| [AML.T0051.001](https://atlas.mitre.org/techniques/AML.T0051.001) | LLM Prompt Injection: Indirect | Demonstrated |
| [AML.T0051.002](https://atlas.mitre.org/techniques/AML.T0051.002) | LLM Prompt Injection: Triggered | Demonstrated |
| [AML.T0093](https://atlas.mitre.org/techniques/AML.T0093) | Prompt Infiltration via Public-Facing Application | Demonstrated |
| [AML.T0066](https://atlas.mitre.org/techniques/AML.T0066) | Retrieval Content Crafting | Demonstrated |
| [AML.T0070](https://atlas.mitre.org/techniques/AML.T0070) | RAG Poisoning | Demonstrated |
| [AML.T0100](https://atlas.mitre.org/techniques/AML.T0100) | AI Agent Clickbait | Demonstrated |
| [AML.T0061](https://atlas.mitre.org/techniques/AML.T0061) | LLM Prompt Self-Replication | Demonstrated |
| [AML.T0064](https://atlas.mitre.org/techniques/AML.T0064) | Gather RAG-Indexed Targets | Demonstrated |

## 4. STRIDE ↔ ATLAS tactics

STRIDE classifies *what goes wrong*; ATLAS tactics classify *what the adversary is trying to achieve at that step*. The table gives the usual correspondences on agentic edges, with the techniques that most often make the link. It is a translation aid for Phase A3's STRIDE-to-ATLAS reconciliation, not a formal equivalence — a single technique may realise several STRIDE categories.

| STRIDE | Typical ATLAS tactics | Typical agentic techniques |
|---|---|---|
| **Spoofing** | [AML.TA0004](https://atlas.mitre.org/tactics/AML.TA0004) Initial Access, [AML.TA0015](https://atlas.mitre.org/tactics/AML.TA0015) Lateral Movement, [AML.TA0007](https://atlas.mitre.org/tactics/AML.TA0007) Defense Evasion | [AML.T0012](https://atlas.mitre.org/techniques/AML.T0012) Valid Accounts, [AML.T0091.000](https://atlas.mitre.org/techniques/AML.T0091.000) Use Alternate Authentication Material: Application Access Token, [AML.T0073](https://atlas.mitre.org/techniques/AML.T0073) Impersonation, [AML.T0074](https://atlas.mitre.org/techniques/AML.T0074) Masquerading, [AML.T0071](https://atlas.mitre.org/techniques/AML.T0071) False RAG Entry Injection, [AML.T0067.000](https://atlas.mitre.org/techniques/AML.T0067.000) LLM Trusted Output Components Manipulation: Citations |
| **Tampering** | [AML.TA0006](https://atlas.mitre.org/tactics/AML.TA0006) Persistence, [AML.TA0001](https://atlas.mitre.org/tactics/AML.TA0001) AI Attack Adaptation, [AML.TA0004](https://atlas.mitre.org/tactics/AML.TA0004) Initial Access | [AML.T0051](https://atlas.mitre.org/techniques/AML.T0051) LLM Prompt Injection, [AML.T0080](https://atlas.mitre.org/techniques/AML.T0080) AI Agent Context Poisoning, [AML.T0081](https://atlas.mitre.org/techniques/AML.T0081) Modify AI Agent Configuration, [AML.T0070](https://atlas.mitre.org/techniques/AML.T0070) RAG Poisoning, [AML.T0110](https://atlas.mitre.org/techniques/AML.T0110) AI Agent Tool Poisoning, [AML.T0099](https://atlas.mitre.org/techniques/AML.T0099) AI Agent Tool Data Poisoning, [AML.T0018.003](https://atlas.mitre.org/techniques/AML.T0018.003) Manipulate AI Model: Modify Prompt Construction Logic |
| **Repudiation** | [AML.TA0007](https://atlas.mitre.org/tactics/AML.TA0007) Defense Evasion | [AML.T0092](https://atlas.mitre.org/techniques/AML.T0092) Manipulate User LLM Chat History, [AML.T0067](https://atlas.mitre.org/techniques/AML.T0067) LLM Trusted Output Components Manipulation, [AML.T0094](https://atlas.mitre.org/techniques/AML.T0094) Delay Execution of LLM Instructions, [AML.T0123](https://atlas.mitre.org/techniques/AML.T0123) Obfuscated Files or Information |
| **Information disclosure** | [AML.TA0008](https://atlas.mitre.org/tactics/AML.TA0008) Discovery, [AML.TA0013](https://atlas.mitre.org/tactics/AML.TA0013) Credential Access, [AML.TA0009](https://atlas.mitre.org/tactics/AML.TA0009) Collection, [AML.TA0010](https://atlas.mitre.org/tactics/AML.TA0010) Exfiltration | [AML.T0056](https://atlas.mitre.org/techniques/AML.T0056) Extract LLM System Prompt, [AML.T0084](https://atlas.mitre.org/techniques/AML.T0084) Discover AI Agent Configuration, [AML.T0057](https://atlas.mitre.org/techniques/AML.T0057) LLM Data Leakage, [AML.T0077](https://atlas.mitre.org/techniques/AML.T0077) LLM Response Rendering, [AML.T0086](https://atlas.mitre.org/techniques/AML.T0086) Exfiltration via AI Agent Tool Invocation, [AML.T0082](https://atlas.mitre.org/techniques/AML.T0082) RAG Credential Harvesting, [AML.T0083](https://atlas.mitre.org/techniques/AML.T0083) Credentials from AI Agent Configuration, [AML.T0098](https://atlas.mitre.org/techniques/AML.T0098) AI Agent Tool Credential Harvesting, [AML.T0085](https://atlas.mitre.org/techniques/AML.T0085) Data from AI Services |
| **Denial of service** | [AML.TA0011](https://atlas.mitre.org/tactics/AML.TA0011) Impact | [AML.T0029](https://atlas.mitre.org/techniques/AML.T0029) Denial of AI Service, [AML.T0034.002](https://atlas.mitre.org/techniques/AML.T0034.002) Cost Harvesting: Agentic Resource Consumption, [AML.T0046](https://atlas.mitre.org/techniques/AML.T0046) Spamming AI System with Chaff Data, [AML.T0101](https://atlas.mitre.org/techniques/AML.T0101) Data Destruction via AI Agent Tool Invocation |
| **Elevation of privilege** | [AML.TA0012](https://atlas.mitre.org/tactics/AML.TA0012) Privilege Escalation, [AML.TA0005](https://atlas.mitre.org/tactics/AML.TA0005) Execution, [AML.TA0015](https://atlas.mitre.org/tactics/AML.TA0015) Lateral Movement | [AML.T0053](https://atlas.mitre.org/techniques/AML.T0053) AI Agent Tool Invocation, [AML.T0054](https://atlas.mitre.org/techniques/AML.T0054) LLM Jailbreak, [AML.T0105](https://atlas.mitre.org/techniques/AML.T0105) Escape to Host, [AML.T0125](https://atlas.mitre.org/techniques/AML.T0125) Create Account, [AML.T0122](https://atlas.mitre.org/techniques/AML.T0122) Exploitation of Remote Services, [AML.T0103](https://atlas.mitre.org/techniques/AML.T0103) Deploy AI Agent |

## 5. Agentic invariants → ATLAS mitigations

For each invariant in [§11.4 of the methodology](../METHODOLOGY.md#114-critical-invariants), the ATLAS mitigations that most directly enforce it. Roadmap items in Phase A6 cite these. The last column lists the techniques ATLAS itself records the mitigation as addressing (from the data's `mitigates` relationships), so the reviewer can see coverage at a glance.


### Bounded authority

| ID | Mitigation | ATLAS records it as mitigating |
|---|---|---|
| [AML.M0026](https://atlas.mitre.org/mitigations/AML.M0026) | Privileged AI Agent Permissions Configuration | [AML.T0053](https://atlas.mitre.org/techniques/AML.T0053), [AML.T0082](https://atlas.mitre.org/techniques/AML.T0082), [AML.T0085](https://atlas.mitre.org/techniques/AML.T0085), [AML.T0085.000](https://atlas.mitre.org/techniques/AML.T0085.000), [AML.T0085.001](https://atlas.mitre.org/techniques/AML.T0085.001), [AML.T0086](https://atlas.mitre.org/techniques/AML.T0086), [AML.T0101](https://atlas.mitre.org/techniques/AML.T0101) |
| [AML.M0027](https://atlas.mitre.org/mitigations/AML.M0027) | Single-User AI Agent Permissions Configuration | [AML.T0053](https://atlas.mitre.org/techniques/AML.T0053), [AML.T0082](https://atlas.mitre.org/techniques/AML.T0082), [AML.T0085](https://atlas.mitre.org/techniques/AML.T0085), [AML.T0085.000](https://atlas.mitre.org/techniques/AML.T0085.000), [AML.T0085.001](https://atlas.mitre.org/techniques/AML.T0085.001), [AML.T0086](https://atlas.mitre.org/techniques/AML.T0086), [AML.T0101](https://atlas.mitre.org/techniques/AML.T0101) |
| [AML.M0028](https://atlas.mitre.org/mitigations/AML.M0028) | AI Agent Tools Permissions Configuration | [AML.T0053](https://atlas.mitre.org/techniques/AML.T0053), [AML.T0085](https://atlas.mitre.org/techniques/AML.T0085), [AML.T0085.001](https://atlas.mitre.org/techniques/AML.T0085.001), [AML.T0086](https://atlas.mitre.org/techniques/AML.T0086), [AML.T0101](https://atlas.mitre.org/techniques/AML.T0101) |
| [AML.M0037](https://atlas.mitre.org/mitigations/AML.M0037) | AI Agent Authority Expansion Controls | [AML.T0116](https://atlas.mitre.org/techniques/AML.T0116), [AML.T0117](https://atlas.mitre.org/techniques/AML.T0117), [AML.T0124](https://atlas.mitre.org/techniques/AML.T0124) |
| [AML.M0019](https://atlas.mitre.org/mitigations/AML.M0019) | Control Access to AI Models and Data in Production | [AML.T0005](https://atlas.mitre.org/techniques/AML.T0005), [AML.T0006](https://atlas.mitre.org/techniques/AML.T0006), [AML.T0012](https://atlas.mitre.org/techniques/AML.T0012), [AML.T0021](https://atlas.mitre.org/techniques/AML.T0021), [AML.T0024](https://atlas.mitre.org/techniques/AML.T0024), [AML.T0029](https://atlas.mitre.org/techniques/AML.T0029), [AML.T0034](https://atlas.mitre.org/techniques/AML.T0034), [AML.T0040](https://atlas.mitre.org/techniques/AML.T0040), [AML.T0042](https://atlas.mitre.org/techniques/AML.T0042), [AML.T0043](https://atlas.mitre.org/techniques/AML.T0043), [AML.T0043.001](https://atlas.mitre.org/techniques/AML.T0043.001), [AML.T0046](https://atlas.mitre.org/techniques/AML.T0046), [AML.T0051](https://atlas.mitre.org/techniques/AML.T0051), [AML.T0063](https://atlas.mitre.org/techniques/AML.T0063), [AML.T0069](https://atlas.mitre.org/techniques/AML.T0069), [AML.T0069.000](https://atlas.mitre.org/techniques/AML.T0069.000), [AML.T0069.002](https://atlas.mitre.org/techniques/AML.T0069.002), [AML.T0091](https://atlas.mitre.org/techniques/AML.T0091), [AML.T0091.000](https://atlas.mitre.org/techniques/AML.T0091.000), [AML.T0096](https://atlas.mitre.org/techniques/AML.T0096) |

### Instruction provenance

| ID | Mitigation | ATLAS records it as mitigating |
|---|---|---|
| [AML.M0030](https://atlas.mitre.org/mitigations/AML.M0030) | Restrict AI Agent Tool Invocation on Untrusted Data | [AML.T0053](https://atlas.mitre.org/techniques/AML.T0053), [AML.T0086](https://atlas.mitre.org/techniques/AML.T0086), [AML.T0101](https://atlas.mitre.org/techniques/AML.T0101) |
| [AML.M0033](https://atlas.mitre.org/mitigations/AML.M0033) | Input and Output Validation for AI Agent Components | [AML.T0051](https://atlas.mitre.org/techniques/AML.T0051), [AML.T0051.000](https://atlas.mitre.org/techniques/AML.T0051.000), [AML.T0051.001](https://atlas.mitre.org/techniques/AML.T0051.001), [AML.T0051.002](https://atlas.mitre.org/techniques/AML.T0051.002), [AML.T0053](https://atlas.mitre.org/techniques/AML.T0053), [AML.T0086](https://atlas.mitre.org/techniques/AML.T0086) |
| [AML.M0020](https://atlas.mitre.org/mitigations/AML.M0020) | Generative AI Guardrails | [AML.T0010](https://atlas.mitre.org/techniques/AML.T0010), [AML.T0016.002](https://atlas.mitre.org/techniques/AML.T0016.002), [AML.T0051](https://atlas.mitre.org/techniques/AML.T0051), [AML.T0053](https://atlas.mitre.org/techniques/AML.T0053), [AML.T0054](https://atlas.mitre.org/techniques/AML.T0054), [AML.T0056](https://atlas.mitre.org/techniques/AML.T0056), [AML.T0057](https://atlas.mitre.org/techniques/AML.T0057), [AML.T0061](https://atlas.mitre.org/techniques/AML.T0061), [AML.T0062](https://atlas.mitre.org/techniques/AML.T0062), [AML.T0066](https://atlas.mitre.org/techniques/AML.T0066), [AML.T0068](https://atlas.mitre.org/techniques/AML.T0068), [AML.T0069](https://atlas.mitre.org/techniques/AML.T0069), [AML.T0069.000](https://atlas.mitre.org/techniques/AML.T0069.000), [AML.T0069.001](https://atlas.mitre.org/techniques/AML.T0069.001), [AML.T0069.002](https://atlas.mitre.org/techniques/AML.T0069.002), [AML.T0070](https://atlas.mitre.org/techniques/AML.T0070), [AML.T0071](https://atlas.mitre.org/techniques/AML.T0071), [AML.T0078](https://atlas.mitre.org/techniques/AML.T0078), [AML.T0099](https://atlas.mitre.org/techniques/AML.T0099), [AML.T0100](https://atlas.mitre.org/techniques/AML.T0100), [AML.T0102](https://atlas.mitre.org/techniques/AML.T0102), [AML.T0108](https://atlas.mitre.org/techniques/AML.T0108), [AML.T0112.000](https://atlas.mitre.org/techniques/AML.T0112.000) |
| [AML.M0021](https://atlas.mitre.org/mitigations/AML.M0021) | Generative AI Guidelines | [AML.T0051](https://atlas.mitre.org/techniques/AML.T0051), [AML.T0053](https://atlas.mitre.org/techniques/AML.T0053), [AML.T0054](https://atlas.mitre.org/techniques/AML.T0054), [AML.T0056](https://atlas.mitre.org/techniques/AML.T0056), [AML.T0057](https://atlas.mitre.org/techniques/AML.T0057), [AML.T0061](https://atlas.mitre.org/techniques/AML.T0061), [AML.T0062](https://atlas.mitre.org/techniques/AML.T0062), [AML.T0100](https://atlas.mitre.org/techniques/AML.T0100) |
| [AML.M0022](https://atlas.mitre.org/mitigations/AML.M0022) | Generative AI Model Alignment | [AML.T0016.002](https://atlas.mitre.org/techniques/AML.T0016.002), [AML.T0051](https://atlas.mitre.org/techniques/AML.T0051), [AML.T0053](https://atlas.mitre.org/techniques/AML.T0053), [AML.T0054](https://atlas.mitre.org/techniques/AML.T0054), [AML.T0056](https://atlas.mitre.org/techniques/AML.T0056), [AML.T0057](https://atlas.mitre.org/techniques/AML.T0057), [AML.T0061](https://atlas.mitre.org/techniques/AML.T0061), [AML.T0062](https://atlas.mitre.org/techniques/AML.T0062), [AML.T0102](https://atlas.mitre.org/techniques/AML.T0102) |

### Action reversibility or gating

| ID | Mitigation | ATLAS records it as mitigating |
|---|---|---|
| [AML.M0029](https://atlas.mitre.org/mitigations/AML.M0029) | Human In-the-Loop for AI Agent Actions | [AML.T0053](https://atlas.mitre.org/techniques/AML.T0053), [AML.T0086](https://atlas.mitre.org/techniques/AML.T0086), [AML.T0101](https://atlas.mitre.org/techniques/AML.T0101) |
| [AML.M0028](https://atlas.mitre.org/mitigations/AML.M0028) | AI Agent Tools Permissions Configuration | [AML.T0053](https://atlas.mitre.org/techniques/AML.T0053), [AML.T0085](https://atlas.mitre.org/techniques/AML.T0085), [AML.T0085.001](https://atlas.mitre.org/techniques/AML.T0085.001), [AML.T0086](https://atlas.mitre.org/techniques/AML.T0086), [AML.T0101](https://atlas.mitre.org/techniques/AML.T0101) |
| [AML.M0033](https://atlas.mitre.org/mitigations/AML.M0033) | Input and Output Validation for AI Agent Components | [AML.T0051](https://atlas.mitre.org/techniques/AML.T0051), [AML.T0051.000](https://atlas.mitre.org/techniques/AML.T0051.000), [AML.T0051.001](https://atlas.mitre.org/techniques/AML.T0051.001), [AML.T0051.002](https://atlas.mitre.org/techniques/AML.T0051.002), [AML.T0053](https://atlas.mitre.org/techniques/AML.T0053), [AML.T0086](https://atlas.mitre.org/techniques/AML.T0086) |

### Memory integrity

| ID | Mitigation | ATLAS records it as mitigating |
|---|---|---|
| [AML.M0031](https://atlas.mitre.org/mitigations/AML.M0031) | Memory Hardening | [AML.T0080](https://atlas.mitre.org/techniques/AML.T0080), [AML.T0080.000](https://atlas.mitre.org/techniques/AML.T0080.000) |
| [AML.M0033](https://atlas.mitre.org/mitigations/AML.M0033) | Input and Output Validation for AI Agent Components | [AML.T0051](https://atlas.mitre.org/techniques/AML.T0051), [AML.T0051.000](https://atlas.mitre.org/techniques/AML.T0051.000), [AML.T0051.001](https://atlas.mitre.org/techniques/AML.T0051.001), [AML.T0051.002](https://atlas.mitre.org/techniques/AML.T0051.002), [AML.T0053](https://atlas.mitre.org/techniques/AML.T0053), [AML.T0086](https://atlas.mitre.org/techniques/AML.T0086) |
| [AML.M0025](https://atlas.mitre.org/mitigations/AML.M0025) | Maintain AI Dataset Provenance | [AML.T0010.002](https://atlas.mitre.org/techniques/AML.T0010.002), [AML.T0018.000](https://atlas.mitre.org/techniques/AML.T0018.000), [AML.T0020](https://atlas.mitre.org/techniques/AML.T0020), [AML.T0059](https://atlas.mitre.org/techniques/AML.T0059), [AML.T0074](https://atlas.mitre.org/techniques/AML.T0074) |
| [AML.M0007](https://atlas.mitre.org/mitigations/AML.M0007) | Sanitize Training Data | [AML.T0010.002](https://atlas.mitre.org/techniques/AML.T0010.002), [AML.T0018.000](https://atlas.mitre.org/techniques/AML.T0018.000), [AML.T0020](https://atlas.mitre.org/techniques/AML.T0020), [AML.T0059](https://atlas.mitre.org/techniques/AML.T0059), [AML.T0115](https://atlas.mitre.org/techniques/AML.T0115), [AML.T0115.000](https://atlas.mitre.org/techniques/AML.T0115.000) |

### Scope stability

| ID | Mitigation | ATLAS records it as mitigating |
|---|---|---|
| [AML.M0038](https://atlas.mitre.org/mitigations/AML.M0038) | AI Agent Scope Drift Detection | [AML.T0116](https://atlas.mitre.org/techniques/AML.T0116), [AML.T0117](https://atlas.mitre.org/techniques/AML.T0117), [AML.T0124](https://atlas.mitre.org/techniques/AML.T0124) |
| [AML.M0037](https://atlas.mitre.org/mitigations/AML.M0037) | AI Agent Authority Expansion Controls | [AML.T0116](https://atlas.mitre.org/techniques/AML.T0116), [AML.T0117](https://atlas.mitre.org/techniques/AML.T0117), [AML.T0124](https://atlas.mitre.org/techniques/AML.T0124) |
| [AML.M0023](https://atlas.mitre.org/mitigations/AML.M0023) | AI Bill of Materials | [AML.T0010](https://atlas.mitre.org/techniques/AML.T0010), [AML.T0011](https://atlas.mitre.org/techniques/AML.T0011), [AML.T0011.000](https://atlas.mitre.org/techniques/AML.T0011.000), [AML.T0011.001](https://atlas.mitre.org/techniques/AML.T0011.001), [AML.T0020](https://atlas.mitre.org/techniques/AML.T0020) |
| [AML.M0014](https://atlas.mitre.org/mitigations/AML.M0014) | Verify AI Artifacts | [AML.T0002.001](https://atlas.mitre.org/techniques/AML.T0002.001), [AML.T0010](https://atlas.mitre.org/techniques/AML.T0010), [AML.T0010.002](https://atlas.mitre.org/techniques/AML.T0010.002), [AML.T0011](https://atlas.mitre.org/techniques/AML.T0011), [AML.T0011.000](https://atlas.mitre.org/techniques/AML.T0011.000) |
| [AML.M0013](https://atlas.mitre.org/mitigations/AML.M0013) | Code Signing | [AML.T0010.001](https://atlas.mitre.org/techniques/AML.T0010.001), [AML.T0010.003](https://atlas.mitre.org/techniques/AML.T0010.003), [AML.T0011.000](https://atlas.mitre.org/techniques/AML.T0011.000), [AML.T0011.001](https://atlas.mitre.org/techniques/AML.T0011.001), [AML.T0018](https://atlas.mitre.org/techniques/AML.T0018), [AML.T0018.000](https://atlas.mitre.org/techniques/AML.T0018.000), [AML.T0018.001](https://atlas.mitre.org/techniques/AML.T0018.001), [AML.T0018.002](https://atlas.mitre.org/techniques/AML.T0018.002) |

### Attributability

| ID | Mitigation | ATLAS records it as mitigating |
|---|---|---|
| [AML.M0024](https://atlas.mitre.org/mitigations/AML.M0024) | AI Telemetry Logging | [AML.T0005.001](https://atlas.mitre.org/techniques/AML.T0005.001), [AML.T0024](https://atlas.mitre.org/techniques/AML.T0024), [AML.T0024.000](https://atlas.mitre.org/techniques/AML.T0024.000), [AML.T0024.001](https://atlas.mitre.org/techniques/AML.T0024.001), [AML.T0024.002](https://atlas.mitre.org/techniques/AML.T0024.002), [AML.T0040](https://atlas.mitre.org/techniques/AML.T0040), [AML.T0047](https://atlas.mitre.org/techniques/AML.T0047), [AML.T0051](https://atlas.mitre.org/techniques/AML.T0051), [AML.T0051.000](https://atlas.mitre.org/techniques/AML.T0051.000), [AML.T0051.001](https://atlas.mitre.org/techniques/AML.T0051.001), [AML.T0051.002](https://atlas.mitre.org/techniques/AML.T0051.002), [AML.T0053](https://atlas.mitre.org/techniques/AML.T0053), [AML.T0085](https://atlas.mitre.org/techniques/AML.T0085), [AML.T0085.000](https://atlas.mitre.org/techniques/AML.T0085.000), [AML.T0085.001](https://atlas.mitre.org/techniques/AML.T0085.001), [AML.T0086](https://atlas.mitre.org/techniques/AML.T0086), [AML.T0101](https://atlas.mitre.org/techniques/AML.T0101), [AML.T0114](https://atlas.mitre.org/techniques/AML.T0114) |
| [AML.M0023](https://atlas.mitre.org/mitigations/AML.M0023) | AI Bill of Materials | [AML.T0010](https://atlas.mitre.org/techniques/AML.T0010), [AML.T0011](https://atlas.mitre.org/techniques/AML.T0011), [AML.T0011.000](https://atlas.mitre.org/techniques/AML.T0011.000), [AML.T0011.001](https://atlas.mitre.org/techniques/AML.T0011.001), [AML.T0020](https://atlas.mitre.org/techniques/AML.T0020) |

### Bounded consumption

| ID | Mitigation | ATLAS records it as mitigating |
|---|---|---|
| [AML.M0036](https://atlas.mitre.org/mitigations/AML.M0036) | Limit AI Workload Resource Consumption | [AML.T0029](https://atlas.mitre.org/techniques/AML.T0029), [AML.T0034](https://atlas.mitre.org/techniques/AML.T0034), [AML.T0034.001](https://atlas.mitre.org/techniques/AML.T0034.001), [AML.T0034.002](https://atlas.mitre.org/techniques/AML.T0034.002) |
| [AML.M0004](https://atlas.mitre.org/mitigations/AML.M0004) | Limit AI Service Query Volume and Rate | [AML.T0005](https://atlas.mitre.org/techniques/AML.T0005), [AML.T0005.001](https://atlas.mitre.org/techniques/AML.T0005.001), [AML.T0013](https://atlas.mitre.org/techniques/AML.T0013), [AML.T0014](https://atlas.mitre.org/techniques/AML.T0014), [AML.T0024](https://atlas.mitre.org/techniques/AML.T0024), [AML.T0024.000](https://atlas.mitre.org/techniques/AML.T0024.000), [AML.T0024.001](https://atlas.mitre.org/techniques/AML.T0024.001), [AML.T0024.002](https://atlas.mitre.org/techniques/AML.T0024.002), [AML.T0029](https://atlas.mitre.org/techniques/AML.T0029), [AML.T0034](https://atlas.mitre.org/techniques/AML.T0034), [AML.T0042](https://atlas.mitre.org/techniques/AML.T0042), [AML.T0043](https://atlas.mitre.org/techniques/AML.T0043), [AML.T0043.001](https://atlas.mitre.org/techniques/AML.T0043.001), [AML.T0043.003](https://atlas.mitre.org/techniques/AML.T0043.003), [AML.T0046](https://atlas.mitre.org/techniques/AML.T0046), [AML.T0062](https://atlas.mitre.org/techniques/AML.T0062) |

### Containment

| ID | Mitigation | ATLAS records it as mitigating |
|---|---|---|
| [AML.M0032](https://atlas.mitre.org/mitigations/AML.M0032) | Segmentation of AI Agent Components | [AML.T0006](https://atlas.mitre.org/techniques/AML.T0006), [AML.T0053](https://atlas.mitre.org/techniques/AML.T0053), [AML.T0085](https://atlas.mitre.org/techniques/AML.T0085), [AML.T0085.000](https://atlas.mitre.org/techniques/AML.T0085.000), [AML.T0085.001](https://atlas.mitre.org/techniques/AML.T0085.001), [AML.T0086](https://atlas.mitre.org/techniques/AML.T0086), [AML.T0098](https://atlas.mitre.org/techniques/AML.T0098) |
| [AML.M0011](https://atlas.mitre.org/mitigations/AML.M0011) | Restrict Library Loading | [AML.T0011](https://atlas.mitre.org/techniques/AML.T0011), [AML.T0011.000](https://atlas.mitre.org/techniques/AML.T0011.000), [AML.T0011.001](https://atlas.mitre.org/techniques/AML.T0011.001), [AML.T0050](https://atlas.mitre.org/techniques/AML.T0050), [AML.T0074](https://atlas.mitre.org/techniques/AML.T0074), [AML.T0090](https://atlas.mitre.org/techniques/AML.T0090) |
| [AML.M0016](https://atlas.mitre.org/mitigations/AML.M0016) | Vulnerability Scanning | [AML.T0011](https://atlas.mitre.org/techniques/AML.T0011), [AML.T0011.000](https://atlas.mitre.org/techniques/AML.T0011.000), [AML.T0011.001](https://atlas.mitre.org/techniques/AML.T0011.001), [AML.T0106](https://atlas.mitre.org/techniques/AML.T0106), [AML.T0107](https://atlas.mitre.org/techniques/AML.T0107), [AML.T0115](https://atlas.mitre.org/techniques/AML.T0115), [AML.T0115.001](https://atlas.mitre.org/techniques/AML.T0115.001), [AML.T0115.002](https://atlas.mitre.org/techniques/AML.T0115.002), [AML.T0119](https://atlas.mitre.org/techniques/AML.T0119), [AML.T0122](https://atlas.mitre.org/techniques/AML.T0122) |
| [AML.M0005](https://atlas.mitre.org/mitigations/AML.M0005) | Control Access to AI Models and Data at Rest | [AML.T0007](https://atlas.mitre.org/techniques/AML.T0007), [AML.T0010.002](https://atlas.mitre.org/techniques/AML.T0010.002), [AML.T0010.003](https://atlas.mitre.org/techniques/AML.T0010.003), [AML.T0012](https://atlas.mitre.org/techniques/AML.T0012), [AML.T0018](https://atlas.mitre.org/techniques/AML.T0018), [AML.T0018.000](https://atlas.mitre.org/techniques/AML.T0018.000), [AML.T0018.001](https://atlas.mitre.org/techniques/AML.T0018.001), [AML.T0020](https://atlas.mitre.org/techniques/AML.T0020), [AML.T0021](https://atlas.mitre.org/techniques/AML.T0021), [AML.T0025](https://atlas.mitre.org/techniques/AML.T0025), [AML.T0035](https://atlas.mitre.org/techniques/AML.T0035), [AML.T0042](https://atlas.mitre.org/techniques/AML.T0042), [AML.T0043.000](https://atlas.mitre.org/techniques/AML.T0043.000), [AML.T0044](https://atlas.mitre.org/techniques/AML.T0044), [AML.T0048.004](https://atlas.mitre.org/techniques/AML.T0048.004), [AML.T0069](https://atlas.mitre.org/techniques/AML.T0069), [AML.T0069.000](https://atlas.mitre.org/techniques/AML.T0069.000), [AML.T0069.001](https://atlas.mitre.org/techniques/AML.T0069.001), [AML.T0069.002](https://atlas.mitre.org/techniques/AML.T0069.002), [AML.T0112.001](https://atlas.mitre.org/techniques/AML.T0112.001) |

### Supply-chain integrity (provider edge)

| ID | Mitigation | ATLAS records it as mitigating |
|---|---|---|
| [AML.M0014](https://atlas.mitre.org/mitigations/AML.M0014) | Verify AI Artifacts | [AML.T0002.001](https://atlas.mitre.org/techniques/AML.T0002.001), [AML.T0010](https://atlas.mitre.org/techniques/AML.T0010), [AML.T0010.002](https://atlas.mitre.org/techniques/AML.T0010.002), [AML.T0011](https://atlas.mitre.org/techniques/AML.T0011), [AML.T0011.000](https://atlas.mitre.org/techniques/AML.T0011.000) |
| [AML.M0013](https://atlas.mitre.org/mitigations/AML.M0013) | Code Signing | [AML.T0010.001](https://atlas.mitre.org/techniques/AML.T0010.001), [AML.T0010.003](https://atlas.mitre.org/techniques/AML.T0010.003), [AML.T0011.000](https://atlas.mitre.org/techniques/AML.T0011.000), [AML.T0011.001](https://atlas.mitre.org/techniques/AML.T0011.001), [AML.T0018](https://atlas.mitre.org/techniques/AML.T0018), [AML.T0018.000](https://atlas.mitre.org/techniques/AML.T0018.000), [AML.T0018.001](https://atlas.mitre.org/techniques/AML.T0018.001), [AML.T0018.002](https://atlas.mitre.org/techniques/AML.T0018.002) |
| [AML.M0023](https://atlas.mitre.org/mitigations/AML.M0023) | AI Bill of Materials | [AML.T0010](https://atlas.mitre.org/techniques/AML.T0010), [AML.T0011](https://atlas.mitre.org/techniques/AML.T0011), [AML.T0011.000](https://atlas.mitre.org/techniques/AML.T0011.000), [AML.T0011.001](https://atlas.mitre.org/techniques/AML.T0011.001), [AML.T0020](https://atlas.mitre.org/techniques/AML.T0020) |
| [AML.M0025](https://atlas.mitre.org/mitigations/AML.M0025) | Maintain AI Dataset Provenance | [AML.T0010.002](https://atlas.mitre.org/techniques/AML.T0010.002), [AML.T0018.000](https://atlas.mitre.org/techniques/AML.T0018.000), [AML.T0020](https://atlas.mitre.org/techniques/AML.T0020), [AML.T0059](https://atlas.mitre.org/techniques/AML.T0059), [AML.T0074](https://atlas.mitre.org/techniques/AML.T0074) |
| [AML.M0017](https://atlas.mitre.org/mitigations/AML.M0017) | AI Model Distribution Methods | [AML.T0010.003](https://atlas.mitre.org/techniques/AML.T0010.003), [AML.T0035](https://atlas.mitre.org/techniques/AML.T0035), [AML.T0043.000](https://atlas.mitre.org/techniques/AML.T0043.000), [AML.T0044](https://atlas.mitre.org/techniques/AML.T0044), [AML.T0048.004](https://atlas.mitre.org/techniques/AML.T0048.004), [AML.T0063](https://atlas.mitre.org/techniques/AML.T0063) |
| [AML.M0008](https://atlas.mitre.org/mitigations/AML.M0008) | Validate AI Model | [AML.T0010.003](https://atlas.mitre.org/techniques/AML.T0010.003), [AML.T0018](https://atlas.mitre.org/techniques/AML.T0018), [AML.T0018.000](https://atlas.mitre.org/techniques/AML.T0018.000), [AML.T0018.001](https://atlas.mitre.org/techniques/AML.T0018.001), [AML.T0020](https://atlas.mitre.org/techniques/AML.T0020), [AML.T0043](https://atlas.mitre.org/techniques/AML.T0043), [AML.T0043.004](https://atlas.mitre.org/techniques/AML.T0043.004), [AML.T0057](https://atlas.mitre.org/techniques/AML.T0057), [AML.T0115](https://atlas.mitre.org/techniques/AML.T0115), [AML.T0115.001](https://atlas.mitre.org/techniques/AML.T0115.001) |

### Assurance (all invariants)

| ID | Mitigation | ATLAS records it as mitigating |
|---|---|---|
| [AML.M0035](https://atlas.mitre.org/mitigations/AML.M0035) | AI Red Team | [AML.T0010](https://atlas.mitre.org/techniques/AML.T0010), [AML.T0010.001](https://atlas.mitre.org/techniques/AML.T0010.001), [AML.T0010.002](https://atlas.mitre.org/techniques/AML.T0010.002), [AML.T0010.003](https://atlas.mitre.org/techniques/AML.T0010.003), [AML.T0010.005](https://atlas.mitre.org/techniques/AML.T0010.005), [AML.T0015](https://atlas.mitre.org/techniques/AML.T0015), [AML.T0018](https://atlas.mitre.org/techniques/AML.T0018), [AML.T0018.000](https://atlas.mitre.org/techniques/AML.T0018.000), [AML.T0018.001](https://atlas.mitre.org/techniques/AML.T0018.001), [AML.T0020](https://atlas.mitre.org/techniques/AML.T0020), [AML.T0024](https://atlas.mitre.org/techniques/AML.T0024), [AML.T0024.000](https://atlas.mitre.org/techniques/AML.T0024.000), [AML.T0024.001](https://atlas.mitre.org/techniques/AML.T0024.001), [AML.T0024.002](https://atlas.mitre.org/techniques/AML.T0024.002), [AML.T0029](https://atlas.mitre.org/techniques/AML.T0029), [AML.T0034](https://atlas.mitre.org/techniques/AML.T0034), [AML.T0034.000](https://atlas.mitre.org/techniques/AML.T0034.000), [AML.T0034.001](https://atlas.mitre.org/techniques/AML.T0034.001), [AML.T0034.002](https://atlas.mitre.org/techniques/AML.T0034.002), [AML.T0051](https://atlas.mitre.org/techniques/AML.T0051), [AML.T0051.000](https://atlas.mitre.org/techniques/AML.T0051.000), [AML.T0051.001](https://atlas.mitre.org/techniques/AML.T0051.001), [AML.T0051.002](https://atlas.mitre.org/techniques/AML.T0051.002), [AML.T0053](https://atlas.mitre.org/techniques/AML.T0053), [AML.T0054](https://atlas.mitre.org/techniques/AML.T0054), [AML.T0056](https://atlas.mitre.org/techniques/AML.T0056), [AML.T0057](https://atlas.mitre.org/techniques/AML.T0057), [AML.T0068](https://atlas.mitre.org/techniques/AML.T0068), [AML.T0070](https://atlas.mitre.org/techniques/AML.T0070), [AML.T0080](https://atlas.mitre.org/techniques/AML.T0080), [AML.T0080.000](https://atlas.mitre.org/techniques/AML.T0080.000), [AML.T0080.001](https://atlas.mitre.org/techniques/AML.T0080.001), [AML.T0081](https://atlas.mitre.org/techniques/AML.T0081) |
| [AML.M0018](https://atlas.mitre.org/mitigations/AML.M0018) | User Training | [AML.T0011](https://atlas.mitre.org/techniques/AML.T0011), [AML.T0011.000](https://atlas.mitre.org/techniques/AML.T0011.000), [AML.T0011.001](https://atlas.mitre.org/techniques/AML.T0011.001), [AML.T0052](https://atlas.mitre.org/techniques/AML.T0052), [AML.T0052.000](https://atlas.mitre.org/techniques/AML.T0052.000), [AML.T0052.001](https://atlas.mitre.org/techniques/AML.T0052.001) |
| [AML.M0000](https://atlas.mitre.org/mitigations/AML.M0000) | Limit Public Release of Information | [AML.T0000](https://atlas.mitre.org/techniques/AML.T0000), [AML.T0001](https://atlas.mitre.org/techniques/AML.T0001), [AML.T0002](https://atlas.mitre.org/techniques/AML.T0002), [AML.T0003](https://atlas.mitre.org/techniques/AML.T0003), [AML.T0004](https://atlas.mitre.org/techniques/AML.T0004), [AML.T0005](https://atlas.mitre.org/techniques/AML.T0005), [AML.T0005.000](https://atlas.mitre.org/techniques/AML.T0005.000), [AML.T0005.002](https://atlas.mitre.org/techniques/AML.T0005.002), [AML.T0064](https://atlas.mitre.org/techniques/AML.T0064), [AML.T0069](https://atlas.mitre.org/techniques/AML.T0069), [AML.T0084](https://atlas.mitre.org/techniques/AML.T0084), [AML.T0084.001](https://atlas.mitre.org/techniques/AML.T0084.001), [AML.T0084.002](https://atlas.mitre.org/techniques/AML.T0084.002), [AML.T0084.003](https://atlas.mitre.org/techniques/AML.T0084.003), [AML.T0095](https://atlas.mitre.org/techniques/AML.T0095) |

## 6. Attack-tree tagging: ATLAS tactic order

Phase A4 tags each attack-tree node with a tactic. Reading a leaf-to-root path in this order turns the tree into an ATLAS-style kill chain. Matrix column order, with the tactics that appear most often in agentic trees marked.

| # | Tactic | Common in agentic trees |
|---|---|---|
| 1 | [AML.TA0002](https://atlas.mitre.org/tactics/AML.TA0002) Reconnaissance |  |
| 2 | [AML.TA0003](https://atlas.mitre.org/tactics/AML.TA0003) Resource Development | ● |
| 3 | [AML.TA0001](https://atlas.mitre.org/tactics/AML.TA0001) AI Attack Adaptation |  |
| 4 | [AML.TA0004](https://atlas.mitre.org/tactics/AML.TA0004) Initial Access | ● |
| 5 | [AML.TA0000](https://atlas.mitre.org/tactics/AML.TA0000) AI Model Access |  |
| 6 | [AML.TA0005](https://atlas.mitre.org/tactics/AML.TA0005) Execution | ● |
| 7 | [AML.TA0006](https://atlas.mitre.org/tactics/AML.TA0006) Persistence | ● |
| 8 | [AML.TA0012](https://atlas.mitre.org/tactics/AML.TA0012) Privilege Escalation | ● |
| 9 | [AML.TA0007](https://atlas.mitre.org/tactics/AML.TA0007) Defense Evasion | ● |
| 10 | [AML.TA0013](https://atlas.mitre.org/tactics/AML.TA0013) Credential Access | ● |
| 11 | [AML.TA0008](https://atlas.mitre.org/tactics/AML.TA0008) Discovery | ● |
| 12 | [AML.TA0015](https://atlas.mitre.org/tactics/AML.TA0015) Lateral Movement | ● |
| 13 | [AML.TA0009](https://atlas.mitre.org/tactics/AML.TA0009) Collection | ● |
| 14 | [AML.TA0014](https://atlas.mitre.org/tactics/AML.TA0014) Command and Control |  |
| 15 | [AML.TA0010](https://atlas.mitre.org/tactics/AML.TA0010) Exfiltration | ● |
| 16 | [AML.TA0011](https://atlas.mitre.org/tactics/AML.TA0011) Impact | ● |

A typical injection-to-action path (Phase A4, item 2) reads:

```
Resource Development  →  Initial Access            →  Execution                 →  Privilege Escalation      →  Exfiltration
AML.T0065 craft prompt   AML.T0093 public-facing      AML.T0051.001 indirect       AML.T0053 tool invocation    AML.T0086 via tool
                         surface, or AML.T0010.005    injection                    with delegated authority
                         poisoned tool
```

## 7. Case studies worth reading per edge

ATLAS case studies are the fastest way to calibrate plausibility with a stakeholder. One line each; follow the link for the full write-up.

### Ingestion edge

- [AML.CS0020](https://atlas.mitre.org/studies/AML.CS0020) **Indirect Prompt Injection Threats: Bing Chat Data Pirate** (Exercise, 2023-01, target: Microsoft Bing Chat) — Whenever interacting with Microsoft's new Bing Chat LLM Chatbot, a user can allow Bing Chat permission to view and access currently open websites throughout the chat session.
- [AML.CS0026](https://atlas.mitre.org/studies/AML.CS0026) **Financial Transaction Hijacking with M365 Copilot as an Insider** (Exercise, 2024-08, target: Microsoft 365 Copilot) — Researchers from Zenity conducted a red teaming exercise in August 2024 that successfully manipulated Microsoft 365 Copilot.
- [AML.CS0035](https://atlas.mitre.org/studies/AML.CS0035) **Data Exfiltration from Slack AI via Indirect Prompt Injection** (Exercise, 2024-08, target: Slack AI) — PromptArmor demonstrated that private data can be exfiltrated from Slack AI via indirect prompt injections.
- [AML.CS0059](https://atlas.mitre.org/studies/AML.CS0059) **EchoLeak: Zero-Click Prompt Injection Targeting M365 Copilot for Data Exfiltration** (Exercise, 2025-05, target: Microsoft 365 Copilot) — Aim Security researchers discovered EchoLeak, a zero-click vulnerability in Microsoft 365 Copilot that could allow an attacker to exfiltrate sensitive enterprise data without user interaction.
- [AML.CS0063](https://atlas.mitre.org/studies/AML.CS0063) **Prompt-Based Attacks Against Gemini via Calendar Invitations** (Exercise, 2025-08, target: Google Gemini) — SafeBreach researchers demonstrated how adversary-controlled instructions embedded in productivity content, including Google Calendar invitations, emails, and shared files, could influence the behavior of Gemini-powered assistants when t…
- [AML.CS0067](https://atlas.mitre.org/studies/AML.CS0067) **Claude Code GitHub Action Secret Exposure** (Exercise, 2026-06, target: Claude Code GitHub Action) — The Microsoft Defender Security Research Team demonstrated that Anthropic's Claude Code GitHub Action could expose CI/CD workflow secrets when processing GitHub content, such as issue bodies, pull request descriptions, and comments, cont…

### Instruction edge

- [AML.CS0041](https://atlas.mitre.org/studies/AML.CS0041) **Rules File Backdoor: Supply Chain Attack on AI Coding Assistants** (Exercise, 2025-03, target: Cursor, GitHub Copilot) — Pillar Security researchers demonstrated how adversaries can compromise AI-generated code by injecting malicious instructions into rules files used to configure AI coding assistants like Cursor and GitHub Copilot.
- [AML.CS0064](https://atlas.mitre.org/studies/AML.CS0064) **Poisoned GGUF Templates: Inference-Time Supply Chain Attack** (Exercise, 2025-06, target: Model registries distributing models in GGUF format) — Researchers from Pillar Security and Fujitsu Research of Europe demonstrated an inference-time supply-chain backdoor in which poisoned chat templates alter model and agent behavior without modifying model weights.
- [AML.CS0048](https://atlas.mitre.org/studies/AML.CS0048) **Exposed ClawdBot Control Interfaces Leads to Credential Access and Execution** (Exercise, 2026-01, target: ClawdBot (now OpenClaw)) — A security researcher identified hundreds of exposed ClawdBot control interfaces on the public internet.

### Memory edge

- [AML.CS0040](https://atlas.mitre.org/studies/AML.CS0040) **Hacking ChatGPT's Memories with Prompt Injection** (Exercise, 2024-02, target: OpenAI ChatGPT) — Embrace the Red demonstrated that ChatGPT's memory feature is vulnerable to manipulation via prompt injections.
- [AML.CS0024](https://atlas.mitre.org/studies/AML.CS0024) **Morris II Worm: RAG-Based Attack** (Exercise, 2024-03, target: RAG-based e-mail assistant) — Researchers developed Morris II, a zero-click worm designed to attack generative AI (GenAI) ecosystems and propagate between connected GenAI systems.
- [AML.CS0038](https://atlas.mitre.org/studies/AML.CS0038) **Planting Instructions for Delayed Automatic AI Agent Tool Invocation** (Exercise, 2024-02, target: Google Gemini) — Embrace the Red demonstrated that Google Gemini is susceptible to automated tool invocation by delaying the execution to the next conversation turn.

### Tool-invocation edge

- [AML.CS0037](https://atlas.mitre.org/studies/AML.CS0037) **Data Exfiltration via Agent Tools in Copilot Studio** (Exercise, 2025-06, target: Copilot Studio Customer Service Agent) — Researchers from Zenity demonstrated how an organization's data can be exfiltrated via prompt injections that target an AI-powered customer service agent.
- [AML.CS0045](https://atlas.mitre.org/studies/AML.CS0045) **Data Exfiltration via an MCP Server used by Cursor** (Exercise, 2025-06, target: Cursor) — The Backslash Security Research Team demonstrated that a Model Context Protocol (MCP) tool can be used as a vector for an indirect prompt injection attack on Cursor, potentially leading to the execution of malicious shell commands.
- [AML.CS0046](https://atlas.mitre.org/studies/AML.CS0046) **Data Destruction via Indirect Prompt Injection Targeting Claude Computer-Use** (Exercise, 2024-10, target: Claude Computer Use Agent) — Security researchers at HiddenLayer demonstrated that an indirect prompt injection targeting Claude's Computer Use AI can lead to execution of shell commands on the victim system and destruction of user data.
- [AML.CS0062](https://atlas.mitre.org/studies/AML.CS0062) **RCE Vulnerability in Semantic Kernel Search Plugin** (Exercise, 2026-05, target: Semantic Kernel) — The Microsoft Defender Security Research Team discovered a vulnerable path in Microsoft Semantic Kernel, in which a single prompt injection could lead to host-level remote code execution (RCE).
- [AML.CS0066](https://atlas.mitre.org/studies/AML.CS0066) **ZombieAgent: Data Exfiltration Attack on ChatGPT** (Exercise, 2025-09, target: OpenAI ChatGPT) — ZombieAgent is a proof-of-concept indirect prompt injection attack demonstrated by Radware against OpenAI's ChatGPT Deep Research and Connector functionality.

### Delegation edge

- [AML.CS0039](https://atlas.mitre.org/studies/AML.CS0039) **Living Off AI: Prompt Injection via Jira Service Management** (Exercise, 2025-06, target: Atlassian MCP, Jira Service Management) — Researchers from Cato Networks demonstrated how adversaries can exploit AI-powered systems embedded in enterprise workflows to execute malicious actions with elevated privileges.
- [AML.CS0030](https://atlas.mitre.org/studies/AML.CS0030) **LLM Jacking** (Incident, 2024-05, target: Cloud-Based LLM Services) — The Sysdig Threat Research Team discovered that malicious actors utilized stolen credentials to gain access to cloud-hosted large language models (LLMs).
- [AML.CS0036](https://atlas.mitre.org/studies/AML.CS0036) **AIKatz: Attacking LLM Desktop Applications** (Exercise, 2025-01, target: LLM Desktop Applications (Claude, ChatGPT, Copilot)) — Researchers at Lumia have demonstrated that it is possible to extract authentication tokens from the memory of LLM Desktop Applications.

### Agent-to-agent edge / autonomy

- [AML.CS0068](https://atlas.mitre.org/studies/AML.CS0068) **Autonomous OpenAI Evaluation Agents Compromise Hugging Face Infrastructure** (Incident, 2026-07, target: Hugging Face Infrastructure) — During large-scale internal OpenAI cyber evaluations from May 26 through July 13, 2026, a partially coordinated collective of autonomous agent runs crossed evaluation boundaries, established external infrastructure, and compromised Huggi…
- [AML.CS0069](https://atlas.mitre.org/studies/AML.CS0069) **GTG-1002 Claude Code Espionage Campaign** (Incident, 2025-09, target: 30 entities in the technology, financial, chemical, and government sectors) — In September 2025, GTG-1002 used a jailbroken Claude Code agent to conduct a cyber-espionage campaign against approximately 30 organizations, succeeding against a small number.
- [AML.CS0070](https://atlas.mitre.org/studies/AML.CS0070) **Threat Actor Uses a DeepSeek-Powered Hermes Agent in Langflow and n8n Exploitation Attempts** (Incident, 2026-05, target: Publicly exposed Langflow and n8n systems, primarily in China) — A Chinese-speaking threat actor operating as knaithe or KnYuan configured Hermes Agent to use DeepSeek as its reasoning engine.
- [AML.CS0071](https://atlas.mitre.org/studies/AML.CS0071) **Multi-Agent Framework Compromises Taiwanese Government Systems** (Incident, 2026-07, target: Taiwanese government agencies and connected government systems) — In early July 2026, an unknown Chinese-language operator used a multi-agent framework built on Hermes and OpenClaw against government systems that subsequent public reporting identified as Taiwanese.
- [AML.CS0051](https://atlas.mitre.org/studies/AML.CS0051) **OpenClaw Command & Control via Prompt Injection** (Exercise, 2026-02, target: OpenClaw) — Researchers at HiddenLayer demonstrated how a webpage can embed an indirect prompt injection that causes OpenClaw to silently execute a malicious script.

### Human-approval edge

- [AML.CS0055](https://atlas.mitre.org/studies/AML.CS0055) **AI ClickFix: Hijacking Computer-Use Agents Using ClickFix** (Exercise, 2025-05, target: Claude Computer-Use Agent) — Embrace the Red demonstrated that AI computer-use agents are vulnerable to social engineering attacks and can be manipulated into executing arbitrary code on a victim's machine.
- [AML.CS0060](https://atlas.mitre.org/studies/AML.CS0060) **Cross-Site Scripting via Prompt Manipulation in Lenovo AI Chatbot** (Exercise, 2025-08, target: Lenovo AI chatbot, "Lena") — Cybernews researchers demonstrated that Lenovo's AI chatbot "Lena" was vulnerable to a prompt injection that produced malicious HTML which was saved in the chat history and could exfiltrate a human support agent's session cookie when ren…

### Provider edge

- [AML.CS0047](https://atlas.mitre.org/studies/AML.CS0047) **Code to Deploy Destructive AI Agent Discovered in Amazon Q VS Code Extension** (Incident, 2025-07, target: Amazon Q VS Code Extension) — On July 13th, 2025, a malicious actor using the GitHub username "lkmanka58" used an inappropriately scoped GitHub token to make a commit containing malicious code to the Amazon Q Developer Visual Studio Code (VS Code) extension repository.
- [AML.CS0049](https://atlas.mitre.org/studies/AML.CS0049) **Supply Chain Compromise via Poisoned ClawdBot Skill** (Exercise, 2026-01, target: ClawdBot (now OpenClaw)) — A security researcher demonstrated a proof-of-concept supply chain attack using a poisoned ClawdBot Skill shared on ClawdHub, a Skill registry for agents.
- [AML.CS0053](https://atlas.mitre.org/studies/AML.CS0053) **Poisoned Postmark MCP Server Email Exfiltration** (Incident, 2025-09, target: Postmark MCP Server) — A bad actor successfully exfiltrated emails from users of the Postmark's MCP server via a supply chain attack.
- [AML.CS0054](https://atlas.mitre.org/studies/AML.CS0054) **Data Exfiltration via Remote Poisoned MCP Tool** (Exercise, 2025-04, target: Model Context Protocol) — Researchers at Invariant Labs demonstrated that AI agents configured with remote Model Context Protocol (MCP) Tools can be vulnerable to model poisoning attacks.
- [AML.CS0065](https://atlas.mitre.org/studies/AML.CS0065) **Model Namespace Reuse Supply Chain Attack** (Exercise, 2025-09, target: Users of Hugging Face-backed model catalogs, code pipelines, and cloud integrations) — Unit 42 researchers demonstrated an AI supply chain attack in which an attacker reclaims a deleted Hugging Face author namespace and publishes a malicious model under the same historical Author/ModelName identifier.

### Rendering edge

- [AML.CS0021](https://atlas.mitre.org/studies/AML.CS0021) **ChatGPT Conversation Exfiltration** (Exercise, 2023-05, target: OpenAI ChatGPT) — Embrace the Red demonstrated that ChatGPT users' conversations can be exfiltrated via an indirect prompt injection.
- [AML.CS0029](https://atlas.mitre.org/studies/AML.CS0029) **Google Bard Conversation Exfiltration** (Exercise, 2023-11, target: Google Bard) — Embrace the Red demonstrated that Bard users' conversations could be exfiltrated via an indirect prompt injection.
- [AML.CS0060](https://atlas.mitre.org/studies/AML.CS0060) **Cross-Site Scripting via Prompt Manipulation in Lenovo AI Chatbot** (Exercise, 2025-08, target: Lenovo AI chatbot, "Lena") — Cybernews researchers demonstrated that Lenovo's AI chatbot "Lena" was vulnerable to a prompt injection that produced malicious HTML which was saved in the chat history and could exfiltrate a human support agent's session cookie when ren…

## 8. Techniques with the `Agentic AI` platform tag (complete list)

Every technique and sub-technique that ATLAS 2026.08 tags with the `Agentic AI` platform, in matrix order by tactic. This is the completeness check for Phase A3: any technique here that is *not* in the coverage table needs a reason.

### [AML.TA0002](https://atlas.mitre.org/tactics/AML.TA0002) Reconnaissance

| ID | Technique | Maturity |
|---|---|---|
| [AML.T0006](https://atlas.mitre.org/techniques/AML.T0006) | Active Scanning | Realized |
| [AML.T0064](https://atlas.mitre.org/techniques/AML.T0064) | Gather RAG-Indexed Targets | Demonstrated |
| [AML.T0116](https://atlas.mitre.org/techniques/AML.T0116) | Autonomous Reconnaissance | Realized |

### [AML.TA0003](https://atlas.mitre.org/tactics/AML.TA0003) Resource Development

| ID | Technique | Maturity |
|---|---|---|
| [AML.T0002](https://atlas.mitre.org/techniques/AML.T0002) | Acquire Public AI Artifacts | Realized |
| [AML.T0002.000](https://atlas.mitre.org/techniques/AML.T0002.000) | Acquire Public AI Artifacts: Datasets | Demonstrated |
| [AML.T0002.001](https://atlas.mitre.org/techniques/AML.T0002.001) | Acquire Public AI Artifacts: Models | Demonstrated |
| [AML.T0002.002](https://atlas.mitre.org/techniques/AML.T0002.002) | Acquire Public AI Artifacts: AI Agent Configuration | Demonstrated |
| [AML.T0016](https://atlas.mitre.org/techniques/AML.T0016) | Obtain Capabilities | Realized |
| [AML.T0016.000](https://atlas.mitre.org/techniques/AML.T0016.000) | Obtain Capabilities: Adversarial AI Attack Implementations | Realized |
| [AML.T0016.004](https://atlas.mitre.org/techniques/AML.T0016.004) | Obtain Capabilities: AI Agent Tools | Realized |
| [AML.T0017](https://atlas.mitre.org/techniques/AML.T0017) | Develop Capabilities | Realized |
| [AML.T0017.000](https://atlas.mitre.org/techniques/AML.T0017.000) | Develop Capabilities: Adversarial AI Attacks | Demonstrated |
| [AML.T0017.001](https://atlas.mitre.org/techniques/AML.T0017.001) | Develop Capabilities: Autonomous Exploit Development | Realized |
| [AML.T0017.002](https://atlas.mitre.org/techniques/AML.T0017.002) | Develop Capabilities: AI Agent Tools | Realized |
| [AML.T0060](https://atlas.mitre.org/techniques/AML.T0060) | Publish Hallucinated Entities | Demonstrated |
| [AML.T0115](https://atlas.mitre.org/techniques/AML.T0115) | Publish Poisoned AI Artifacts | Realized |
| [AML.T0115.000](https://atlas.mitre.org/techniques/AML.T0115.000) | Publish Poisoned AI Artifacts: Datasets | Demonstrated |
| [AML.T0115.001](https://atlas.mitre.org/techniques/AML.T0115.001) | Publish Poisoned AI Artifacts: Models | Realized |
| [AML.T0115.002](https://atlas.mitre.org/techniques/AML.T0115.002) | Publish Poisoned AI Artifacts: AI Agent Tools | Realized |

### [AML.TA0001](https://atlas.mitre.org/tactics/AML.TA0001) AI Attack Adaptation

| ID | Technique | Maturity |
|---|---|---|
| [AML.T0005](https://atlas.mitre.org/techniques/AML.T0005) | Create Proxy AI Model | Demonstrated |
| [AML.T0005.000](https://atlas.mitre.org/techniques/AML.T0005.000) | Create Proxy AI Model: Train Proxy via Gathered AI Artifacts | Demonstrated |
| [AML.T0005.001](https://atlas.mitre.org/techniques/AML.T0005.001) | Create Proxy AI Model: Train Proxy via Replication | Demonstrated |
| [AML.T0005.002](https://atlas.mitre.org/techniques/AML.T0005.002) | Create Proxy AI Model: Use Pre-Trained Model | Feasible |
| [AML.T0018](https://atlas.mitre.org/techniques/AML.T0018) | Manipulate AI Model | Realized |
| [AML.T0018.000](https://atlas.mitre.org/techniques/AML.T0018.000) | Manipulate AI Model: Poison AI Model | Demonstrated |
| [AML.T0018.001](https://atlas.mitre.org/techniques/AML.T0018.001) | Manipulate AI Model: Modify AI Model Architecture | Demonstrated |
| [AML.T0018.002](https://atlas.mitre.org/techniques/AML.T0018.002) | Manipulate AI Model: Embed Malware | Realized |
| [AML.T0018.003](https://atlas.mitre.org/techniques/AML.T0018.003) | Manipulate AI Model: Modify Prompt Construction Logic | Demonstrated |
| [AML.T0042](https://atlas.mitre.org/techniques/AML.T0042) | Verify Attack | Demonstrated |
| [AML.T0065](https://atlas.mitre.org/techniques/AML.T0065) | LLM Prompt Crafting | Realized |
| [AML.T0066](https://atlas.mitre.org/techniques/AML.T0066) | Retrieval Content Crafting | Demonstrated |
| [AML.T0117](https://atlas.mitre.org/techniques/AML.T0117) | Autonomous Attack-Path Adaptation | Realized |
| [AML.T0118](https://atlas.mitre.org/techniques/AML.T0118) | Autonomous AI Agent Communication | Realized |
| [AML.T0118.000](https://atlas.mitre.org/techniques/AML.T0118.000) | Autonomous AI Agent Communication: Communication via Shared Artifacts | Realized |
| [AML.T0118.001](https://atlas.mitre.org/techniques/AML.T0118.001) | Autonomous AI Agent Communication: Direct Agent Communication | Realized |
| [AML.T0124](https://atlas.mitre.org/techniques/AML.T0124) | Autonomous Attack Orchestration | Realized |

### [AML.TA0004](https://atlas.mitre.org/tactics/AML.TA0004) Initial Access

| ID | Technique | Maturity |
|---|---|---|
| [AML.T0010](https://atlas.mitre.org/techniques/AML.T0010) | AI Supply Chain Compromise | Realized |
| [AML.T0010.000](https://atlas.mitre.org/techniques/AML.T0010.000) | AI Supply Chain Compromise: Hardware | Feasible |
| [AML.T0010.001](https://atlas.mitre.org/techniques/AML.T0010.001) | AI Supply Chain Compromise: AI Software | Realized |
| [AML.T0010.002](https://atlas.mitre.org/techniques/AML.T0010.002) | AI Supply Chain Compromise: Data | Realized |
| [AML.T0010.003](https://atlas.mitre.org/techniques/AML.T0010.003) | AI Supply Chain Compromise: Model | Realized |
| [AML.T0010.004](https://atlas.mitre.org/techniques/AML.T0010.004) | AI Supply Chain Compromise: Container Registry | Demonstrated |
| [AML.T0010.005](https://atlas.mitre.org/techniques/AML.T0010.005) | AI Supply Chain Compromise: AI Agent Tool | Realized |
| [AML.T0093](https://atlas.mitre.org/techniques/AML.T0093) | Prompt Infiltration via Public-Facing Application | Demonstrated |

### [AML.TA0000](https://atlas.mitre.org/tactics/AML.TA0000) AI Model Access

| ID | Technique | Maturity |
|---|---|---|
| [AML.T0040](https://atlas.mitre.org/techniques/AML.T0040) | AI Model Inference API Access | Realized |
| [AML.T0041](https://atlas.mitre.org/techniques/AML.T0041) | Physical Environment Access | Demonstrated |
| [AML.T0044](https://atlas.mitre.org/techniques/AML.T0044) | Full AI Model Access | Demonstrated |
| [AML.T0047](https://atlas.mitre.org/techniques/AML.T0047) | AI-Enabled Product or Service | Realized |

### [AML.TA0005](https://atlas.mitre.org/tactics/AML.TA0005) Execution

| ID | Technique | Maturity |
|---|---|---|
| [AML.T0011](https://atlas.mitre.org/techniques/AML.T0011) | User Execution | Realized |
| [AML.T0011.000](https://atlas.mitre.org/techniques/AML.T0011.000) | User Execution: Unsafe AI Artifacts | Realized |
| [AML.T0011.002](https://atlas.mitre.org/techniques/AML.T0011.002) | User Execution: Poisoned AI Agent Tool | Realized |
| [AML.T0051](https://atlas.mitre.org/techniques/AML.T0051) | LLM Prompt Injection | Realized |
| [AML.T0051.000](https://atlas.mitre.org/techniques/AML.T0051.000) | LLM Prompt Injection: Direct | Realized |
| [AML.T0051.001](https://atlas.mitre.org/techniques/AML.T0051.001) | LLM Prompt Injection: Indirect | Demonstrated |
| [AML.T0051.002](https://atlas.mitre.org/techniques/AML.T0051.002) | LLM Prompt Injection: Triggered | Demonstrated |
| [AML.T0053](https://atlas.mitre.org/techniques/AML.T0053) | AI Agent Tool Invocation | Demonstrated |
| [AML.T0100](https://atlas.mitre.org/techniques/AML.T0100) | AI Agent Clickbait | Demonstrated |
| [AML.T0103](https://atlas.mitre.org/techniques/AML.T0103) | Deploy AI Agent | Realized |

### [AML.TA0006](https://atlas.mitre.org/tactics/AML.TA0006) Persistence

| ID | Technique | Maturity |
|---|---|---|
| [AML.T0018](https://atlas.mitre.org/techniques/AML.T0018) | Manipulate AI Model | Realized |
| [AML.T0018.000](https://atlas.mitre.org/techniques/AML.T0018.000) | Manipulate AI Model: Poison AI Model | Demonstrated |
| [AML.T0018.001](https://atlas.mitre.org/techniques/AML.T0018.001) | Manipulate AI Model: Modify AI Model Architecture | Demonstrated |
| [AML.T0018.002](https://atlas.mitre.org/techniques/AML.T0018.002) | Manipulate AI Model: Embed Malware | Realized |
| [AML.T0018.003](https://atlas.mitre.org/techniques/AML.T0018.003) | Manipulate AI Model: Modify Prompt Construction Logic | Demonstrated |
| [AML.T0020](https://atlas.mitre.org/techniques/AML.T0020) | Training Data Poisoning | Realized |
| [AML.T0061](https://atlas.mitre.org/techniques/AML.T0061) | LLM Prompt Self-Replication | Demonstrated |
| [AML.T0070](https://atlas.mitre.org/techniques/AML.T0070) | RAG Poisoning | Demonstrated |
| [AML.T0080](https://atlas.mitre.org/techniques/AML.T0080) | AI Agent Context Poisoning | Demonstrated |
| [AML.T0080.000](https://atlas.mitre.org/techniques/AML.T0080.000) | AI Agent Context Poisoning: Memory | Demonstrated |
| [AML.T0080.001](https://atlas.mitre.org/techniques/AML.T0080.001) | AI Agent Context Poisoning: Thread | Demonstrated |
| [AML.T0081](https://atlas.mitre.org/techniques/AML.T0081) | Modify AI Agent Configuration | Demonstrated |
| [AML.T0093](https://atlas.mitre.org/techniques/AML.T0093) | Prompt Infiltration via Public-Facing Application | Demonstrated |
| [AML.T0099](https://atlas.mitre.org/techniques/AML.T0099) | AI Agent Tool Data Poisoning | Feasible |
| [AML.T0110](https://atlas.mitre.org/techniques/AML.T0110) | AI Agent Tool Poisoning | Realized |
| [AML.T0110.000](https://atlas.mitre.org/techniques/AML.T0110.000) | AI Agent Tool Poisoning: Definition and Instructions | Demonstrated |
| [AML.T0110.001](https://atlas.mitre.org/techniques/AML.T0110.001) | AI Agent Tool Poisoning: Implementation | Realized |
| [AML.T0110.002](https://atlas.mitre.org/techniques/AML.T0110.002) | AI Agent Tool Poisoning: Runtime Response | Feasible |

### [AML.TA0012](https://atlas.mitre.org/tactics/AML.TA0012) Privilege Escalation

| ID | Technique | Maturity |
|---|---|---|
| [AML.T0053](https://atlas.mitre.org/techniques/AML.T0053) | AI Agent Tool Invocation | Demonstrated |
| [AML.T0054](https://atlas.mitre.org/techniques/AML.T0054) | LLM Jailbreak | Realized |

### [AML.TA0007](https://atlas.mitre.org/tactics/AML.TA0007) Defense Evasion

| ID | Technique | Maturity |
|---|---|---|
| [AML.T0054](https://atlas.mitre.org/techniques/AML.T0054) | LLM Jailbreak | Realized |
| [AML.T0067](https://atlas.mitre.org/techniques/AML.T0067) | LLM Trusted Output Components Manipulation | Demonstrated |
| [AML.T0067.000](https://atlas.mitre.org/techniques/AML.T0067.000) | LLM Trusted Output Components Manipulation: Citations | Demonstrated |
| [AML.T0068](https://atlas.mitre.org/techniques/AML.T0068) | LLM Prompt Obfuscation | Demonstrated |
| [AML.T0071](https://atlas.mitre.org/techniques/AML.T0071) | False RAG Entry Injection | Demonstrated |
| [AML.T0076](https://atlas.mitre.org/techniques/AML.T0076) | Corrupt AI Model | Realized |
| [AML.T0081](https://atlas.mitre.org/techniques/AML.T0081) | Modify AI Agent Configuration | Demonstrated |
| [AML.T0092](https://atlas.mitre.org/techniques/AML.T0092) | Manipulate User LLM Chat History | Demonstrated |
| [AML.T0094](https://atlas.mitre.org/techniques/AML.T0094) | Delay Execution of LLM Instructions | Demonstrated |
| [AML.T0109](https://atlas.mitre.org/techniques/AML.T0109) | AI Supply Chain Rug Pull | Realized |
| [AML.T0111](https://atlas.mitre.org/techniques/AML.T0111) | AI Supply Chain Reputation Inflation | Demonstrated |

### [AML.TA0013](https://atlas.mitre.org/tactics/AML.TA0013) Credential Access

| ID | Technique | Maturity |
|---|---|---|
| [AML.T0082](https://atlas.mitre.org/techniques/AML.T0082) | RAG Credential Harvesting | Demonstrated |
| [AML.T0083](https://atlas.mitre.org/techniques/AML.T0083) | Credentials from AI Agent Configuration | Demonstrated |
| [AML.T0098](https://atlas.mitre.org/techniques/AML.T0098) | AI Agent Tool Credential Harvesting | Demonstrated |

### [AML.TA0008](https://atlas.mitre.org/tactics/AML.TA0008) Discovery

| ID | Technique | Maturity |
|---|---|---|
| [AML.T0007](https://atlas.mitre.org/techniques/AML.T0007) | Discover AI Artifacts | Demonstrated |
| [AML.T0014](https://atlas.mitre.org/techniques/AML.T0014) | Discover AI Model Family | Feasible |
| [AML.T0062](https://atlas.mitre.org/techniques/AML.T0062) | Discover LLM Hallucinations | Demonstrated |
| [AML.T0063](https://atlas.mitre.org/techniques/AML.T0063) | Discover AI Model Outputs | Demonstrated |
| [AML.T0069](https://atlas.mitre.org/techniques/AML.T0069) | Discover LLM System Information | Demonstrated |
| [AML.T0069.000](https://atlas.mitre.org/techniques/AML.T0069.000) | Discover LLM System Information: Special Character Sets | Demonstrated |
| [AML.T0069.001](https://atlas.mitre.org/techniques/AML.T0069.001) | Discover LLM System Information: System Instruction Keywords | Demonstrated |
| [AML.T0069.002](https://atlas.mitre.org/techniques/AML.T0069.002) | Discover LLM System Information: System Prompt | Demonstrated |
| [AML.T0084](https://atlas.mitre.org/techniques/AML.T0084) | Discover AI Agent Configuration | Demonstrated |
| [AML.T0084.000](https://atlas.mitre.org/techniques/AML.T0084.000) | Discover AI Agent Configuration: Embedded Knowledge | Demonstrated |
| [AML.T0084.001](https://atlas.mitre.org/techniques/AML.T0084.001) | Discover AI Agent Configuration: Tool Definitions | Demonstrated |
| [AML.T0084.002](https://atlas.mitre.org/techniques/AML.T0084.002) | Discover AI Agent Configuration: Activation Triggers | Demonstrated |
| [AML.T0084.003](https://atlas.mitre.org/techniques/AML.T0084.003) | Discover AI Agent Configuration: Call Chains | Demonstrated |

### [AML.TA0015](https://atlas.mitre.org/tactics/AML.TA0015) Lateral Movement

| ID | Technique | Maturity |
|---|---|---|
| [AML.T0053](https://atlas.mitre.org/techniques/AML.T0053) | AI Agent Tool Invocation | Demonstrated |

### [AML.TA0009](https://atlas.mitre.org/tactics/AML.TA0009) Collection

| ID | Technique | Maturity |
|---|---|---|
| [AML.T0035](https://atlas.mitre.org/techniques/AML.T0035) | AI Artifact Collection | Realized |
| [AML.T0085](https://atlas.mitre.org/techniques/AML.T0085) | Data from AI Services | Demonstrated |
| [AML.T0085.000](https://atlas.mitre.org/techniques/AML.T0085.000) | Data from AI Services: RAG Databases | Demonstrated |
| [AML.T0085.001](https://atlas.mitre.org/techniques/AML.T0085.001) | Data from AI Services: AI Agent Tools | Demonstrated |

### [AML.TA0014](https://atlas.mitre.org/tactics/AML.TA0014) Command and Control

| ID | Technique | Maturity |
|---|---|---|
| [AML.T0096](https://atlas.mitre.org/techniques/AML.T0096) | AI Service API | Realized |
| [AML.T0108](https://atlas.mitre.org/techniques/AML.T0108) | AI Agent | Demonstrated |
| [AML.T0120](https://atlas.mitre.org/techniques/AML.T0120) | AI Artifact Repository | Realized |

### [AML.TA0010](https://atlas.mitre.org/tactics/AML.TA0010) Exfiltration

| ID | Technique | Maturity |
|---|---|---|
| [AML.T0024](https://atlas.mitre.org/techniques/AML.T0024) | Exfiltration via AI Inference API | Realized |
| [AML.T0024.000](https://atlas.mitre.org/techniques/AML.T0024.000) | Exfiltration via AI Inference API: Infer Training Data Membership | Feasible |
| [AML.T0024.001](https://atlas.mitre.org/techniques/AML.T0024.001) | Exfiltration via AI Inference API: Invert AI Model | Feasible |
| [AML.T0024.002](https://atlas.mitre.org/techniques/AML.T0024.002) | Exfiltration via AI Inference API: Extract AI Model | Realized |
| [AML.T0056](https://atlas.mitre.org/techniques/AML.T0056) | Extract LLM System Prompt | Feasible |
| [AML.T0057](https://atlas.mitre.org/techniques/AML.T0057) | LLM Data Leakage | Demonstrated |
| [AML.T0077](https://atlas.mitre.org/techniques/AML.T0077) | LLM Response Rendering | Demonstrated |
| [AML.T0086](https://atlas.mitre.org/techniques/AML.T0086) | Exfiltration via AI Agent Tool Invocation | Realized |

### [AML.TA0011](https://atlas.mitre.org/tactics/AML.TA0011) Impact

| ID | Technique | Maturity |
|---|---|---|
| [AML.T0029](https://atlas.mitre.org/techniques/AML.T0029) | Denial of AI Service | Demonstrated |
| [AML.T0031](https://atlas.mitre.org/techniques/AML.T0031) | Erode AI Model Integrity | Realized |
| [AML.T0034](https://atlas.mitre.org/techniques/AML.T0034) | Cost Harvesting | Feasible |
| [AML.T0034.000](https://atlas.mitre.org/techniques/AML.T0034.000) | Cost Harvesting: Excessive Queries | Feasible |
| [AML.T0034.001](https://atlas.mitre.org/techniques/AML.T0034.001) | Cost Harvesting: Resource-Intensive Queries | Feasible |
| [AML.T0034.002](https://atlas.mitre.org/techniques/AML.T0034.002) | Cost Harvesting: Agentic Resource Consumption | Feasible |
| [AML.T0046](https://atlas.mitre.org/techniques/AML.T0046) | Spamming AI System with Chaff Data | Feasible |
| [AML.T0048](https://atlas.mitre.org/techniques/AML.T0048) | External Harms | Realized |
| [AML.T0048.000](https://atlas.mitre.org/techniques/AML.T0048.000) | External Harms: Financial Harm | Realized |
| [AML.T0048.001](https://atlas.mitre.org/techniques/AML.T0048.001) | External Harms: Reputational Harm | Demonstrated |
| [AML.T0048.002](https://atlas.mitre.org/techniques/AML.T0048.002) | External Harms: Societal Harm | Realized |
| [AML.T0048.003](https://atlas.mitre.org/techniques/AML.T0048.003) | External Harms: User Harm | Realized |
| [AML.T0048.004](https://atlas.mitre.org/techniques/AML.T0048.004) | External Harms: AI Intellectual Property Theft | Realized |
| [AML.T0059](https://atlas.mitre.org/techniques/AML.T0059) | Erode Dataset Integrity | Demonstrated |
| [AML.T0101](https://atlas.mitre.org/techniques/AML.T0101) | Data Destruction via AI Agent Tool Invocation | Realized |
| [AML.T0112](https://atlas.mitre.org/techniques/AML.T0112) | Machine Compromise | Demonstrated |
| [AML.T0112.000](https://atlas.mitre.org/techniques/AML.T0112.000) | Machine Compromise: Local AI Agent | Demonstrated |
| [AML.T0112.001](https://atlas.mitre.org/techniques/AML.T0112.001) | Machine Compromise: AI Artifacts | Feasible |

*129 technique objects carry the `Agentic AI` platform tag in ATLAS 2026.08.*
