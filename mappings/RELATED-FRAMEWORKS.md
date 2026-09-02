# Related Frameworks and How They Relate to TRACE for Agentic AI

> Part of [TRACE for Agentic AI](../METHODOLOGY.md). This page is orientation, not a crosswalk: it says what each resource is for and where it touches the method, so a reviewer meeting it in a client's vocabulary knows where to look. Status as of September 2026.

TRACE for Agentic AI takes its adversary vocabulary from MITRE ATLAS and its governance vocabulary from the NIST AI RMF (see [`MITRE-ATLAS.md`](MITRE-ATLAS.md) and [`NIST-AI-RMF.md`](NIST-AI-RMF.md)). The resources below overlap with one or both; none replaces the modelling step.

## OWASP

**[OWASP Top 10 for LLM Applications](https://genai.owasp.org/llm-top-10/)** (2025 edition; a 2026 edition was released in August 2026). A ranked list of LLM application weaknesses: prompt injection, sensitive information disclosure, supply chain, data and model poisoning, improper output handling, excessive agency, system prompt leakage, vector and embedding weaknesses, misinformation, unbounded consumption. It is a *weakness* list rather than a threat model; each entry corresponds to a cluster of ATLAS techniques and, in TRACE terms, to one or two edges. "Excessive agency" is the *bounded authority* invariant stated as a weakness; "improper output handling" is the rendering edge; "unbounded consumption" is the *bounded consumption* invariant.

**[OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/)** (December 2025). ASI01 Agent Goal Hijack, ASI02 Tool Misuse and Exploitation, ASI03 Identity and Privilege Abuse, ASI04 Agentic Supply Chain Vulnerabilities, ASI05 Unexpected Code Execution, ASI06 Memory and Context Poisoning, ASI07 Insecure Inter-Agent Communication, ASI08 Cascading Failures, ASI09 Human-Agent Trust Exploitation, ASI10 Rogue Agents. This list and the agentic edges in [§11.5 of the methodology](../METHODOLOGY.md#115-edges) were designed against the same incident record and align closely: ASI01 ↔ ingestion edge, ASI02/ASI05 ↔ tool-invocation edge, ASI03 ↔ delegation edge, ASI04 ↔ provider edge, ASI06 ↔ memory edge, ASI07/ASI08 ↔ agent-to-agent edge and Phase A5, ASI09 ↔ human-approval edge, ASI10 ↔ the drifting-agent actor. A client that reports against the OWASP list can have the A3 threat register tagged with ASI IDs at no extra analytical cost.

**[OWASP Agentic Security Initiative](https://genai.owasp.org/initiatives/agentic-security-initiative/)** publishes *Agentic AI – Threats and Mitigations* (a T1–T15 threat taxonomy with reference architectures), the *Securing Agentic Applications Guide*, a practical guide to secure MCP server development, and the *Agent Control Standard*. The threats-and-mitigations taxonomy is a useful second enumeration source in A3 for readers who prefer prose to a matrix; the MCP guide is a good source of roadmap language for provider-edge findings.

## Cloud Security Alliance

**[MAESTRO](https://cloudsecurityalliance.org/blog/2025/02/06/agentic-ai-threat-modeling-framework-maestro)** (Multi-Agent Environment, Security, Threat, Risk, and Outcome; February 2025). A seven-layer reference architecture for agentic systems (foundation models; data operations; agent frameworks; deployment and infrastructure; evaluation and observability; security and compliance; agent ecosystem) with per-layer and cross-layer threats. MAESTRO is layer-oriented where TRACE is object-and-edge oriented. The two are complementary: MAESTRO's layers are a good checklist for the Phase 0/A0 source inventory (does the inventory cover every layer?), and TRACE's invariants and edges give MAESTRO's cross-layer threats concrete attachment points. Teams already using MAESTRO can run TRACE Phases 2–6 on top of a MAESTRO layer diagram without conflict.

## CISA and partners

**[Careful Adoption of Agentic AI Services](https://media.defense.gov/2026/Apr/30/2003922823/-1/-1/0/CAREFUL%20ADOPTION%20OF%20AGENTIC%20AI%20SERVICES_FINAL.PDF)** (CISA, NSA, and Five Eyes partners; April 2026). Adoption guidance organised around five risk categories: privilege escalation, design and configuration failures, behavioural misalignment, structural brittleness, and accountability gaps. Its categories map onto the agentic invariants — privilege escalation ↔ *bounded authority*; behavioural misalignment ↔ the drifting-agent actor; structural brittleness ↔ *containment* and Phase A5 cascading analysis; accountability gaps ↔ *attributability*. Useful when the audience is a public-sector or critical-infrastructure risk owner.

## MITRE beyond ATLAS

ATLAS is MITRE's AI-specific knowledge base and is the one this method uses. Agentic incidents frequently continue into conventional enterprise techniques once the agent has been hijacked; ATLAS's `Enterprise` platform tag and its `attack-reference` links point to the corresponding [MITRE ATT&CK](https://attack.mitre.org/) techniques, and an attack tree in A4 may cross from ATLAS into ATT&CK below the tool-invocation edge. Record the framework prefix on each node when that happens.

## Where the original TRACE references still apply

Everything in [§8 of the methodology](../METHODOLOGY.md#8-relationship-to-existing-methods) — STRIDE, attack trees, PASTA, OWASP threat-modelling guidance, NIST SP 800-207 zero trust, Byzantine and accountable-Byzantine consensus — applies unchanged. The zero trust questions on each edge are, if anything, more useful for agents than for humans, because an agent is a workload asserting an identity on behalf of a principal, which is exactly the situation SP 800-207 was written for.
