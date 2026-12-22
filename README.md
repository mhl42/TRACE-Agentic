<p align="center">
  <img src="assets/trace-agentic-banner.svg" alt="TRACE for Agentic AI · threat modelling methodology · MHL 42" width="100%">
</p>

<p align="center">
  <strong><a href="METHODOLOGY.md">Read the methodology specification</a></strong> ·
  <a href="mappings/MITRE-ATLAS.md">ATLAS crosswalk</a> ·
  <a href="mappings/NIST-AI-RMF.md">NIST AI RMF crosswalk</a> ·
  <a href="CHANGES.md">What changed from TRACE</a>
</p>

# TRACE for Agentic AI

**TRACE for Agentic AI** is an adaptation of [TRACE](https://github.com/oak-security/TRACE), the threat modelling methodology designed by [Dr. Stefan Beyer](https://www.linkedin.com/in/st-beyer/) at Oak Security for organisations with heterogeneous, decentralised, cloud-first and remote-first operating environments. TRACE models **T**hreat actors, **R**oles, **A**ssets, **C**ritical invariants, and **E**dges, then moves through STRIDE threat identification, attack trees, collusion inspection, and a mitigation roadmap, with explicit human approval gates between phases.

This adaptation, also designed by Dr. Stefan Beyer and published by [Mostly Harmless (MHL · 42)](https://mhl42.ai), keeps TRACE intact and adds a set of **optional phases** for systems in which an AI model perceives inputs the operator does not control, decides with some latitude, and acts through tools, code, messages, or other agents. The additions bring in two external reference frameworks:

- **[MITRE ATLAS](https://atlas.mitre.org/)** as the adversary-technique vocabulary — enumeration per agentic edge, attack-tree tagging, and mitigation references — checked against ATLAS content release 2026.08, which includes the full set of agent, tool, memory, and autonomous-offence techniques added during 2025–2026.
- **[NIST AI RMF 1.0](https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.100-1.pdf)** and its **[Generative AI Profile (NIST AI 600-1)](https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.600-1.pdf)** as the governance vocabulary — the twelve GenAI risk categories as threat tags, and a crosswalk from TRACE artifacts to RMF functions, subcategories, and profile action IDs.

The additions are optional by design: a short applicability screen decides which of them apply to a given target, and a system that merely calls a model for classification is modelled with plain TRACE.

## Contributors

TRACE for Agentic AI is built by these people.

<table>
  <tr>
    <td align="center">
      <a href="https://github.com/stbeyer"><img src="https://github.com/stbeyer.png?size=160" width="80" height="80" alt=""><br><b>Stefan Beyer</b></a><br>
      <a href="https://github.com/mhl42/TRACE-Agentic/commits?author=stbeyer">@stbeyer</a>
    </td>
  </tr>
</table>

The [contributors page](https://github.com/mhl42/TRACE-Agentic/graphs/contributors) has every commit.

## Relationship to the original

| | Original TRACE | This repository |
|---|---|---|
| Designed by | [Dr. Stefan Beyer](https://www.linkedin.com/in/st-beyer/), at Oak Security | [Dr. Stefan Beyer](https://www.linkedin.com/in/st-beyer/), at Mostly Harmless (MHL · 42) |
| Published by | Oak Security | MHL42 |
| Canonical source | [github.com/oak-security/TRACE](https://github.com/oak-security/TRACE) | [github.com/MHL42/TRACE-Agentic](https://github.com/MHL42/TRACE-Agentic) |
| Core model, phases, gates, quality criteria | Defined | **Unchanged**, restated in full in [Part I of the specification](METHODOLOGY.md#part-i--the-trace-methodology) so the document stands alone; each section links back to the original |
| Agentic model objects, optional phases A0–A6, crosswalks | — | **Added**, in [Part II](METHODOLOGY.md#part-ii--the-agentic-extension) and [`mappings/`](mappings/) |
| Licence | CC BY 4.0 | CC BY 4.0 (documentation); MIT (`tools/`); MHL · 42 brand assets reserved |
| Status | Working methodology | Working adaptation, v0.1 |

The TRACE name and marks belong to Oak Security; see the original [trademark policy](https://github.com/oak-security/TRACE/blob/main/TRADEMARKS.md) and [`NOTICE.md`](NOTICE.md).

## The extension at a glance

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

| Phase | Attaches to | What it adds | Applies when |
|---|---|---|---|
| **A0** Applicability screen | 0 Scope | Five questions, an autonomy level (L0–L4), and the resulting A-phase selection, recorded as part of the scope | Always, when any AI model is in the target; takes minutes |
| **A2** Agentic model extension | 2 Model | Agent as role *and* as actor (compromised, drifting); instruction/data classification of every channel; delegation chains; memory stores; provider dependencies; eight agentic invariants; nine agentic edge types | Model reads uncontrolled input and can act, persist, or coordinate |
| **A3** ATLAS enumeration and GenAI tagging | 3 STRIDE | A per-edge ATLAS technique pass alongside STRIDE, ATLAS maturity as a feasibility input, GenAI Profile risk tags, agentic ranking factors (zero-click, blast radius of the autonomy envelope, retry economics, transferability) | As A2 |
| **A4** ATLAS-chained trees | 4 Attack trees | Tactic/technique tags on tree nodes; a mandatory injection-to-action tree per acting agent; agent-as-attacker trees with no external adversary; honest treatment of human-approval nodes | The agent can act |
| **A5** Autonomy and multi-agent inspection | 5 Collusion | Agent combinations, shared artifacts, independence of "second-agent checks", cascading failure, self-extension (tools, accounts, infrastructure, deployments), human–agent coordination | Multiple agents, or autonomy level L3+ |
| **A6** Control mapping and RMF alignment | 6 Roadmap | ATLAS mitigation per roadmap item, AI RMF crosswalk appendix, GenAI Profile action references, a one-page human-oversight design statement, residual risk in terms of un-enforced invariants | Governance, risk, compliance, or procurement stakeholders will read the report |

## Repository contents

- [`METHODOLOGY.md`](METHODOLOGY.md) — the full specification: Part I restates TRACE; Part II defines the agentic extension.
- [`mappings/MITRE-ATLAS.md`](mappings/MITRE-ATLAS.md) — agentic edges → ATLAS techniques; actors → techniques; STRIDE ↔ tactics; invariants → mitigations; tactic order for tree tagging; case studies per edge; the complete list of `Agentic AI`-tagged techniques. Generated from the official ATLAS data so that every ID and name is exact.
- [`mappings/NIST-AI-RMF.md`](mappings/NIST-AI-RMF.md) — phases and artifacts → RMF functions and subcategories; invariants → subcategories; GenAI Profile risk categories as a tagging guide; profile action IDs a TRACE assessment evidences; trustworthiness characteristics; NIST agent-specific work to track.
- [`mappings/RELATED-FRAMEWORKS.md`](mappings/RELATED-FRAMEWORKS.md) — how OWASP's LLM and Agentic Top 10 lists, the OWASP Agentic Security Initiative, CSA MAESTRO, the CISA/Five Eyes agentic guidance, and MITRE ATT&CK relate to the method.
- [`CHANGES.md`](CHANGES.md) — the changes made to the original TRACE materials, as CC BY requires.
- [`tools/gen_atlas.py`](tools/gen_atlas.py) — regenerates the ATLAS crosswalk from a newer `ATLAS-latest.yaml`; ATLAS ships monthly content releases. [`tools/make_banner.py`](tools/make_banner.py) rebuilds the README banner from the [MHL · 42 brand kit](https://github.com/mhl42/branding).
- [`assets/`](assets/) — README banner, set in the MHL · 42 brand system.
- [`LICENSE.md`](LICENSE.md), [`NOTICE.md`](NOTICE.md) — licence and attribution.

## Reference versions

| Framework | Version checked | Date |
|---|---|---|
| MITRE ATLAS | content release 2026.08 (data format 6.0.0) | 31 August 2026 |
| NIST AI RMF 1.0 | NIST AI 100-1 | January 2023 (revision announced under the 2025 AI Action Plan; not yet published) |
| NIST GenAI Profile | NIST AI 600-1 | July 2024 |
| Original TRACE | [`oak-security/TRACE`](https://github.com/oak-security/TRACE) at commit `5af68c4` | May 2026 |

## Author

Both the original TRACE methodology and the agentic extension in this repository were designed by [Dr. Stefan Beyer](https://www.linkedin.com/in/st-beyer/). TRACE was developed through his security work at Oak Security, where it is published; the agentic extension was developed at Mostly Harmless (MHL · 42), his AI security practice for agentic systems, and is used in its design and review engagements.

## Contributing

Issues and pull requests are welcome, in particular: corrections to any framework ID or quotation; additional ATLAS techniques that should appear on an edge; worked examples; and templates. Changes to Part I of the specification should be limited to fidelity fixes against the original TRACE text — the intent is to restate, not to fork, the core method.

## License and attribution

Documentation in this repository is licensed under the [Creative Commons Attribution 4.0 International License](https://creativecommons.org/licenses/by/4.0/). The scripts in `tools/` are licensed under the MIT License. The MHL · 42 mark in the banner is reserved.

Suggested attribution:

> TRACE for Agentic AI, designed by Dr. Stefan Beyer. Adapted from the TRACE threat modelling methodology by Dr. Stefan Beyer, published by Oak Security (https://github.com/oak-security/TRACE), licensed under CC BY 4.0. Agentic extension published by MHL42 (https://github.com/MHL42/TRACE-Agentic), licensed under CC BY 4.0.

MITRE ATLAS™ is a trademark of The MITRE Corporation. NIST publications are works of the U.S. Government. See [`NOTICE.md`](NOTICE.md).
