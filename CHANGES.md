# Changes from the Original TRACE Materials

The Creative Commons Attribution 4.0 licence under which Oak Security publishes [TRACE](https://github.com/oak-security/TRACE) asks adaptations to indicate what was changed. Both the original method and this extension were designed by [Dr. Stefan Beyer](https://www.linkedin.com/in/st-beyer/); the record below is about the *materials*, not authorship. This file is that record. The baseline is the original repository at commit `5af68c4` ("Generalize TRACE positioning", May 2026).

## What was kept, and how

- **The methodology.** Every model object, pillar, phase, approval gate, AI co-working rule, quality criterion, and cited method from the original [`METHODOLOGY.md`](https://github.com/oak-security/TRACE/blob/main/METHODOLOGY.md) is present in [Part I of this repository's specification](METHODOLOGY.md#part-i--the-trace-methodology). Part I is a **restatement** in condensed wording, with the original section linked at the head of each subsection so readers can compare. Three of the original diagrams (core model, pillars, workflow) are reproduced as Mermaid because a diagram cannot be paraphrased without becoming a different diagram.
- **Five working principles** from the original article (model before judging; invariants as first-class objects; separate authority from implementation; follow value and control across edges; rank with context) are summarised in Part I §1.

## What was not copied

- The original article (`article/`), deck (`deck/`), logo and header assets (`assets/`), and `TRADEMARKS.md` are not reproduced. They remain at the original repository.
- The original README's repository notes.

## What was added

All additions live in [Part II of the specification](METHODOLOGY.md#part-ii--the-agentic-extension), the [`mappings/`](mappings/) directory, and [`tools/`](tools/).

1. **A definition of "agentic AI system"** for threat-modelling purposes and a statement of the three properties that justify an extension (control channel = data channel; delegated authority; the agent as both target and attacker).
2. **Phase A0, an applicability screen** — five questions and a five-level autonomy classification (L0–L4) that decide which optional phases apply.
3. **Agentic model objects** (Part II §11): five threat-actor refinements (compromised agent, drifting agent, adversarial agent, provider, content author); five role refinements (principal, operator, approver, tool owner, agent-as-role); seven asset refinements; eight agentic critical invariants (bounded authority, instruction provenance, action reversibility or gating, memory integrity, scope stability, attributability, bounded consumption, containment); nine agentic edge types, each with its own zero trust question. These are tagged `agentic:` and filed under the existing five TRACE object types rather than introducing a sixth.
4. **Phases A2–A6**, each attached to a core phase and running before that phase's existing gate so that the number of human decision points does not change.
5. **An ATLAS crosswalk** ([`mappings/MITRE-ATLAS.md`](mappings/MITRE-ATLAS.md)), generated from the official ATLAS data (content release 2026.08).
6. **A NIST AI RMF and GenAI Profile crosswalk** ([`mappings/NIST-AI-RMF.md`](mappings/NIST-AI-RMF.md)), with verbatim subcategory text and verified AI 600-1 action IDs.
7. **A related-frameworks page** ([`mappings/RELATED-FRAMEWORKS.md`](mappings/RELATED-FRAMEWORKS.md)).
8. **Extended AI co-working guidance** for the case where the target is itself an AI agent and the sources may be hostile (Part II §13).
9. **Extended output quality criteria** (Part II §14).
10. **Generator scripts** ([`tools/gen_atlas.py`](tools/gen_atlas.py) for the ATLAS crosswalk, [`tools/make_banner.py`](tools/make_banner.py) for the banner) so both can be regenerated rather than hand-edited.
11. **A new banner** for this adaptation, set in the MHL · 42 brand system (publisher's mark; reserved, see `NOTICE.md`).

## What was changed in meaning

Nothing in Part I is intended to change the meaning of the original. If a reader finds a place where the restatement drifts from the original text, that is a defect; please open an issue.

## Version history

- **0.1 (September 2026)** — initial adaptation.
