# CogniGate

**Governance runtime enforcement for AI agents.** CogniGate evaluates agent tool-calls
against trust-tier scopes *before* they execute and emits auditable, append-only decision
receipts — the shared enforcement engine behind the Vorion ecosystem and AgentAnchor.

- 🌐 **Product & API:** https://cognigate.dev
- 📐 **BASIS governance standard:** https://basis.vorion.org
- 🧩 **Reference gate (open source):** https://github.com/vorionsys/basis-gate
- 📦 **npm:** [`@vorionsys/cognigate-sdk`](https://www.npmjs.com/package/@vorionsys/cognigate-sdk)

## What it does

CogniGate sits in front of an agent's actions and decides — before execution — whether a
tool-call is permitted, based on the agent's verified trust tier and your policy. Each
decision is written as a tamper-evident, append-only receipt you can audit later.

- Trust-tier–scoped capability gating (BASIS T0–T7)
- Pre-action policy evaluation
- Cryptographic, append-only decision receipts
- Hosted API and interactive playground at [cognigate.dev](https://cognigate.dev)

## Status

CogniGate is developed open-core: the BASIS standard and the reference gate
([`basis-gate`](https://github.com/vorionsys/basis-gate)) are open source under Apache-2.0;
the hosted enforcement API and managed policy packs are available at
[cognigate.dev](https://cognigate.dev). This repository is the public home for the project —
docs, issues, and the open components.

## License

Apache-2.0
