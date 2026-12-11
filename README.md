# EP-HARNESS: Evidence-Preserving Agent-Harness Framework for Multi-Agent LLMs in APT Threat Hunting

**EP-HARNESS** is a runtime agent-harness framework designed to enforce evidentiary provenance, deterministic contract verification, and cost-aware recovery across multi-agent Large Language Model (LLM) pipelines for proactive Advanced Persistent Threat (APT) hunting in Security Operations Centers (SOC).

Rather than fine-tuning underlying model weights, EP-HARNESS wraps a role-specialized multi-agent hunting pipeline (`MA-SOC`) within a frozen runtime boundary. It replaces unstructured free-text inter-agent handoffs with schema-governed **Evidence Capsules** anchored to an immutable, append-only **SHA-256 Evidence Ledger**, eliminating silent evidence loss, preventing unwarranted epistemic escalation, and isolating runtime reasoning from ground-truth evaluation artifacts.

---

## 1. Motivation and Problem Statement

In conventional multi-agent SOC architectures, agents exchange findings via free-text Markdown or loosely structured summaries. Under high-volume, noisy host and SIEM telemetry characteristic of multi-stage APT campaigns, free-text handoffs exhibit four structural failure modes:

1. **Derived Lineage Ambiguity:** Downstream summaries lose explicit pointers to raw telemetry (`event_id`) and tool outputs (`artifact_id`), forcing post-hoc audits to rely on heuristic string matching rather than verifiable provenance.
2. **Silent Claim Loss and Epistemic Escalation:** Valid indicators discovered upstream may be omitted without audit records during context compression, while tentative upstream hypotheses are frequently restated downstream as confirmed facts.
3. **Monolithic Whole-Text Verification:** Relying on a single LLM verifier pass over long prose wastes inference calls on mechanical violations (missing mandatory tools, fabricated event IDs, schema errors) while missing subtle semantic fallacies (e.g., conflating temporal co-occurrence with causality).
4. **Coarse-Grained Retry Overhead:** Rejecting an entire hunting task due to a single unsupported claim triggers full task and tool re-execution, inflating token consumption or discarding valid co-occurring findings.

EP-HARNESS resolves these bottlenecks by externalizing memory, verification protocols, and recovery policies into a deterministic four-layer runtime harness.

---

## 2. System Architecture

All components operate around a shared **Append-only Evidence Ledger** (`ech_ledger.jsonl`) inside a **Frozen Runtime Boundary**, strictly separated from the **Post-Seal Evaluation Boundary**.

```mermaid
flowchart TB
    subgraph L1["Layer 1: Trust Boundary & Evidence Ingestion"]
        LG["1A. Runtime Label Guard (XTIDnn / XSIMnn)"]
        EX["1B. Evidence Extractor (SHA-256 Event Hashing)"]
        EC["1C. Task-Scoped View & ID-First Evidence Cards"]
        LG --> EX --> EC
    end

    subgraph L2["Layer 2: Adaptive Orchestration & Domain Context"]
        DAG["2A. CyberTeam DAG Orchestrator (30-Task Catalog)"]
        POL["2B. Adaptive Evidence-Triggered Policy (SIGNAL_TABLE)"]
        DOM["2C. Hunting Tools, Peak-IDF TTP Graph & Dual-Layer IOC Curator"]
    end

    subgraph L3["Layer 3: Specialized Multi-Agent Execution"]
        CO["3A. Coordinator"]
        HU["3B. Hunter"]
        VE["3C. Verifier (Monotonic Judge)"]
        AN["3D. Analyst & Summarizer"]
        RE["3E. Reporter"]
    end

    subgraph L4["Layer 4: Inline Evidence-Centric Handoff (ECH) & Verification"]
        CP["4A. Claim Parser, Harness Assist & Contract Registry"]
        CG["4B. Inline Contract Gate (0-LLM Deterministic: C1-C4, R1-R4)"]
        SV["4C. Semantic Evidence Verifier (4 Formal Relations + Judge)"]
        CP --> CG --> SV
    end

    LEDGER[("Append-only SHA-256 Evidence Ledger (ech_ledger.jsonl)")]
    POST["Post-Seal Evaluation Boundary (Unmasking, RQ1-RQ3 Scoring)"]

    EC --> CO
    CO --> DAG
    DAG --> HU
    DOM <--> HU
    DOM --> AN
    DOM --> RE

    HU -->|"ECH #1: FINDING (PROPOSED)"| CP
    SV -->|"ACCEPTED"| VE
    VE -->|"ECH #2: VERIFIED"| AN
    AN -->|"ECH #3: ANALYSIS (PROPOSED)"| CP
    SV -->|"ACCEPTED"| RE

    CG -->|"Violation Signal"| POL
    SV -->|"Violation Signal"| POL
    POL -->|"Filter / Targeted Revise / Rerun / Review"| HU
    POL -->|"Filter / Targeted Revise"| AN

    EX -.-> LEDGER
    DOM -.-> LEDGER
    CG -.-> LEDGER
    SV -.-> LEDGER
    POL -.-> LEDGER
    RE ==>|"Sealed FINAL_REPORT_SOC.md"| POST
```

### Layer 1: Trust Boundary and Evidence Ingestion
- **Offline Campaign Reconstruction & Two-Phase Sanitization:** Reconstructs isolated multi-stage APT campaigns (`S07`, `S11`, `S16`, `S20`, `S23`) from `102,011` unlabeled Wazuh/OpenSearch and Windows Sysmon records (`377` fields in `Windows-APT 2025`) using exclusive artifact anchoring, `ProcessGuid` BFS lineage closure, foreign-subtree pruning (halting at persistent C2 parent processes and filtering cleanup overlap), and offline side-channel field scrubbing.
- **Runtime Label Guard (`ep_harness/label_guard.py`):** An always-on pre-execution invariant that applies structure-preserving pseudonymization to residual MITRE ATT&CK identifiers (`Txxxx[.xxx]` -> `XTIDnn`) and simulation markers (`Atomic Red Team` -> `XSIMnn`), followed by an exhaustive `assert_no_labels()` check that aborts execution on any detected leak.
- **Evidence Extraction & ID-First Evidence Cards (`src/extractor.py`, `ep_harness/evidence_cards.py`):** Normalizes timestamps, extracts an observable inventory, registers immutable `event-1..N` records with SHA-256 digests into the ledger, and constructs compact `Evidence Cards` (`[event-id | timestamp | EID | actor -> object]`) to offload long-context ID lookup from hunting agents.

### Layer 2: Adaptive Orchestration and Domain Context
- **DAG Orchestrator (`strategies/cyberteam_dag.py`):** Expands task prerequisites (`depends_on`) across a 30-task threat-hunting catalog in topological order and propagates only verified upstream context.
- **Adaptive Evidence-Triggered Policy (`ep_harness/policy.py`, `ep_harness/policy_runner.py`):** Maps gate and semantic violation signals (`SIGNAL_TABLE`) under bounded retry and call budgets to cost-ordered recovery actions:
  1. *Code-level reference filtering* (`0` LLM calls) for isolated invalid citations.
  2. *Targeted Claim Revision* (`revise_claims()`, `1` LLM call without re-running hunting tools) for repairable epistemic or anchoring faults.
  3. *Targeted Task Rerun* only when mandatory tool executions (`C4`) are missing.
  4. *External Review Queue* (`ech_review_queue.json`) or bounded termination (`UNRESOLVED`) governed by a progress-signature rule to prevent non-convergent retry loops.
- **Domain Infrastructure (`tools/tools.py`, `src/ttp_relations_graph.py`, `src/ioc_curator.py`):** Provides 9 specialized hunting tools (each logging immutable `artifact` records to the ledger), scenario-agnostic IDF-weighted MITRE ATT&CK graph expansion (`Evidence-Aware Graph Ranking` with parent-to-subtechnique decomposition), and dual-layer IOC curation separating operational SOC indicators from standardized benchmark artifacts.

### Layer 3: Specialized Multi-Agent Execution
- Comprises five specialized agents (`Coordinator`, `Hunter`, `Verifier`, `Analyst` paired with `Summarizer`, and `Reporter`, supporting both `hierarchical` and `debate_based` strategies in `agents/`).
- **Zero Free-Text Handoff Channel:** Agents cannot pass unverified prose directly across critical boundaries (`Hunter -> Verifier`, `Verifier -> Analyst`, `Analyst -> Reporter`). Every handoff must emit a structured `evidence_claims` block packaged as an `Evidence Capsule` in `PROPOSED` status and routed through Layer 4.

### Layer 4: Inline Evidence-Centric Handoff (ECH) and Two-Tier Verification
- **Evidence Capsule Schema v0.2 & Harness Assist (`ep_harness/capsule.py`, `ep_harness/claim_parser.py`, `ep_harness/schemas/evidence_capsule.v0.2.json`):** Standardizes atomic claims (`claim_id`, epistemic `level`, declared `observables`, explicit `event_ids`, `artifact_ids`, `parent_claims`, and explicit `dropped_claims` with drop reasons), while performing lightweight deterministic JSON repair and lexical claim-tag alignment with transparent audit counters.
- **Tier 1 — Inline Contract Gate (`ep_harness/gate.py`):** Executes 100% deterministic checks (`0` LLM calls) prior to any semantic evaluation:
  - *Contract Checks:* `C1` (schema conformance & anti-self-acceptance), `C2` (legal source-to-destination handoff edge), `C3` (existence of cited events/artifacts and `ACCEPTED` status of parent capsules in the ledger), `C4` (execution of task-mandatory tools).
  - *Epistemic Rules:* `R1` (level-appropriate evidence anchoring), `R2` (prohibition of `HYPOTHESIS` claims on `REPORT` edges), `R3` (normalized `anchor_form` grounding of declared observables in cited evidence), `R4` (strict epistemic ceiling `HYPOTHESIS < INFERRED < OBSERVED`, forbidding upward escalation without direct event citations).
- **Tier 2 — Semantic Evidence Verifier (`ep_harness/semantic.py`):** Evaluates claims passing Tier 1 against formal evidentiary rules across four relation classes (*Attribute*, *Correlation*, *Temporal*, *Causal*), followed by a single pass from the `Verifier` acting as a **Monotonic Judge**—permitted only to preserve or tighten deterministic rulings (`SUPPORTED`, `INSUFFICIENT` -> demote to `HYPOTHESIS`, `UNRELATED`, or `CONTRADICTED`), never to override a deterministic rejection.

### Configuration Governance and Cryptographic Fingerprinting
To prevent confounded ablations, `HarnessManifest` (`ep_harness/manifest.py`, `ep_harness/harness.json`) freezes all 14 components across 8 architectural categories (`system_prompts`, `tools_skills`, `infrastructure`, `orchestration`, `hooks_middleware`, `trust_boundary`, `evidence_provenance`, `observability_evaluation`) into immutable dataclasses and records dual SHA-256 digests over both canonical manifest JSON and package source files (`*.py`, `schemas/*.json`) in every run audit log.

---

## 3. Controlled Ablation Ladder and Key Empirical Insights

EP-HARNESS evaluates each architectural layer incrementally under identical model allocations, retry budgets, and a unified post-seal measurement instrument (`ech_measurement.json`):

| Configuration | Description |
| :--- | :--- |
| `B0_masoc` | Base multi-agent SOC pipeline with unstructured free-text handoffs and whole-text LLM verification. |
| `B1_structured_capsule` | Agents emit `Evidence Capsules` and cited claims; Contract Gate runs in non-blocking `shadow` audit mode. |
| `B1c_structured_capsule_cards` | `B1_structured_capsule` augmented with ID-first `Evidence Cards` (guidance only, no inline blocking). |
| `L1_gate` | Enables inline deterministic `Contract Gate` (`C1-C4`, `R1-R4`) across handoffs under fixed task retry. |
| `L2_semantic` | Adds Tier-2 `Semantic Evidence Verifier` (formal relation rules + monotonic judge) over `L1_gate`. |
| `Full_ep_harness` | Integrates `Adaptive Evidence-Triggered Policy` (code-level filtering + targeted single-claim revision). |

In controlled campaign evaluations (e.g., reconstructed multi-stage scenario `S23` under homogeneous LLM allocation), transitioning from the free-text baseline (`B0_masoc`) and rigid gate retries (`L1_gate` / `L2_semantic`) to `Full_ep_harness` demonstrates:
- **Citation Precision:** Irrelevant citation rate in hunting findings (`ICR_find`) drops from **54.4%** (`0.5440`) to **0.7%** (`0.0072`) while maintaining **1.0000** Empirical Reference Validity (`ERV`).
- **Hallucination & Unsupported Claim Mitigation:** Unsupported claim rate in hunting findings (`UCR_find`) decreases by **46.6%** (`0.5653` -> `0.3018`).
- **Task Survival & Token Efficiency:** Compared to rigid full-task gate retries (`L1_gate` / `L2_semantic`), `Adaptive Policy` recovers valid task survival (`VTSR`) from **36.4%–45.5%** up to **81.8%**, raises capsule gate acceptance (`CGAR`) to **69.4%**, and reduces total LLM token consumption by **30.4%–34.0%** (`2.97M` vs. `4.26M–4.49M` tokens).

---

## 4. Technology Stack, Libraries, and Platforms

| Category | Packages, Frameworks, and Platforms | Role in Project |
| :--- | :--- | :--- |
| **Core Runtime & Governance** | Python 3.10+, `dataclasses`, `hashlib` (SHA-256), JSON Schema (Draft 2020-12), `python-dotenv` | Frozen manifest dataclasses, append-only hash-chained ledger, capsule schema validation, environment isolation. |
| **Multi-Agent & LLM SDKs** | `langchain-core`, `langchain-community`, `langchain-openai`, `langchain-google-genai` | Tool-augmented agent execution, structured JSON output binding, token accounting, multi-provider LLM routing. |
| **Supported LLM Backends** | Google Generative AI (`gemma-4-26b-a4b-it` / Gemini), DeepSeek API (`deepseek-v4`), OpenAI API (`gpt-4.1-mini`) | Homogeneous or per-agent heterogeneous model allocation with `HTTP 429` exponential backoff (`RateLimitGuard`). |
| **Vector Store & Threat-Intel RAG** | `chromadb` (`PersistentClient`), `sentence-transformers` (`all-MiniLM-L6-v2`) | Local dense retrieval over **MITRE ATT&CK Enterprise STIX** (`>600` techniques/sub-techniques) and **NVD CVE 2.0** corpora. |
| **Telemetry Platforms & Datasets** | Wazuh SIEM / OpenSearch (`wazuh-alerts-4.x-*`), Windows Sysmon (`EID 1, 7, 10, 11`), Windows Event Logs, MITRE Caldera, Atomic Red Team | Source telemetry platforms for reconstructed `Windows-APT 2025` campaigns (`S07, S11, S16, S20, S23`) and ransomware benchmarks (`CobaltStrike_LockBit`, `Lynx_Ransomware`). |
| **Testing & Verification** | `pytest` / built-in zero-dependency runner (`tests/run_tests.py`) | 11 deterministic test suites covering schema invariants, label leakage preflight, contract rules, semantic perturbations, and policy budgets. |

---

## 5. Repository Structure

```text
.
├── agents/                     # Role-specialized SOC agents (Coordinator, Hunter, Verifier, Analyst, Reporter, Debate)
├── benchmarks/                 # Labelled Claim-Evidence benchmark sets for metric validation
├── data/                       # Cleaned MITRE ATT&CK Enterprise STIX dataset and NVD CVE 2.0 corpus
├── datasets/                   # Auxiliary APT/ransomware scenario datasets (CobaltStrike_LockBit, Lynx_Ransomware)
├── docs/ep_harness/            # Technical specifications for capsule schema, contract gate, semantic verifier, and policy
├── ep_harness/                 # Core 4-layer harness package (v0.2.0)
│   ├── adapters/               # Non-invasive shadow auditor for legacy MA-SOC run directories
│   ├── schemas/                # Formal JSON Schema (evidence_capsule.v0.2.json)
│   ├── capsule.py              # Capsule, Claim, and ClaimDrop data models & lifecycle transitions
│   ├── claim_parser.py         # Cited-claim extraction and deterministic Harness Assist repairs
│   ├── contracts.py            # Legal handoff edge registry and per-task mandatory tool contracts
│   ├── evidence_cards.py       # Task-scoped ID-first telemetry indexing
│   ├── experiments.py          # Controlled ablation matrix planner, executor, and table summarizer
│   ├── gate.py                 # Tier-1 deterministic Inline Contract Gate (C1-C4, R1-R4)
│   ├── inline.py               # Runtime middleware bridging Layer 3 agents and Layer 4 verification
│   ├── label_guard.py          # Pre-runtime ATT&CK & simulation marker pseudonymization + post-seal unmasking
│   ├── ledger.py               # Append-only SHA-256 Evidence Ledger
│   ├── manifest.py             # 8-category component manifest and dual SHA-256 source fingerprinting
│   ├── measurement.py          # Uniform post-run provenance & claim-flow instrumentation
│   ├── policy.py               # Adaptive Evidence-Triggered Policy (SIGNAL_TABLE & budget governor)
│   ├── policy_runner.py        # Task and analysis execution loop under adaptive recovery
│   └── semantic.py             # Tier-2 formal relation rules and monotonic semantic judge wrapper
├── evaluation/                 # Post-seal SOCEvaluator (IOC/TTP Precision, Recall, F1) & ReasoningEvaluator
├── extracted_scenarios/        # Reconstructed Windows-APT 2025 campaign telemetry (S07, S11, S16, S20, S23)
├── prompts/                    # Role prompts across Zero-Shot, Chain-of-Thought, Few-Shot, and Debate architectures
├── skills/                     # Externalized scenario-agnostic domain pack configuration
├── src/                        # Evidence extractor, ChromaDB retriever, IDF-aware TTP graph, dual-layer IOC curator
├── strategies/                 # CyberTeam DAG orchestrator, Hierarchical strategy, and Debate strategy
├── tests/                      # Invariant and unit test suite (runnable with or without pytest)
├── tools/                      # LangChain hunting tools bound to ledger artifact recording
└── main.py                     # Primary CLI entrypoint for single-run execution and post-seal evaluation
```

---

## 6. Getting Started and Usage

### 6.1. Environment Configuration
1. Install Python 3.10+ and required packages (`langchain-core`, `langchain-community`, `langchain-openai`, `langchain-google-genai`, `chromadb`, `sentence-transformers`, `python-dotenv`).
2. Copy `.env.example` to `.env` and configure the target LLM provider (`google`, `deepseek`, or `openai`) along with the corresponding API key:
   ```bash
   cp .env.example .env
   ```
3. (Optional) Rebuild the local ChromaDB threat-intelligence vector index if initializing from raw MITRE/NVD JSON corpora:
   ```bash
   python src/build_vector_db.py
   ```

### 6.2. Run Deterministic Invariant Tests and Zero-Leakage Preflight
Verify all harness invariants (`C1-C4`, `R1-R4`, capsule transitions, semantic rules, adaptive policy budgets) and run a model-free `Label Guard` preflight audit without invoking any LLM API:

```bash
python tests/run_tests.py
python -m ep_harness.cli preflight --scenario S23 --masoc-repo .
```

### 6.3. Execute Threat-Hunting Pipeline
List discovered scenarios or execute a full investigation run (outputs, ledger traces, and post-seal evaluation reports are written under `runs/`):

```bash
python main.py --list-scenarios
python main.py --scenario S23 --strategy hierarchical --run-name s23_full_run
```

To audit an existing run directory in non-invasive shadow mode:

```bash
python -m ep_harness.cli audit runs/<run_directory> --masoc-repo . \
  --out runs/<run_directory>/ech_audit.json \
  --ledger-out runs/<run_directory>/ech_ledger.jsonl
```

### 6.4. Controlled Ablation Matrix
Preview the experimental plan, execute the ablation ladder across scenarios, or aggregate finished runs into comparison tables:

```bash
python -m ep_harness.experiments plan --repeats 3
python -m ep_harness.experiments summarize --name pilot5_S23
```

---

## 7. Academic Context

This repository contains the implementation of the Undergraduate Thesis in Information Security at the **Faculty of Computer Networks and Communications, University of Information Technology – Vietnam National University Ho Chi Minh City (UIT – VNUHCM)**, extending the foundational multi-agent SOC threat-hunting architecture presented at *The 32nd IEEE International Conference on Parallel and Distributed Systems (IEEE ICPADS 2026)*.
