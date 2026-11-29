# WP-28 Optional AI add-on
Milestone: M7 · Depends on: WP-27 and a documented "yes" decision · Size: L

## Goal
Add AI only if the pilot proves it is worth it, as an optional tier that never becomes a requirement.

## Gate
Do not start unless the pilot report shows concrete gaps AI can close (alert noise, summary quality, severity ranking) and a customer segment will pay for it.

## Deliverables
- `app/llm/` client for an OpenAI-compatible endpoint; model swappable by config; timeouts
- `LLMTriager` and optional LLM playbook picker behind `AI_ENABLED` (default off), same interfaces as WP-16/WP-18
- Prompts as versioned files; untrusted-log wrapping; schema-constrained JSON output; one retry; automatic fallback to the rule-based result on any failure or timeout
- Prompt-injection test suite (malicious usernames, subjects, filenames)
- Benchmark with `/eval` and pilot labels: CPU-friendly 3–8B model first, then 14B and 30B-class; record accuracy, false positives, latency, hardware
- Deployment tiers documented: CPU-only, shared AI node (DPA, redacted evidence), customer GPU box
- Pricing and packaging as an add-on tier

## Acceptance criteria
- With AI off, behavior is unchanged (all earlier tests pass)
- With AI on, quality beats the rule-based baseline on agreed metrics, or the feature is not shipped
- LLM output can never trigger an action without policy engine and human approval (tested)

## Out of scope
Autonomous execution, fine-tuning, external cloud model APIs.
