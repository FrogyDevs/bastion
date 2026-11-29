"""Triage (WP-16): rate, explain and suggest a playbook for each incident.

v1 ships the rule-based triager only. `Triager` is the seam a local LLM can
implement later (milestone M7); it would get the same redacted evidence bundle
and return the same `TriageResult`.
"""
