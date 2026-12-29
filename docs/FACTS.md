# AegisFlow Verified Facts (`FACTS.md`)

All metrics below were measured directly in the clean sandbox build and QA run on 2026-12-29:

- **Automated Test Suite**: `PYTHONPATH=. pytest -v` -> **7/7 passed** in `0.61s`.
- **Headless Chromium 1920x1080 QA**: **0 console errors**, **0 page errors**, **0 failed requests** across all 3 scenarios (`prod-intercept` + approve resume, `prompt-injection`, `staging-auto`).
- **Measured Avg Policy Gate Latency**: `0.138 ms` (deterministic Python, zero LLM calls in policy gate).
- **SQLite Persistence Mode**: `WAL` (Write-Ahead Logging verified via `/api/health` and `PRAGMA journal_mode`).
- **Pre-Persistence Redactions Verified**: `3` sensitive tokens scrubbed across QA runs (email PII, JWT bearer token, AWS access key `AKIAIOSFODNN7EXAMPLE`).
- **Walkthrough Video**: `aegisflow_demo_1080p.mp4` — 60s, 1920x1080, 30 fps, H.264 `yuv420p` + `faststart`, burned-in step captions.
