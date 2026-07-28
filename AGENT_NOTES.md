# Agent Notes - multipoint_map_backend

## Purpose

Static multipoint map page for displaying marker URLs.

## Current Branch / Base Branch

- Current local branch: `agent/security-check`
- Configured base branch: `main`

## How To Test

- Serve locally with `python -m http.server`.
- Open a sample `map.html?markers=LABEL,LAT,LNG|...` URL.
- See org root `MANUAL_TESTING_HANDBOOK.md`.

## Important Data / External Services

- Static browser map behavior only, based on local `map.html`.

## Protected or Dangerous Areas

- Review `SECURITY_FINDINGS.md` before changing URL parsing or externally loaded resources.

## Current Open Work

- Security-check branch exists.

## Last Known Good State

- `map.html` is present and can be tested locally.

