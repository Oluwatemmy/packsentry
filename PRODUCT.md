# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

Two audiences, weighted equally (confirmed by the owner):

- Developers about to install an unfamiliar PyPI or npm package, who want to know whether it is safe before it runs on their machine.
- Recruiters and clients viewing PackSentry as a portfolio piece, who may not read code and judge it in the first few seconds.

## Product Purpose

PackSentry downloads a package without installing it, reads every file, and returns one risk score from 0 to 100 with the exact lines of code that earned it. Success is a developer deciding "install" or "don't" with the evidence in front of them.

## Positioning

It never runs the package. The score is explained line by line: each finding names the file, the line and the code. An optional Claude review gives a second opinion on the flagged files but can never clear a critical finding.

## Operating Context

- A single scan: ecosystem (PyPI or npm), package name, optional version or npm range.
- A dependency-file scan: `requirements.txt`, `package.json` or `package-lock.json`, scanned four at a time.
- A report: score, verdict band (clean under 15, review 15 to 39, suspicious 40 to 69, dangerous 70 and up), findings grouped by rule with code excerpts, package facts, optional Claude review.
- History of earlier scans; each report has its own address (`#/scan/{id}`).
- Used on desktop and on phones.

## Capabilities and Constraints

- React 19, Vite, TypeScript, plain CSS. No UI framework.
- All existing features and API calls stay as they are; only the interface changes.
- Light and dark follow the system unless the design commits to one ground.

## Brand Commitments

- Name: PackSentry.
- The first screen makes a statement built around the scan box (owner's choice).
- The owner rejected the earlier neutral sidebar-and-panels look as generic. It must not resemble a stock dashboard.
- Visual direction was delegated: pick boldly at random and commit fully.

## Evidence on Hand

- Real scan results from the running backend (requests, express, lodash, esbuild, node-sass and others).
- No customers, testimonials, usage numbers or benchmarks exist. None may be invented.

## Product Principles

1. The verdict comes first; the evidence is one glance below it.
2. Every claim on screen points at a line of code.
3. Colour means risk before it means anything else.
4. It must work with one thumb on a phone.

## Accessibility & Inclusion

Text contrast of at least 4.5:1, visible keyboard focus, risk never conveyed by colour alone, reduced-motion respected.
