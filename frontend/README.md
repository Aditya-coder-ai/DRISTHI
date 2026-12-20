# DRISHTI Frontend

Production marketing and interactive demo homepage for **DRISHTI** (`frontend/`), built with Vite, TypeScript, GSAP, Lenis, and WebGL2 shaders implementing the locked sky/cloud/ink/yellow visual system.

## Commands

```bash
npm install
npm run dev       # Start local dev server at http://127.0.0.1:5173
npm run typecheck # Run strict TypeScript check
npm run build     # Typecheck and build production bundle into dist/
npm run preview   # Preview built dist/ at http://127.0.0.1:4173
npm run verify    # Verify design tokens, copy deck, media URLs, and bundle hygiene
```

## Structure

- `index.html` — Semantic sections, SEO/Open Graph/JSON-LD metadata, preloads, accessible dialog & toast containers.
- `src/styles/tokens.css` — Locked core palette (`--bg`, `--fg`, `--sky`, `--cloud`, `--ink`, `--yellow`, `--accent`), typography stacks, and derived alpha/mix tokens.
- `src/styles/main.css` — Layout, responsive breakpoints (`1440px` down to `375px`), cards, WebGL slots, pricing slider, quickstart form, toast, and modals (zero raw hex values).
- `src/config/content.ts` — Verbatim DRISHTI copy deck, hosted media URLs, code snippets, tier config, and docs reference.
- `src/webgl/shader.ts` & `src/webgl/stage.ts` — Dual-video crossfade WebGL2 shader pipeline (grade, grain, halation, aberration, 45° halftone cursor lens, pointer parallax, and `<video>` fallback).
- `src/components/` — Tabbed code cards, log-scale footprint slider, simulated kill-chain quickstart form & toast, accessible Sign-in / Deploy / Docs modals, motion & scroll reveals, and DOM renderer.
- `scripts/verify.mjs` — Automated static audit of tokens, copy, forbidden/secret patterns, hosted media URLs, and built bundle outputs.

## Note on Backend Integration

Interactive forms, sign-in links, deployment manifest generation, and the kill-chain toast run as local client-side simulations so the static site works standalone without embedded credentials. To connect to the live DRISHTI backend (`http://localhost:8000`), set `FRONTEND_ORIGINS=http://localhost:5173` in `backend/.env` and configure `BACKEND_API_KEY` solely via environment variables.
