# Stage skills

The guided hardening path, one folder per stage. Each `SKILL.md` describes the stage's goal, checks, human approval gates and outputs.

| Stage | Folder | Status |
|---|---|---|
| 1. Find your devices | `stages/01-inventory` | Implemented in `app/` (discovery + optional top-100 TCP connect scan) |
| 2. Fix the biggest risks | `stages/02-high-priority-exposures` | Design only |
| 3. Separate risky devices | `stages/03-segmentation` | Design only |
| 4. Tighten settings | `stages/04-config-hardening` | Design only |
| 5. Check the fixes held | `stages/05-verification` | Design only |
| 6. See what changed | `stages/06-differential` | Partly implemented (inventory diff vs previous run in `app/`) |

All stages are defensive and read-only toward devices. Any change is made by the user, by hand, after reading the guidance.
