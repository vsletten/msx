# Design language — parallel, don't mimic (2026-07-13)

Maintainer directive: inform msx-agent's product design with the conceptual
models and idioms of the tools our audience already trusts — **user consent,
organization, terminology — parallel it, don't mimic it.** No trade dress, no
name echoes, no copied text; conceptual structure only.

Reference dialect: **PatchMyPC**, studied from their public docs/KB (sources at
bottom). Rationale: their customer base is exactly our segment (mid-market
Intune shops), and their interaction models were shaped by a decade of feedback
from the same admins we serve. When our product behaves the way their tools
behave, our users' instincts transfer for free.

## The parallels

### 1. Graduated consent — their crown jewel, and ours
PMPC's **Manage Conflicting Processes** is a consent ladder for *end users*:
notify the user an update needs their app closed → user may **defer, up to a
configured count** → deferrals exhausted → **visible countdown** → enforce.
Configurable timeout, per-app scoping, brandable notifications.

That is structurally identical to our **trust ladder** for *operators*
(approve-each → approve-class → notify-window → autonomous). Adopt the full shape as doctrine
for anything msx-agent does that impinges on a human:

> **Nothing enforces without: prior notice → a bounded deferral budget → a
> visible deadline → an explicit, recorded moment of consent-exhaustion.**

Concretely: expedite plans must carry an end-user-impact statement (reboot
deadline = `daysUntilForcedReboot`, phrased as notice/defer/deadline, not as a
config value); future verbs that interrupt users get a defer-budget parameter,
not just a timeout.

Now (2026-10-15): a compliance-rescue restart step carries its end-user impact
(`REBOOT_NOW_IMPACT` in `verbs/intune_actions.py`), which the plan record shows;
it says msx can't offer a deferral or a deadline, because Intune's restart action
takes no options. A vulnerability-remediation expedite plan doesn't carry one yet:
its record says no end-user impact statement is recorded, and its deadline is the
`daysUntilForcedReboot` the operator chose.

### 2. Approval modes — speak WSUS-shaped
Their world approves updates **manually or via automatic approval rules**.
That's our approve-each vs approve-class, one-to-one. When explaining the trust
ladder to this audience, use their frame: *"automatic approval rules — but each
auto-approval carries the provenance of the human grant that authorized the
class."* Never invent new jargon where their mental model already exists.

### 3. Notification cadence — per-event or digest, the operator chooses
Their publishing alerts offer **real-time per-update messages or a single
digest at the end of a sync** (Slack/Teams/email). Adopt as a standing option
on every recurring surface we build: the fleet posture brief (H7) and expiry
watchdog (H8) each offer `notify: per_event | digest`. Use the word "digest."

### 4. Configuration lives on the object
Their idiom is **right-click the product in the catalog → configure its
behaviors** — options attach to the thing you're looking at, not a global
settings page. We already do this shape (per-verb policy in `TrustPolicy.
per_verb`; per-plan approver); keep it: portal options render on the plan/
scenario/device being viewed, never in a settings silo.

### 5. Standard visible, additional opt-in
Their deployment wizard splits **Standard Tools** (always present, "the most
common settings") from **Additional Tools** (opt-in). Adopt: plan creation
shows the standard steps and defaults plainly; advanced knobs (release naming,
reboot windows, judgment backend) are opt-in expansions. Sensible defaults +
discoverable depth, never a wall of options.

Now (2026-10-15): the vulnerability-remediation form shows the release, the days
before a forced restart and the judgment backend as plain fields. The restart
days have no default: the operator chooses within Intune's range, and an expedite
refuses to plan without them (`PlanRequest` in `portal/app.py`,
`frontend/src/views/RemediateView.tsx`). The release defaults to the one msx
confirms fixes the CVE (none when it can't confirm one); judgment defaults to
`rules`.

### 6. The catalog is the trust anchor
PMPC publishes exactly what they support (the supported-products catalog) and
ships a **dated changelog per catalog release**. Our equivalent trust anchors:
the **scenario/playbook catalog** (what the agent can do, stated plainly) and
the Learn citation on every receipt, recorded per call in
`docs/m365-permissions.md` (what every claim is grounded in). Adopt the cadence
idiom: a dated, human-readable changelog entry per scenario release.

### 7. Plain names, zero mystique
"Patch My PC." "Publisher." "Manage Conflicting Processes." Descriptive to the
point of bluntness — that IS the brand posture of this market. We already
match (Diagnose access / Vulnerability remediation / Plans; `create_entra_group`). Keep it: briefs are
"briefs" (never "analytics"), the watchdog is a "watchdog," and no feature
ever gets a codename on the product surface.

### 8. Public ideas board (later)
They run a public feedback/voting portal (ideas.patchmypc.com). Ours arrives
with customers. Note for the roadmap, don't build yet.

## Anti-mimicry rules (hard)

- No PMPC trade dress, product names, iconography, or copied doc text —
  conceptual structure only. (A privately-shown vendor-flavored variant (H9) is a
  separate, explicitly-private artifact.)
- Parallels are adopted because they're *right for the audience*, not because
  they're theirs — each one above states its reason; future additions must too.
- If a parallel ever conflicts with our own doctrine (receipts, guarded
  lifecycle, no-freeform-writes), ours wins.

## Checklist for every new scenario (H6–H9 and beyond)

1. **Consent**: who gets warned, what's the deferral budget, where's the
   deadline, where is consent-exhaustion recorded?
2. **Notification**: per-event and digest modes both offered?
3. **Config placement**: options on the object, not in a settings silo?
4. **Name**: plain and descriptive? Would a ConfigMgr old-timer know what it
   does from the name alone?
5. **Changelog**: dated entry when the scenario ships or changes?

## Sources (public)

- Manage Conflicting Processes: https://patchmypc.com/kb/manage-conflicting-processes-when-updating/
  and https://patchmypc.com/learning-hub/manage-conflicting-processes-in-patch-my-pc/
- Publishing alerts (per-event vs digest): https://patchmypc.com/kb/how-publishing-alerts-work-patch/
- Cloud deployment wizard / Standard vs Additional tools:
  https://docs.patchmypc.com/patch-my-pc-cloud/deployments/deploy-app/configurations-tab
- Catalog release changelog cadence: https://patchmypc.com/kb/catalog-release-changelog/
- Ideas portal: https://ideas.patchmypc.com/
- Studied 2026-07-13; deepen per-page when a specific parallel is implemented
  (same rule as Graph surface verification — verify at build time).
