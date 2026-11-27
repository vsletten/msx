import { useCallback, useEffect, useMemo, useRef, useState } from "react";

import { portalApi } from "../api";
import { backendLabel } from "../judgment";
import type {
  FixPackParameter,
  FixPackParameterValues,
  FixPackPrecondition,
  FixPackSummary,
  Health,
  JudgmentBackend,
  PlanArtifact,
  RemediationDevice,
  RemediationDispatchOptions,
  RemediationDispatchTargets,
  RemediationPreconditions,
} from "../types";
import {
  Badge,
  Button,
  Card,
  EmptyState,
  Field,
  LoadingState,
  MessageBar,
  ViewHeader,
  buttonClassName,
  sentenceCase,
} from "../ui";

interface Props {
  backends: Health["judgment_backends"] | null;
  models?: Health["judgment_models"] | null;
  onPlanChange: (plan: PlanArtifact) => void;
  onPlansChanged: () => Promise<void>;
}

type LoadState = "loading" | "ready" | "error";
/** Settings as typed, per pack id: checked as whole numbers before they're sent. */
export type SettingsInput = Record<string, Record<string, string>>;

export const NO_ATTESTATIONS: RemediationPreconditions = {
  windows_enterprise_or_education_e3: false,
  intune_management_extension: false,
  device_online: false,
};

/** A symptom class as an operator would type it: `low-disk` → `low disk`. */
function symptomText(token: string): string {
  return token.replaceAll("-", " ");
}

/** The pack's own symptom, its primary symptom class as the server returned it. */
export function packSymptom(pack: FixPackSummary | null): string {
  const primary = pack?.symptom_classes[0];
  return primary ? symptomText(primary) : "";
}

/** One symptom per pack the API returned: its primary class. */
function symptomsOf(options: RemediationDispatchOptions): string[] {
  return [...new Set(options.fix_packs.map(packSymptom).filter(Boolean))];
}

/** Every requirement the packs set, once each, in the server's order. */
export function requirementsOf(packs: FixPackSummary[]): FixPackPrecondition[] {
  const seen = new Map<string, FixPackPrecondition>();
  for (const item of packs.flatMap((pack) => pack.preconditions)) {
    if (!seen.has(item.key)) seen.set(item.key, item);
  }
  return [...seen.values()];
}

/** Whether the operator attests this requirement for this device: Graph doesn't answer it,
 * or it's read from the device's primary user and the device has none. */
export function attestedByOperator(item: FixPackPrecondition, device: RemediationDevice | null): boolean {
  return item.check === "attestation" || (item.attest_without_primary_user && !device?.user_id);
}

/** The attestations to send: only those this device asks the operator for. */
export function attestationsToSend(
  requirements: FixPackPrecondition[],
  device: RemediationDevice | null,
  attested: RemediationPreconditions,
): RemediationPreconditions {
  const sent = { ...NO_ATTESTATIONS };
  for (const item of requirements) {
    if (attestedByOperator(item, device)) sent[item.key] = attested[item.key];
  }
  return sent;
}

function settingValue(input: SettingsInput, pack: FixPackSummary, parameter: FixPackParameter): string {
  return input[pack.id]?.[parameter.name] ?? String(parameter.default);
}

/** The packs' settings as whole numbers, or the first one that isn't valid. */
export function parseSettings(
  packs: FixPackSummary[],
  input: SettingsInput,
): { values: FixPackParameterValues; invalid: string | null } {
  const values: FixPackParameterValues = {};
  for (const pack of packs) {
    for (const parameter of pack.parameters) {
      const raw = settingValue(input, pack, parameter).trim();
      const value = Number(raw);
      if (!/^\d+$/.test(raw) || value < parameter.minimum) {
        return {
          values,
          invalid: `Set ${parameter.label.toLowerCase()} to a whole number of at least ${String(parameter.minimum)} ${parameter.unit}.`,
        };
      }
      values[pack.id] = { ...values[pack.id], [parameter.name]: value };
    }
  }
  return { values, invalid: null };
}

export function DeviceFacts({ device }: { device: RemediationDevice | null }) {
  if (!device) return null;
  return (
    <>
      {device.user_principal_name ? `Primary user ${device.user_principal_name}` : "No primary user in Intune"}
      {" · "}
      {device.last_sync_date_time
        ? `last check-in with Intune ${new Date(device.last_sync_date_time).toLocaleString()}`
        : "Intune reports no check-in"}
    </>
  );
}

/** Each requirement the packs set: the ones msx reads from the tenant, and checkboxes for
 * the ones the operator attests, each with the server's reason and Learn source. */
export function FixPackRequirements({
  requirements,
  device,
  attested,
  onChange,
  className = "checklist panel",
}: {
  requirements: FixPackPrecondition[];
  device: RemediationDevice | null;
  attested: RemediationPreconditions;
  onChange: (key: keyof RemediationPreconditions, value: boolean) => void;
  className?: string;
}) {
  if (!requirements.length) return null;
  return (
    <fieldset className={className}>
      <legend>Remediation requirements</legend>
      {requirements.map((item) => attestedByOperator(item, device) ? (
        <label key={item.key}>
          <input type="checkbox" checked={attested[item.key]} onChange={(event) => onChange(item.key, event.target.checked)} />
          <span>{item.label}</span>
          <span className="hint">{item.reason} <a href={item.source_url} target="_blank" rel="noreferrer">Microsoft Learn</a></span>
        </label>
      ) : (
        <p key={item.key} className="hint">
          <Badge variant="info">Read from the tenant</Badge> {item.label}. {item.reason} <a href={item.source_url} target="_blank" rel="noreferrer">Microsoft Learn</a>
        </p>
      ))}
    </fieldset>
  );
}

/** The packs' settings, prefilled with each pack's stated default. */
export function FixPackSettings({
  packs,
  input,
  onChange,
  heading,
}: {
  packs: FixPackSummary[];
  input: SettingsInput;
  onChange: (packId: string, name: string, value: string) => void;
  heading: (pack: FixPackSummary) => string;
}) {
  return (
    <>
      {packs.filter((pack) => pack.parameters.length).map((pack) => (
        <fieldset key={pack.id} className="form-grid panel">
          <legend>{heading(pack)}</legend>
          {pack.parameters.map((parameter) => (
            <Field
              key={parameter.name}
              label={`${parameter.label} (${parameter.unit})`}
              hint={`${parameter.description} Default ${String(parameter.default)}: ${parameter.default_source}.`}
            >
              <input
                type="number"
                min={parameter.minimum}
                step={1}
                value={settingValue(input, pack, parameter)}
                onChange={(event) => onChange(pack.id, parameter.name, event.target.value)}
              />
            </Field>
          ))}
        </fieldset>
      ))}
    </>
  );
}

export function RemediationDispatchView({ backends, models = null, onPlanChange, onPlansChanged }: Props) {
  const [options, setOptions] = useState<RemediationDispatchOptions | null>(null);
  const [loadState, setLoadState] = useState<LoadState>("loading");
  const [deviceId, setDeviceId] = useState("");
  // The operator's pack. Empty: none chosen yet, or, with Jev, Jev maps the symptom.
  const [packId, setPackId] = useState("");
  // What the operator typed; until then the chosen pack's own symptom stands.
  const [typedSymptom, setTypedSymptom] = useState<string | null>(null);
  const [judgment, setJudgment] = useState<Extract<JudgmentBackend, "rules" | "typesafe">>("rules");
  const [preconditions, setPreconditions] = useState<RemediationPreconditions>(NO_ATTESTATIONS);
  const [settings, setSettings] = useState<SettingsInput>({});
  const [appId, setAppId] = useState("");
  const [escalate, setEscalate] = useState(false);
  const [targetGroupId, setTargetGroupId] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const loadGeneration = useRef(0);

  const load = useCallback(async () => {
    const generation = ++loadGeneration.current;
    setLoadState("loading");
    setError(null);
    try {
      const loaded = await portalApi.remediationDispatchOptions();
      if (generation !== loadGeneration.current) return;
      setOptions(loaded);
      setDeviceId((current) => current && loaded.devices.some((device) => device.id === current)
        ? current
        : (loaded.devices[0]?.id ?? ""));
      setPackId((current) => loaded.fix_packs.some((pack) => pack.id === current) ? current : "");
      setLoadState("ready");
    } catch (cause) {
      if (generation !== loadGeneration.current) return;
      setOptions(null);
      setError(cause instanceof Error ? cause.message : "Failed to load remediation options");
      setLoadState("error");
    }
  }, []);

  useEffect(() => {
    void Promise.resolve().then(load);
    return () => {
      loadGeneration.current += 1;
    };
  }, [load]);

  const symptoms = useMemo(() => (options ? symptomsOf(options) : []), [options]);
  const device = options?.devices.find((item) => item.id === deviceId) ?? null;
  // Only the pack the operator chose from the server's list; never one matched from words.
  const selectedPack = options?.fix_packs.find((pack) => pack.id === packId) ?? null;
  const jevMaps = judgment === "typesafe" && !selectedPack;
  const candidates = useMemo(
    () => (selectedPack ? [selectedPack] : jevMaps ? (options?.fix_packs ?? []) : []),
    [jevMaps, options, selectedPack],
  );
  const requirements = useMemo(() => requirementsOf(candidates), [candidates]);
  const appPacks = candidates.filter((pack) => pack.needs_app);
  const needsApp = appPacks.length > 0;
  const symptom = typedSymptom ?? packSymptom(selectedPack);
  const parsed = parseSettings(candidates, settings);
  const toAttest = requirements.filter((item) => attestedByOperator(item, device));
  const attested = toAttest.filter((item) => preconditions[item.key]).length;

  function chosenTargets(): RemediationDispatchTargets {
    const targets: RemediationDispatchTargets = {};
    if (needsApp && appId.trim()) targets.app_id = appId.trim();
    if (needsApp && escalate) {
      targets.escalate_to_required = true;
      if (targetGroupId.trim()) targets.target_group_id = targetGroupId.trim();
    }
    return targets;
  }

  async function createPlan() {
    if (!deviceId || !symptom.trim() || (!selectedPack && !jevMaps) || parsed.invalid) return;
    setBusy(true);
    setError(null);
    try {
      const created = await portalApi.createRemediationDispatchPlan(
        symptom.trim(),
        deviceId,
        attestationsToSend(requirements, device, preconditions),
        judgment,
        chosenTargets(),
        selectedPack?.id ?? null,
        parsed.values,
      );
      onPlanChange(created);
      await onPlansChanged();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Could not create remediation plan");
    } finally {
      setBusy(false);
    }
  }

  const createReason = !deviceId
    ? "Select a managed device."
    : !options?.fix_packs.length
      ? "No curated fix pack is available."
      : !selectedPack && !jevMaps
        ? "Choose a fix pack."
        : !symptom.trim()
          ? "Describe the observed symptom."
          : selectedPack?.needs_app && !appId.trim()
            ? "Enter the Win32 app's Intune app id."
            : escalate && needsApp && !targetGroupId.trim()
              ? "Enter the group the app is assigned to as required."
              : parsed.invalid
                ?? (attested !== toAttest.length ? "Attest every requirement the tenant can't answer." : undefined);
  const canCreate = createReason === undefined;

  return (
    <section className="view-shell" data-testid="remediation-dispatch-view" aria-labelledby="fix-packs-title">
      <ViewHeader
        eyebrow="Fix packs · evidence-backed governed writes"
        title="Dispatch a curated device fix pack"
        titleId="fix-packs-title"
        description="Choose a managed device and the fix pack for what you observed, or let Jev map the symptom to one. The dry-run exposes every Graph payload before approval."
        summary={loadState === "ready" && options ? <><strong>{options.fix_packs.length}</strong> packs · <strong>{options.devices.length}</strong> devices · {options.grants.length} standing grants</> : undefined}
      />

      {loadState === "loading" ? (
        <LoadingState title="Loading fix-pack options…">Reading devices, curated packs, and standing grants.</LoadingState>
      ) : null}
      {loadState === "error" ? (
        <MessageBar variant="error" title="Fix-pack options unavailable." action={<Button variant="outline" onClick={() => void load()}>Retry</Button>}>
          {error} Retry before building a governed plan.
        </MessageBar>
      ) : null}
      {loadState === "ready" && options?.devices.length === 0 ? (
        <EmptyState title="No managed devices available" action={<Button variant="primary" onClick={() => void load()}>Refresh options</Button>}>
          Refresh after a device is enrolled; a fix plan cannot be built without a target.
        </EmptyState>
      ) : null}
      {loadState === "ready" && options && options.devices.length > 0 ? (
        <div className="stack">
          <Card title="Plan a fix" actions={<Badge variant={canCreate ? "success" : "warning"}>{attested} of {toAttest.length} attestations</Badge>}>
            <div className="form-grid panel">
              <Field label="Managed device" hint={<DeviceFacts device={device} />}>
                <select value={deviceId} onChange={(event) => setDeviceId(event.target.value)}>
                  {options.devices.map((item) => (
                    <option key={item.id} value={item.id}>
                      {item.device_name} · {item.operating_system ?? "Unknown OS"} · {sentenceCase(item.compliance_state ?? "unknown")}
                    </option>
                  ))}
                </select>
              </Field>
              <Field
                label="Judgment"
                hint={judgment === "typesafe"
                  ? `Jev's choice builds a plan only at confidence ${options.dispatch_min_confidence.toFixed(2)} or above (${options.dispatch_min_confidence_basis}); below it, msx refuses and you choose the pack.`
                  : "You choose the pack; msx never picks one from the symptom's words."}
              >
                <select value={judgment} onChange={(event) => setJudgment(event.target.value as typeof judgment)}>
                  <option value="rules">Rules · you choose the pack</option>
                  <option value="typesafe" disabled={backends?.typesafe !== true}>
                    {backendLabel("typesafe", models)}{backends?.typesafe === true ? "" : " — custody unavailable"}
                  </option>
                </select>
              </Field>
              <Field label="Fix pack">
                <select value={packId} onChange={(event) => setPackId(event.target.value)}>
                  <option value="">{judgment === "typesafe" ? "Jev maps the symptom" : "Choose a fix pack…"}</option>
                  {options.fix_packs.map((pack) => (
                    <option key={pack.id} value={pack.id}>{pack.display_name} · {pack.version}</option>
                  ))}
                </select>
              </Field>
              <Field label="Observed symptom" className="field-span-2">
                <input
                  type="text"
                  list="fix-pack-symptoms"
                  value={symptom}
                  spellCheck={false}
                  autoComplete="off"
                  onChange={(event) => setTypedSymptom(event.target.value)}
                />
                <datalist id="fix-pack-symptoms">
                  {symptoms.map((value) => <option key={value} value={value} />)}
                </datalist>
              </Field>
              {needsApp ? (
                <Field
                  label="Win32 app (Intune app id)"
                  hint={selectedPack
                    ? "The app this fix retries, by its Intune app id (a GUID)."
                    : `Needed if Jev picks ${appPacks.map((pack) => pack.display_name).join(" or ")}: the app it retries, by its Intune app id (a GUID).`}
                >
                  <input
                    type="text"
                    value={appId}
                    placeholder="00000000-0000-0000-0000-000000000000"
                    spellCheck={false}
                    autoComplete="off"
                    onChange={(event) => setAppId(event.target.value)}
                  />
                </Field>
              ) : null}
              {needsApp ? (
                <label className="field-span-2">
                  <input type="checkbox" checked={escalate} onChange={(event) => setEscalate(event.target.checked)} />
                  <span>Also assign the app as required to a group</span>
                </label>
              ) : null}
              {needsApp && escalate ? (
                <Field label="Required-assignment group (Entra group id)" hint="The group the app is assigned to as required, as a GUID.">
                  <input
                    type="text"
                    value={targetGroupId}
                    placeholder="00000000-0000-0000-0000-000000000000"
                    spellCheck={false}
                    autoComplete="off"
                    onChange={(event) => setTargetGroupId(event.target.value)}
                  />
                </Field>
              ) : null}
            </div>
            <FixPackSettings
              packs={candidates}
              input={settings}
              onChange={(id, name, value) => setSettings((current) => ({ ...current, [id]: { ...current[id], [name]: value } }))}
              heading={(pack) => selectedPack ? `${pack.display_name} settings` : `${pack.display_name} settings, if Jev picks it`}
            />
            <FixPackRequirements
              requirements={requirements}
              device={device}
              attested={preconditions}
              onChange={(key, value) => setPreconditions((current) => ({ ...current, [key]: value }))}
            />
            <div className="card-actions panel">
              <Button
                variant="primary"
                busy={busy}
                disabled={!canCreate}
                reason={createReason}
                onClick={() => void createPlan()}
              >
                Build governed fix plan
              </Button>
            </div>
          </Card>

          {error ? <MessageBar variant="error" title="Plan creation failed.">{error}</MessageBar> : null}
          {selectedPack ? (
            <Card title={<>Selected pack · {selectedPack.display_name}</>} actions={<Badge variant="info">Version {selectedPack.version}</Badge>}>
              <div className="panel stack compact">
                <p>{selectedPack.description}</p>
                <dl className="inline-details">
                  <div><dt>Content hash</dt><dd><code>{selectedPack.content_hash}</code></dd></div>
                  <div><dt>Class key</dt><dd><code>{selectedPack.class_key}</code></dd></div>
                </dl>
                <p className="muted">Scripts remain server-side.</p>
              </div>
            </Card>
          ) : jevMaps ? (
            <MessageBar variant="info" title="Jev maps the symptom.">
              Jev chooses among the {options.fix_packs.length} curated packs. If it can't, or its confidence is below the threshold, msx refuses and you choose the pack.
            </MessageBar>
          ) : (
            <MessageBar variant="warning" title="No fix pack chosen.">Choose the pack that fits what you observed; no plan can be created without one.</MessageBar>
          )}

          {options.grants.length ? (
            <Card title="Standing approvals" actions={<Badge variant="success">{options.grants.length} active</Badge>}>
              <div className="object-list">
                {options.grants.map((grant) => (
                  <div className="object-row" key={`${grant.class_key}-${grant.granted_at}`}>
                    <Badge variant="info">{sentenceCase(grant.autonomy)}</Badge>
                    <div className="object-row-main">
                      <strong>{grant.class_key}</strong>
                      <span>Granted by {grant.granted_by} · {grant.expires_at ? `expires ${new Date(grant.expires_at).toLocaleString()}` : "no expiry"}</span>
                    </div>
                  </div>
                ))}
              </div>
            </Card>
          ) : (
            <EmptyState title="No standing grant" action={<a className={buttonClassName("outline")} href="#/plans">Review plans</a>}>
              Approve a dry-run at the class rung to bind future scheduled runs; until then they park at proposed.
            </EmptyState>
          )}
        </div>
      ) : null}
    </section>
  );
}
